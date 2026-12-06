//! Ed25519-signed automatic update manifest and SHA-256 artifact verifier (`P7.5`).
//!
//! Ensures the viewer never downloads or executes unverified updates:
//! - Manifest JSON is signed with an offline Ed25519 release key over a domain-separated payload.
//! - Anti-rollback and expiration timestamps (`expires_unix`) prevent replay attacks.
//! - Artifact URLs must use `https://` and downloaded binaries are verified against SHA-256.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ConfigError;

const UPDATE_SIGNING_DOMAIN: &[u8] = b"RUSTVNC-UPDATE-MANIFEST-V1\n";

/// Parsed `major.minor.patch` semantic version for update comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVer {
    /// Major version component.
    pub major: u32,
    /// Minor version component.
    pub minor: u32,
    /// Patch version component.
    pub patch: u32,
}

impl SemVer {
    /// Parses `"MAJOR.MINOR.PATCH"` (stripping an optional leading `'v'` and ignoring `-pre`/`+build`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let core = trimmed.split(['-', '+']).next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse::<u32>().ok()?;
        let minor = parts.next()?.parse::<u32>().ok()?;
        let patch = parts.next()?.parse::<u32>().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
        })
    }
}

/// Platform-specific downloadable release binary / installer entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateArtifact {
    /// Target triple or platform key (e.g., `"x86_64-pc-windows-msvc"`, `"x86_64-unknown-linux-gnu"`, `"universal-apple-darwin"`).
    pub target: String,
    /// HTTPS download URL.
    pub url: String,
    /// Expected lowercase hex SHA-256 digest of the artifact file.
    pub sha256_hex: String,
    /// Expected exact artifact byte length.
    pub size_bytes: u64,
}

/// Unsigned release metadata payload carried inside [`SignedUpdateManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// Release semantic version (e.g., `"0.2.0"`).
    pub version: String,
    /// Release channel (`"stable"`, `"beta"`, `"nightly"`).
    pub channel: String,
    /// UTC unix timestamp when the manifest was issued.
    pub released_unix: i64,
    /// UTC unix timestamp after which the manifest must be rejected (replay guard).
    pub expires_unix: i64,
    /// Optional minimum installed version permitted for in-place upgrade.
    #[serde(default)]
    pub min_supported_version: Option<String>,
    /// Short markdown / plain-text changelog summary.
    pub release_notes: String,
    /// Downloadable platform artifacts.
    pub artifacts: Vec<UpdateArtifact>,
}

impl UpdateManifest {
    /// Returns `true` when this manifest advertises a strictly newer semantic version than `current`.
    pub fn is_newer_than(&self, current: &str) -> Result<bool, ConfigError> {
        let target_ver = SemVer::parse(&self.version).ok_or_else(|| {
            ConfigError::Parse(format!("invalid manifest semver '{}'", self.version))
        })?;
        let current_ver = SemVer::parse(current)
            .ok_or_else(|| ConfigError::Parse(format!("invalid current semver '{current}'")))?;
        Ok(target_ver > current_ver)
    }

    /// Looks up the artifact matching `target` (case-insensitive).
    #[must_use]
    pub fn artifact_for_target(&self, target: &str) -> Option<&UpdateArtifact> {
        self.artifacts
            .iter()
            .find(|a| a.target.eq_ignore_ascii_case(target))
    }

    fn validate(&self, now_unix: i64) -> Result<(), ConfigError> {
        if SemVer::parse(&self.version).is_none() {
            return Err(ConfigError::Parse(format!(
                "invalid manifest version '{}'",
                self.version
            )));
        }
        if now_unix >= self.expires_unix {
            return Err(ConfigError::PackageExpired {
                expires_unix: self.expires_unix,
            });
        }
        for art in &self.artifacts {
            if !art.url.starts_with("https://") {
                return Err(ConfigError::InvalidValue {
                    key: "artifact.url".to_owned(),
                    reason: format!("update artifact URL must use https:// (got '{}')", art.url),
                });
            }
            if art.sha256_hex.len() != 64 || !art.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(ConfigError::InvalidValue {
                    key: "artifact.sha256_hex".to_owned(),
                    reason: "SHA-256 digest must be 64 hex characters".to_owned(),
                });
            }
        }
        Ok(())
    }
}

/// Cryptographically signed update manifest envelope distributed alongside releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUpdateManifest {
    /// Envelope schema version (`1`).
    pub format_version: u32,
    /// Canonical UTF-8 JSON encoding of [`UpdateManifest`].
    pub manifest_json: String,
    /// Base64-encoded 64-byte `Ed25519` signature.
    pub signature_b64: String,
}

impl SignedUpdateManifest {
    /// Domain-separated canonical byte sequence signed by Ed25519.
    #[must_use]
    pub fn canonical_bytes(format_version: u32, manifest_json: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(UPDATE_SIGNING_DOMAIN.len() + 4 + manifest_json.len());
        out.extend_from_slice(UPDATE_SIGNING_DOMAIN);
        out.extend_from_slice(&format_version.to_be_bytes());
        out.extend_from_slice(manifest_json.as_bytes());
        out
    }

    /// Serializes and signs an [`UpdateManifest`] with an `Ed25519` [`SigningKey`].
    pub fn sign_ed25519(
        signing_key: &SigningKey,
        manifest: &UpdateManifest,
    ) -> Result<Self, ConfigError> {
        let manifest_json = serde_json::to_string(manifest).map_err(|err| {
            ConfigError::Parse(format!("update manifest serialize failed: {err}"))
        })?;
        let msg = Self::canonical_bytes(1, &manifest_json);
        let sig: Ed25519Signature = signing_key.sign(&msg);
        Ok(Self {
            format_version: 1,
            manifest_json,
            signature_b64: BASE64.encode(sig.to_bytes()),
        })
    }

    /// Verifies the Ed25519 signature, envelope version, expiration, and HTTPS/SHA-256 invariants.
    pub fn verify_ed25519(
        &self,
        verifying_key: &VerifyingKey,
        now_unix: i64,
    ) -> Result<UpdateManifest, ConfigError> {
        if self.format_version != 1 {
            return Err(ConfigError::InvalidSignature(format!(
                "unsupported update manifest format version {}",
                self.format_version
            )));
        }
        let sig_bytes = BASE64
            .decode(&self.signature_b64)
            .map_err(|err| ConfigError::InvalidSignature(format!("invalid base64: {err}")))?;
        let sig = Ed25519Signature::from_slice(&sig_bytes)
            .map_err(|err| ConfigError::InvalidSignature(format!("invalid Ed25519 sig: {err}")))?;

        let msg = Self::canonical_bytes(self.format_version, &self.manifest_json);
        verifying_key.verify(&msg, &sig).map_err(|_| {
            ConfigError::InvalidSignature("Ed25519 update manifest signature mismatch".to_owned())
        })?;

        let manifest: UpdateManifest = serde_json::from_str(&self.manifest_json)
            .map_err(|err| ConfigError::Parse(format!("update manifest JSON invalid: {err}")))?;
        manifest.validate(now_unix)?;
        Ok(manifest)
    }
}

/// Computes the lowercase hex SHA-256 digest of an in-memory buffer and compares it with `expected_hex`.
pub fn verify_artifact_sha256(bytes: &[u8], expected_hex: &str) -> Result<String, ConfigError> {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(ConfigError::InvalidSignature(format!(
            "artifact SHA-256 mismatch: expected {}, got {actual}",
            expected_hex.trim()
        )));
    }
    Ok(actual)
}

/// Streams a downloaded artifact file in 64 KiB chunks and verifies its SHA-256 digest and byte size.
pub fn verify_artifact_file(
    path: &Path,
    expected_hex: &str,
    expected_size: Option<u64>,
) -> Result<String, ConfigError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024].into_boxed_slice();
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(u64::try_from(n).unwrap_or(0));
    }
    if let Some(exp) = expected_size {
        if total != exp {
            return Err(ConfigError::InvalidSignature(format!(
                "artifact byte size mismatch: expected {exp}, got {total}"
            )));
        }
    }
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(ConfigError::InvalidSignature(format!(
            "artifact SHA-256 mismatch: expected {}, got {actual}",
            expected_hex.trim()
        )));
    }
    Ok(actual)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> UpdateManifest {
        let payload = b"rustvnc-test-installer-binary";
        let digest = hex::encode(Sha256::digest(payload));
        UpdateManifest {
            version: "0.2.0".to_owned(),
            channel: "stable".to_owned(),
            released_unix: 1_750_000_000,
            expires_unix: 1_800_000_000,
            min_supported_version: Some("0.1.0".to_owned()),
            release_notes: "Hardening and performance improvements".to_owned(),
            artifacts: vec![UpdateArtifact {
                target: "x86_64-pc-windows-msvc".to_owned(),
                url: "https://releases.example.com/rustvnc-0.2.0-x64.msi".to_owned(),
                sha256_hex: digest,
                size_bytes: u64::try_from(payload.len()).unwrap_or(0),
            }],
        }
    }

    #[test]
    fn signed_update_manifest_roundtrip_tamper_expiry_and_sha256() -> Result<(), ConfigError> {
        let key = SigningKey::from_bytes(&[42u8; 32]);
        let manifest = sample_manifest();
        let signed = SignedUpdateManifest::sign_ed25519(&key, &manifest)?;

        let verified = signed.verify_ed25519(&key.verifying_key(), 1_760_000_000)?;
        assert_eq!(verified, manifest);
        assert!(verified.is_newer_than("0.1.0")?);
        assert!(!verified.is_newer_than("0.2.0")?);
        assert!(!verified.is_newer_than("0.3.0")?);

        let art = verified
            .artifact_for_target("x86_64-pc-windows-msvc")
            .unwrap_or_else(|| panic!("expected windows artifact"));
        verify_artifact_sha256(b"rustvnc-test-installer-binary", &art.sha256_hex)?;
        assert!(verify_artifact_sha256(b"tampered-binary", &art.sha256_hex).is_err());

        // Expired manifest rejected.
        assert!(matches!(
            signed.verify_ed25519(&key.verifying_key(), 1_800_000_000),
            Err(ConfigError::PackageExpired { .. })
        ));

        // Tampered manifest rejected.
        let mut tampered = signed.clone();
        tampered.manifest_json = tampered.manifest_json.replace("0.2.0", "9.9.9");
        assert!(matches!(
            tampered.verify_ed25519(&key.verifying_key(), 1_760_000_000),
            Err(ConfigError::InvalidSignature(_))
        ));

        // Insecure http:// URL rejected even if signed.
        let mut insecure = manifest;
        insecure.artifacts[0].url = "http://insecure.example.com/a.msi".to_owned();
        let signed_insecure = SignedUpdateManifest::sign_ed25519(&key, &insecure)?;
        assert!(matches!(
            signed_insecure.verify_ed25519(&key.verifying_key(), 1_760_000_000),
            Err(ConfigError::InvalidValue { .. })
        ));
        Ok(())
    }
}
