//! Signed configuration package (`.pkg`) verifier (`Ed25519` + `RSA-PSS-SHA256` + `ExpiryTime`).
//!
//! Modeled on `RealVNC`'s signed bootstrap/policy `.pkg` bundles so enterprise or cloud
//! configuration overrides can be authenticated against an embedded public key before
//! applying them at [`crate::ConfigPriority::AdminCloud`].

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rsa::pss::{
    BlindedSigningKey, Signature as RsaPssSignature, VerifyingKey as RsaPssVerifyingKey,
};
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use time::OffsetDateTime;

use crate::ConfigError;

/// Supported cryptographic signature algorithms for signed `.pkg` bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// Modern `Ed25519` signature (recommended default).
    Ed25519,
    /// `RSA-PSS` with `SHA-256` (compatible with existing PKI / `RealVNC`-style RSA roots).
    RsaPssSha256,
}

/// Signed configuration package envelope with `ExpiryTime`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedConfigPackage {
    /// Package format version (`1`).
    pub version: u32,
    /// Expiration timestamp (`ExpiryTime`, UTC unix seconds).
    pub expires_unix: i64,
    /// Signature algorithm used over the canonical signing message.
    pub algorithm: SignatureAlgorithm,
    /// UTF-8 TOML or JSON configuration payload.
    pub payload: String,
    /// Base64-encoded cryptographic signature.
    pub signature_b64: String,
}

impl SignedConfigPackage {
    /// Canonical byte message covered by the cryptographic signature (binds version + expiry + payload).
    #[must_use]
    pub fn canonical_signing_bytes(version: u32, expires_unix: i64, payload: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + payload.len());
        out.extend_from_slice(b"RUSTVNC-PKG-V1\n");
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&expires_unix.to_be_bytes());
        out.extend_from_slice(payload.as_bytes());
        out
    }

    /// Creates and signs a `.pkg` bundle using an `Ed25519` [`SigningKey`].
    #[must_use]
    pub fn sign_ed25519(
        signing_key: &SigningKey,
        payload: impl Into<String>,
        expires_unix: i64,
    ) -> Self {
        let payload = payload.into();
        let msg = Self::canonical_signing_bytes(1, expires_unix, &payload);
        let sig: Ed25519Signature = signing_key.sign(&msg);
        Self {
            version: 1,
            expires_unix,
            algorithm: SignatureAlgorithm::Ed25519,
            payload,
            signature_b64: BASE64.encode(sig.to_bytes()),
        }
    }

    /// Creates and signs a `.pkg` bundle using an `RSA-PSS-SHA256` [`RsaPrivateKey`].
    pub fn sign_rsa_pss_sha256(
        private_key: &RsaPrivateKey,
        payload: impl Into<String>,
        expires_unix: i64,
    ) -> Result<Self, ConfigError> {
        let payload = payload.into();
        let msg = Self::canonical_signing_bytes(1, expires_unix, &payload);
        let signer = BlindedSigningKey::<Sha256>::new(private_key.clone());
        let mut rng = rand::thread_rng();
        let sig = signer.sign_with_rng(&mut rng, &msg);
        Ok(Self {
            version: 1,
            expires_unix,
            algorithm: SignatureAlgorithm::RsaPssSha256,
            payload,
            signature_b64: BASE64.encode(sig.to_bytes()),
        })
    }

    /// Verifies expiry against `now_unix` and authenticates the `Ed25519` signature.
    pub fn verify_ed25519(
        &self,
        verifying_key: &VerifyingKey,
        now_unix: i64,
    ) -> Result<&str, ConfigError> {
        self.check_common(SignatureAlgorithm::Ed25519, now_unix)?;
        let sig_bytes = BASE64
            .decode(&self.signature_b64)
            .map_err(|err| ConfigError::InvalidSignature(format!("invalid base64: {err}")))?;
        let sig = Ed25519Signature::from_slice(&sig_bytes)
            .map_err(|err| ConfigError::InvalidSignature(format!("invalid Ed25519 sig: {err}")))?;
        let msg = Self::canonical_signing_bytes(self.version, self.expires_unix, &self.payload);
        verifying_key
            .verify(&msg, &sig)
            .map_err(|_| ConfigError::InvalidSignature("Ed25519 verification failed".to_owned()))?;
        Ok(&self.payload)
    }

    /// Verifies expiry against `now_unix` and authenticates the `RSA-PSS-SHA256` signature.
    pub fn verify_rsa_pss_sha256(
        &self,
        public_key: &RsaPublicKey,
        now_unix: i64,
    ) -> Result<&str, ConfigError> {
        self.check_common(SignatureAlgorithm::RsaPssSha256, now_unix)?;
        let sig_bytes = BASE64
            .decode(&self.signature_b64)
            .map_err(|err| ConfigError::InvalidSignature(format!("invalid base64: {err}")))?;
        let sig = RsaPssSignature::try_from(sig_bytes.as_slice())
            .map_err(|err| ConfigError::InvalidSignature(format!("invalid RSA-PSS sig: {err}")))?;
        let verifier = RsaPssVerifyingKey::<Sha256>::new(public_key.clone());
        let msg = Self::canonical_signing_bytes(self.version, self.expires_unix, &self.payload);
        verifier.verify(&msg, &sig).map_err(|_| {
            ConfigError::InvalidSignature("RSA-PSS-SHA256 verification failed".to_owned())
        })?;
        Ok(&self.payload)
    }

    /// Verifies using the current UTC wall clock.
    pub fn verify_ed25519_now(&self, verifying_key: &VerifyingKey) -> Result<&str, ConfigError> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        self.verify_ed25519(verifying_key, now)
    }

    fn check_common(
        &self,
        expected_alg: SignatureAlgorithm,
        now_unix: i64,
    ) -> Result<(), ConfigError> {
        if self.version != 1 {
            return Err(ConfigError::InvalidSignature(format!(
                "unsupported .pkg version {}",
                self.version
            )));
        }
        if self.algorithm != expected_alg {
            return Err(ConfigError::InvalidSignature(format!(
                "algorithm mismatch: expected {expected_alg:?}, got {:?}",
                self.algorithm
            )));
        }
        if now_unix >= self.expires_unix {
            return Err(ConfigError::PackageExpired {
                expires_unix: self.expires_unix,
            });
        }
        Ok(())
    }
}
