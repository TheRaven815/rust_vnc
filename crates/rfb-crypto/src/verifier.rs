//! `SecVerifier` — Smart Warning and Trust-On-First-Use (TOFU) host cryptographic identity
//! verification modeled on `RealVNC`'s `SecVerifier` / `identity_check`.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use rfb_core::{RfbError, SecurityTypeId};
use sha2::{Digest, Sha256};

/// 64-word deterministic phonetic vocabulary for human-readable host identity digests
/// (6 bits per word -> 6 words = 36 bits of quick visual verification alongside full SHA-256).
const WORD_LIST: [&str; 64] = [
    "amber", "anchor", "atlas", "aurora", "badger", "beacon", "birch", "bison", "canyon", "cedar",
    "cobalt", "comet", "compass", "coral", "crane", "crystal", "delta", "dolphin", "eagle",
    "emerald", "falcon", "fern", "fjord", "flint", "forest", "galaxy", "glacier", "granite",
    "harbor", "hazel", "horizon", "ivory", "jasper", "juniper", "kestrel", "lagoon", "lantern",
    "laurel", "lotus", "lynx", "maple", "meadow", "meteor", "nebula", "oak", "obsidian", "olive",
    "onyx", "opal", "orchid", "osprey", "otter", "pebble", "phoenix", "pine", "prism", "quartz",
    "raven", "redwood", "river", "saffron", "sierra", "spruce", "zephyr",
];

/// Cryptographic key/certificate family observed from the remote VNC server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostIdentityKind {
    /// `VeNCrypt` TLS X.509 end-entity certificate (DER bytes).
    X509Certificate,
    /// `RA2` / `RA256` RSA server public key (`key_bits || modulus || exponent`).
    RsaPublicKey,
}

impl HostIdentityKind {
    /// Canonical string identifier stored in TOFU databases.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X509Certificate => "x509",
            Self::RsaPublicKey => "rsa",
        }
    }
}

impl fmt::Display for HostIdentityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X509Certificate => f.write_str("X.509 TLS Certificate"),
            Self::RsaPublicKey => f.write_str("RSA Public Key (RA2/RA256)"),
        }
    }
}

/// SHA-256 fingerprint + human-readable catchphrase word digest of a remote host key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostFingerprint {
    /// Raw 32-byte SHA-256 digest.
    pub digest: [u8; 32],
    /// Colon-separated uppercase hex string (e.g. `AB:CD:...`).
    pub sha256_hex: String,
    /// Human-readable 6-word digest for quick visual comparison (`RealVNC` signature style).
    pub words: String,
}

impl HostFingerprint {
    /// Computes the [`HostFingerprint`] from raw public key or X.509 DER bytes.
    #[must_use]
    pub fn from_bytes(raw: &[u8]) -> Self {
        let hash = Sha256::digest(raw);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&hash);
        Self::from_digest(digest)
    }

    /// Constructs a [`HostFingerprint`] from an existing 32-byte SHA-256 digest.
    #[must_use]
    pub fn from_digest(digest: [u8; 32]) -> Self {
        let mut hex_out = String::with_capacity(32 * 3 - 1);
        for (idx, byte) in digest.iter().enumerate() {
            if idx > 0 {
                hex_out.push(':');
            }
            let _ = fmt::Write::write_fmt(&mut hex_out, format_args!("{byte:02X}"));
        }

        let words = [
            WORD_LIST[usize::from(digest[0] & 0x3F)],
            WORD_LIST[usize::from(digest[1] & 0x3F)],
            WORD_LIST[usize::from(digest[2] & 0x3F)],
            WORD_LIST[usize::from(digest[3] & 0x3F)],
            WORD_LIST[usize::from(digest[4] & 0x3F)],
            WORD_LIST[usize::from(digest[5] & 0x3F)],
        ]
        .join("-");

        Self {
            digest,
            sha256_hex: hex_out,
            words,
        }
    }
}

impl fmt::Display for HostFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.words, self.sha256_hex)
    }
}

/// User or policy decision in response to a [`VerificationPrompt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustDecision {
    /// Allow this single session without persisting the fingerprint.
    AcceptOnce,
    /// Allow and persist the host fingerprint (or unencrypted exception) into the trust store.
    AcceptAndTrust,
    /// Abort the connection immediately.
    Reject,
}

/// Interactive security prompt surfaced by [`SecVerifier`] when manual approval is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationPrompt {
    /// First time connecting to `host` with a cryptographic identity.
    FirstUse {
        /// Canonical `host:port` identifier.
        host: String,
        /// Certificate or RSA key family.
        kind: HostIdentityKind,
        /// Observed fingerprint.
        fingerprint: HostFingerprint,
    },
    /// **CRITICAL MITM WARNING:** `host` presented a different key than previously trusted!
    IdentityChanged {
        /// Canonical `host:port` identifier.
        host: String,
        /// Certificate or RSA key family.
        kind: HostIdentityKind,
        /// Previously trusted SHA-256 hex fingerprint.
        expected_hex: String,
        /// Newly observed fingerprint.
        observed: HostFingerprint,
    },
    /// Server negotiated an unencrypted session (`None`, `VncAuth`, `Plain`, `RA2ne`, `RA2ne256`).
    UnencryptedConnection {
        /// Canonical `host:port` identifier.
        host: String,
        /// Negotiated unencrypted security type.
        security_type: SecurityTypeId,
    },
}

/// Persistence interface for trusted host fingerprints (implemented in-memory and by `rfb-config` SQLite).
pub trait HostTrustStore: Send + Sync + fmt::Debug {
    /// Looks up the previously saved SHA-256 hex fingerprint for `(host, kind)`.
    fn get_fingerprint(&self, host: &str, kind: HostIdentityKind) -> Option<String>;

    /// Saves or updates the trusted SHA-256 hex fingerprint for `(host, kind)`.
    fn save_fingerprint(
        &self,
        host: &str,
        kind: HostIdentityKind,
        fingerprint: &HostFingerprint,
    ) -> Result<(), String>;

    /// Returns whether the user already acknowledged unencrypted connections to `host`.
    fn is_unencrypted_allowed(&self, host: &str) -> bool {
        let _ = host;
        false
    }

    /// Persists one-time acknowledgement for unencrypted connections to `host`.
    fn allow_unencrypted(&self, host: &str) -> Result<(), String> {
        let _ = host;
        Ok(())
    }
}

/// Thread-safe in-memory [`HostTrustStore`] useful for tests and ephemeral CLI sessions.
#[derive(Debug, Default)]
pub struct InMemoryTrustStore {
    entries: Mutex<HashMap<(String, HostIdentityKind), String>>,
    unencrypted_hosts: Mutex<HashMap<String, bool>>,
}

impl InMemoryTrustStore {
    /// Creates an empty in-memory TOFU store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl HostTrustStore for InMemoryTrustStore {
    fn get_fingerprint(&self, host: &str, kind: HostIdentityKind) -> Option<String> {
        self.entries
            .lock()
            .ok()?
            .get(&(host.to_ascii_lowercase(), kind))
            .cloned()
    }

    fn save_fingerprint(
        &self,
        host: &str,
        kind: HostIdentityKind,
        fingerprint: &HostFingerprint,
    ) -> Result<(), String> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| "in-memory trust store lock poisoned".to_owned())?;
        guard.insert(
            (host.to_ascii_lowercase(), kind),
            fingerprint.sha256_hex.clone(),
        );
        Ok(())
    }

    fn is_unencrypted_allowed(&self, host: &str) -> bool {
        self.unencrypted_hosts
            .lock()
            .ok()
            .and_then(|g| g.get(&host.to_ascii_lowercase()).copied())
            .unwrap_or(false)
    }

    fn allow_unencrypted(&self, host: &str) -> Result<(), String> {
        let mut guard = self
            .unencrypted_hosts
            .lock()
            .map_err(|_| "in-memory trust store lock poisoned".to_owned())?;
        guard.insert(host.to_ascii_lowercase(), true);
        Ok(())
    }
}

/// Callback invoked by [`SecVerifier`] whenever user confirmation is needed.
pub trait VerificationCallback: Send + Sync + fmt::Debug {
    /// Evaluates a [`VerificationPrompt`] and returns the user's [`TrustDecision`].
    fn verify(&self, prompt: &VerificationPrompt) -> TrustDecision;
}

/// Default TOFU callback for non-interactive/CLI flows:
/// - Automatically accepts & trusts first-use fingerprints (`AcceptAndTrust`).
/// - **ALWAYS rejects** changed host identities (`DeviceIdentityChanged` MITM protection!).
/// - Accepts unencrypted warnings when `allow_unencrypted` is `true`, otherwise rejects.
#[derive(Debug, Clone, Copy)]
pub struct AutoTofuCallback {
    /// Whether unencrypted sessions (`None` / `VncAuth` / `Plain` / `RA2ne`) are permitted.
    pub allow_unencrypted: bool,
}

impl Default for AutoTofuCallback {
    fn default() -> Self {
        Self {
            allow_unencrypted: true,
        }
    }
}

impl VerificationCallback for AutoTofuCallback {
    fn verify(&self, prompt: &VerificationPrompt) -> TrustDecision {
        match prompt {
            VerificationPrompt::FirstUse { .. } => TrustDecision::AcceptAndTrust,
            VerificationPrompt::IdentityChanged { .. } => TrustDecision::Reject,
            VerificationPrompt::UnencryptedConnection { .. } => {
                if self.allow_unencrypted {
                    TrustDecision::AcceptOnce
                } else {
                    TrustDecision::Reject
                }
            }
        }
    }
}

/// `SecVerifier` — coordinates TOFU storage, MITM change detection, and unencrypted warnings.
#[derive(Debug, Clone)]
pub struct SecVerifier {
    store: Arc<dyn HostTrustStore>,
    callback: Arc<dyn VerificationCallback>,
}

impl SecVerifier {
    /// Constructs a new [`SecVerifier`] backed by `store` and `callback`.
    #[must_use]
    pub fn new(store: Arc<dyn HostTrustStore>, callback: Arc<dyn VerificationCallback>) -> Self {
        Self { store, callback }
    }

    /// Constructs a default in-memory TOFU verifier (trusts first use, blocks MITM key changes).
    #[must_use]
    pub fn default_tofu() -> Self {
        Self::new(
            Arc::new(InMemoryTrustStore::new()),
            Arc::new(AutoTofuCallback::default()),
        )
    }

    /// Verifies a remote host's cryptographic identity (`X.509` cert DER or `RA2` RSA public key).
    pub fn verify_host_identity(
        &self,
        host: &str,
        kind: HostIdentityKind,
        raw_identity: &[u8],
    ) -> Result<HostFingerprint, RfbError> {
        let observed = HostFingerprint::from_bytes(raw_identity);

        if let Some(expected_hex) = self.store.get_fingerprint(host, kind) {
            if expected_hex.eq_ignore_ascii_case(&observed.sha256_hex) {
                tracing::debug!(
                    target: "SecVerifier",
                    %host,
                    %kind,
                    words = %observed.words,
                    "Host identity matched trusted TOFU record"
                );
                return Ok(observed);
            }

            tracing::warn!(
                target: "SecVerifier",
                %host,
                %kind,
                expected = %expected_hex,
                observed = %observed.sha256_hex,
                "HOST IDENTITY CHANGED — possible MITM attack"
            );

            let prompt = VerificationPrompt::IdentityChanged {
                host: host.to_owned(),
                kind,
                expected_hex: expected_hex.clone(),
                observed: observed.clone(),
            };
            match self.callback.verify(&prompt) {
                TrustDecision::AcceptOnce => Ok(observed),
                TrustDecision::AcceptAndTrust => {
                    let _ = self.store.save_fingerprint(host, kind, &observed);
                    Ok(observed)
                }
                TrustDecision::Reject => Err(RfbError::DeviceIdentityChanged {
                    host: host.to_owned(),
                    expected: expected_hex,
                    observed: observed.sha256_hex,
                }),
            }
        } else {
            tracing::info!(
                target: "SecVerifier",
                %host,
                %kind,
                words = %observed.words,
                sha256 = %observed.sha256_hex,
                "New host identity observed (TOFU)"
            );
            let prompt = VerificationPrompt::FirstUse {
                host: host.to_owned(),
                kind,
                fingerprint: observed.clone(),
            };
            match self.callback.verify(&prompt) {
                TrustDecision::AcceptOnce => Ok(observed),
                TrustDecision::AcceptAndTrust => {
                    if let Err(err) = self.store.save_fingerprint(host, kind, &observed) {
                        tracing::warn!(target: "SecVerifier", %err, "Failed to persist TOFU fingerprint");
                    }
                    Ok(observed)
                }
                TrustDecision::Reject => Err(RfbError::SecurityRejected {
                    reason: format!("user rejected new host identity for {host}"),
                }),
            }
        }
    }

    /// Checks whether an unencrypted RFB session (`None`, `VncAuth`, `Plain`, `RA2ne`) is allowed.
    pub fn verify_unencrypted(
        &self,
        host: &str,
        security_type: SecurityTypeId,
    ) -> Result<(), RfbError> {
        if self.store.is_unencrypted_allowed(host) {
            return Ok(());
        }
        let prompt = VerificationPrompt::UnencryptedConnection {
            host: host.to_owned(),
            security_type,
        };
        match self.callback.verify(&prompt) {
            TrustDecision::AcceptOnce => Ok(()),
            TrustDecision::AcceptAndTrust => {
                if let Err(err) = self.store.allow_unencrypted(host) {
                    tracing::warn!(target: "SecVerifier", %err, "Failed to save unencrypted preference");
                }
                Ok(())
            }
            TrustDecision::Reject => Err(RfbError::SecurityRejected {
                reason: format!("unencrypted {security_type:?} session rejected for {host}"),
            }),
        }
    }
}
