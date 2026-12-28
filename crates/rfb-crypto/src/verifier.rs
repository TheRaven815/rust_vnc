//! `SecVerifier` — Smart Warning and Trust-On-First-Use (TOFU) host cryptographic identity
//! verification modeled on `RealVNC`'s `SecVerifier` / `identity_check`.

use std::collections::{HashMap, HashSet};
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

    /// Returns the other cryptographic identity family (`X509Certificate` <-> `RsaPublicKey`).
    #[must_use]
    pub const fn other(self) -> Self {
        match self {
            Self::X509Certificate => Self::RsaPublicKey,
            Self::RsaPublicKey => Self::X509Certificate,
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
    /// **CRITICAL MITM WARNING:** `host` was previously trusted with one identity family
    /// (`X.509` or `RSA`), and now presented the other kind!
    IdentityKindChanged {
        /// Canonical `host:port` identifier.
        host: String,
        /// Previously trusted identity family.
        known_kind: HostIdentityKind,
        /// Previously trusted SHA-256 hex fingerprint for `known_kind`.
        known_hex: String,
        /// Newly observed identity family.
        observed_kind: HostIdentityKind,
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
    /// **CRITICAL DOWNGRADE WARNING:** `host` previously completed an encrypted connection,
    /// but now negotiated an unencrypted session.
    EncryptionDowngrade {
        /// Canonical `host:port` identifier.
        host: String,
        /// Negotiated unencrypted security type.
        security_type: SecurityTypeId,
    },
}

/// Persistence interface for trusted host fingerprints (implemented in-memory and by `rfb-config` SQLite).
pub trait HostTrustStore: Send + Sync + fmt::Debug {
    /// Looks up the previously saved SHA-256 hex fingerprint for `(host, kind)`.
    fn get_fingerprint(&self, host: &str, kind: HostIdentityKind)
    -> Result<Option<String>, String>;

    /// Saves or updates the trusted SHA-256 hex fingerprint for `(host, kind)`.
    fn save_fingerprint(
        &self,
        host: &str,
        kind: HostIdentityKind,
        fingerprint: &HostFingerprint,
    ) -> Result<(), String>;

    /// Returns whether the user already acknowledged unencrypted connections to `host`.
    fn is_unencrypted_allowed(&self, host: &str) -> Result<bool, String> {
        let _ = host;
        Ok(false)
    }

    /// Persists acknowledgement for unencrypted connections to `host`.
    fn allow_unencrypted(&self, host: &str) -> Result<(), String> {
        let _ = host;
        Ok(())
    }

    /// Returns whether `host` has evidence of a previous encrypted session.
    ///
    /// By default, a stored X.509 TLS certificate fingerprint counts as encrypted history;
    /// an RSA fingerprint alone does not, because `RA2ne`/`RA2ne256` verify an RSA identity
    /// without post-authentication encryption.
    fn has_encrypted_history(&self, host: &str) -> Result<bool, String> {
        Ok(self
            .get_fingerprint(host, HostIdentityKind::X509Certificate)?
            .is_some())
    }

    /// Persists evidence that `host` completed an encrypted handshake.
    fn record_encrypted_session(&self, host: &str) -> Result<(), String> {
        let _ = host;
        Ok(())
    }
}

/// Thread-safe in-memory [`HostTrustStore`] useful for tests and ephemeral CLI sessions.
#[derive(Debug, Default)]
pub struct InMemoryTrustStore {
    entries: Mutex<HashMap<(String, HostIdentityKind), String>>,
    unencrypted_hosts: Mutex<HashMap<String, bool>>,
    encrypted_hosts: Mutex<HashSet<String>>,
}

impl InMemoryTrustStore {
    /// Creates an empty in-memory TOFU store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl HostTrustStore for InMemoryTrustStore {
    fn get_fingerprint(
        &self,
        host: &str,
        kind: HostIdentityKind,
    ) -> Result<Option<String>, String> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| "in-memory trust store lock poisoned".to_owned())?;
        Ok(guard.get(&(host.to_ascii_lowercase(), kind)).cloned())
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

    fn is_unencrypted_allowed(&self, host: &str) -> Result<bool, String> {
        let guard = self
            .unencrypted_hosts
            .lock()
            .map_err(|_| "in-memory trust store lock poisoned".to_owned())?;
        Ok(guard
            .get(&host.to_ascii_lowercase())
            .copied()
            .unwrap_or(false))
    }

    fn allow_unencrypted(&self, host: &str) -> Result<(), String> {
        let mut guard = self
            .unencrypted_hosts
            .lock()
            .map_err(|_| "in-memory trust store lock poisoned".to_owned())?;
        guard.insert(host.to_ascii_lowercase(), true);
        Ok(())
    }

    fn has_encrypted_history(&self, host: &str) -> Result<bool, String> {
        let key = host.to_ascii_lowercase();
        let has_record = self
            .encrypted_hosts
            .lock()
            .map_err(|_| "in-memory trust store lock poisoned".to_owned())?
            .contains(&key);
        if has_record {
            return Ok(true);
        }
        Ok(self
            .get_fingerprint(host, HostIdentityKind::X509Certificate)?
            .is_some())
    }

    fn record_encrypted_session(&self, host: &str) -> Result<(), String> {
        let mut guard = self
            .encrypted_hosts
            .lock()
            .map_err(|_| "in-memory trust store lock poisoned".to_owned())?;
        guard.insert(host.to_ascii_lowercase());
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
/// - **ALWAYS rejects** changed host identities, identity-kind switches, and encryption downgrades.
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
            VerificationPrompt::IdentityChanged { .. }
            | VerificationPrompt::IdentityKindChanged { .. }
            | VerificationPrompt::EncryptionDowngrade { .. } => TrustDecision::Reject,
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
        let existing =
            self.store
                .get_fingerprint(host, kind)
                .map_err(|err| RfbError::SecurityRejected {
                    reason: format!("failed to read trust store for {host}: {err}"),
                })?;

        if let Some(expected_hex) = existing {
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
            return self.prompt_identity_changed(host, kind, expected_hex, observed);
        }

        let other_kind = kind.other();
        let other_existing = self
            .store
            .get_fingerprint(host, other_kind)
            .map_err(|err| RfbError::SecurityRejected {
                reason: format!("failed to read trust store for {host}: {err}"),
            })?;

        if let Some(known_hex) = other_existing {
            return self.prompt_identity_kind_changed(host, other_kind, &known_hex, kind, observed);
        }

        self.prompt_first_use(host, kind, observed)
    }

    fn prompt_identity_changed(
        &self,
        host: &str,
        kind: HostIdentityKind,
        expected_hex: String,
        observed: HostFingerprint,
    ) -> Result<HostFingerprint, RfbError> {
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
                if let Err(err) = self.store.save_fingerprint(host, kind, &observed) {
                    tracing::warn!(target: "SecVerifier", %err, "Failed to update TOFU fingerprint");
                }
                Ok(observed)
            }
            TrustDecision::Reject => Err(RfbError::DeviceIdentityChanged {
                host: host.to_owned(),
                expected: expected_hex,
                observed: observed.sha256_hex,
            }),
        }
    }

    fn prompt_identity_kind_changed(
        &self,
        host: &str,
        known_kind: HostIdentityKind,
        known_hex: &str,
        observed_kind: HostIdentityKind,
        observed: HostFingerprint,
    ) -> Result<HostFingerprint, RfbError> {
        tracing::warn!(
            target: "SecVerifier",
            %host,
            %known_kind,
            %observed_kind,
            known = %known_hex,
            observed = %observed.sha256_hex,
            "HOST IDENTITY KIND CHANGED — possible MITM attack or security setting change"
        );
        let prompt = VerificationPrompt::IdentityKindChanged {
            host: host.to_owned(),
            known_kind,
            known_hex: known_hex.to_owned(),
            observed_kind,
            observed: observed.clone(),
        };
        match self.callback.verify(&prompt) {
            TrustDecision::AcceptOnce => Ok(observed),
            TrustDecision::AcceptAndTrust => {
                if let Err(err) = self.store.save_fingerprint(host, observed_kind, &observed) {
                    tracing::warn!(target: "SecVerifier", %err, "Failed to save additional TOFU fingerprint");
                }
                Ok(observed)
            }
            TrustDecision::Reject => Err(RfbError::DeviceIdentityChanged {
                host: host.to_owned(),
                expected: format!("{} ({known_hex})", known_kind.as_str()),
                observed: format!("{} ({})", observed_kind.as_str(), observed.sha256_hex),
            }),
        }
    }

    fn prompt_first_use(
        &self,
        host: &str,
        kind: HostIdentityKind,
        observed: HostFingerprint,
    ) -> Result<HostFingerprint, RfbError> {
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

    /// Checks whether an unencrypted RFB session (`None`, `VncAuth`, `Plain`, `RA2ne`) is allowed.
    pub fn verify_unencrypted(
        &self,
        host: &str,
        security_type: SecurityTypeId,
    ) -> Result<(), RfbError> {
        let had_encrypted =
            self.store
                .has_encrypted_history(host)
                .map_err(|err| RfbError::SecurityRejected {
                    reason: format!("failed to read trust store for {host}: {err}"),
                })?;

        if had_encrypted {
            tracing::warn!(
                target: "SecVerifier",
                %host,
                ?security_type,
                "ENCRYPTION DOWNGRADE — host previously completed an encrypted session"
            );
            let prompt = VerificationPrompt::EncryptionDowngrade {
                host: host.to_owned(),
                security_type,
            };
            return match self.callback.verify(&prompt) {
                // Downgrades can never be remembered; AcceptAndTrust behaves as AcceptOnce.
                TrustDecision::AcceptOnce | TrustDecision::AcceptAndTrust => Ok(()),
                TrustDecision::Reject => Err(RfbError::SecurityRejected {
                    reason: format!(
                        "unencrypted {security_type:?} downgrade rejected for previously encrypted host {host}"
                    ),
                }),
            };
        }

        let allowed =
            self.store
                .is_unencrypted_allowed(host)
                .map_err(|err| RfbError::SecurityRejected {
                    reason: format!("failed to read trust store for {host}: {err}"),
                })?;
        if allowed {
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

    /// Records evidence that `host` successfully completed an encrypted handshake.
    pub fn record_encrypted_session(&self, host: &str) {
        if let Err(err) = self.store.record_encrypted_session(host) {
            tracing::warn!(target: "SecVerifier", %host, %err, "Failed to record encrypted session");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct RecordingCallback {
        decision: TrustDecision,
        prompts: Mutex<Vec<VerificationPrompt>>,
    }

    impl RecordingCallback {
        fn new(decision: TrustDecision) -> Self {
            Self {
                decision,
                prompts: Mutex::new(Vec::new()),
            }
        }

        fn take_prompts(&self) -> Vec<VerificationPrompt> {
            let mut guard = self
                .prompts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *guard)
        }
    }

    impl VerificationCallback for RecordingCallback {
        fn verify(&self, prompt: &VerificationPrompt) -> TrustDecision {
            if let Ok(mut guard) = self.prompts.lock() {
                guard.push(prompt.clone());
            }
            self.decision
        }
    }

    #[derive(Debug)]
    struct FailingStore;

    impl HostTrustStore for FailingStore {
        fn get_fingerprint(
            &self,
            _host: &str,
            _kind: HostIdentityKind,
        ) -> Result<Option<String>, String> {
            Err("disk I/O error".to_owned())
        }

        fn save_fingerprint(
            &self,
            _host: &str,
            _kind: HostIdentityKind,
            _fingerprint: &HostFingerprint,
        ) -> Result<(), String> {
            Err("disk I/O error".to_owned())
        }
    }

    #[test]
    fn switching_identity_kind_raises_distinct_prompt_and_auto_tofu_rejects()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(InMemoryTrustStore::new());
        let auto = SecVerifier::new(
            Arc::clone(&store) as _,
            Arc::new(AutoTofuCallback::default()),
        );

        let x509_fp =
            auto.verify_host_identity("srv:5900", HostIdentityKind::X509Certificate, b"cert-v1")?;

        // AutoTofuCallback must reject switching to RSA on the same host with DeviceIdentityChanged.
        let err = auto.verify_host_identity("srv:5900", HostIdentityKind::RsaPublicKey, b"rsa-v1");
        assert!(matches!(err, Err(RfbError::DeviceIdentityChanged { .. })));

        // Interactive callback receives IdentityKindChanged with both kinds & fingerprints.
        let cb_once = Arc::new(RecordingCallback::new(TrustDecision::AcceptOnce));
        let v_once = SecVerifier::new(Arc::clone(&store) as _, Arc::clone(&cb_once) as _);
        let rsa_fp =
            v_once.verify_host_identity("srv:5900", HostIdentityKind::RsaPublicKey, b"rsa-v1")?;
        let prompts = cb_once.take_prompts();
        assert_eq!(prompts.len(), 1);
        assert_eq!(
            prompts[0],
            VerificationPrompt::IdentityKindChanged {
                host: "srv:5900".to_owned(),
                known_kind: HostIdentityKind::X509Certificate,
                known_hex: x509_fp.sha256_hex.clone(),
                observed_kind: HostIdentityKind::RsaPublicKey,
                observed: rsa_fp.clone(),
            }
        );
        // AcceptOnce must NOT store the new kind.
        assert_eq!(
            store
                .get_fingerprint("srv:5900", HostIdentityKind::RsaPublicKey)
                .ok()
                .flatten(),
            None
        );

        // AcceptAndTrust stores the new kind in addition while keeping the old kind intact.
        let cb_trust = Arc::new(RecordingCallback::new(TrustDecision::AcceptAndTrust));
        let v_trust = SecVerifier::new(Arc::clone(&store) as _, cb_trust);
        let _ =
            v_trust.verify_host_identity("srv:5900", HostIdentityKind::RsaPublicKey, b"rsa-v1")?;
        assert_eq!(
            store
                .get_fingerprint("srv:5900", HostIdentityKind::X509Certificate)
                .ok()
                .flatten(),
            Some(x509_fp.sha256_hex)
        );
        assert_eq!(
            store
                .get_fingerprint("srv:5900", HostIdentityKind::RsaPublicKey)
                .ok()
                .flatten(),
            Some(rsa_fp.sha256_hex)
        );
        Ok(())
    }

    #[test]
    fn failing_store_lookup_never_falls_back_to_first_use() {
        let cb = Arc::new(RecordingCallback::new(TrustDecision::AcceptAndTrust));
        let verifier = SecVerifier::new(Arc::new(FailingStore), Arc::clone(&cb) as _);
        let res =
            verifier.verify_host_identity("srv:5900", HostIdentityKind::X509Certificate, b"cert");
        assert!(matches!(res, Err(RfbError::SecurityRejected { .. })));
        assert_eq!(
            cb.take_prompts(),
            [],
            "callback must not be asked for FirstUse when the store lookup failed"
        );
    }

    #[test]
    fn encryption_downgrade_overrides_old_approval_and_cannot_be_remembered()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(InMemoryTrustStore::new());
        // Host had an older unencrypted approval, then completed an encrypted RA256 session.
        store.allow_unencrypted("host:5900")?;
        let auto = SecVerifier::new(
            Arc::clone(&store) as _,
            Arc::new(AutoTofuCallback {
                allow_unencrypted: true,
            }),
        );
        // Before encrypted history, old approval allows unencrypted.
        assert!(
            auto.verify_unencrypted("host:5900", SecurityTypeId::VncAuth)
                .is_ok()
        );

        // Record real encrypted session evidence.
        auto.record_encrypted_session("host:5900");

        // AutoTofuCallback must reject downgrade even with allow_unencrypted=true and old approval.
        let err = auto.verify_unencrypted("host:5900", SecurityTypeId::VncAuth);
        assert!(matches!(err, Err(RfbError::SecurityRejected { .. })));

        // Even if a callback returns AcceptAndTrust, downgrade prompt is shown every time.
        let cb = Arc::new(RecordingCallback::new(TrustDecision::AcceptAndTrust));
        let interactive = SecVerifier::new(Arc::clone(&store) as _, Arc::clone(&cb) as _);
        interactive.verify_unencrypted("host:5900", SecurityTypeId::VncAuth)?;
        interactive.verify_unencrypted("host:5900", SecurityTypeId::VncAuth)?;
        let prompts = cb.take_prompts();
        assert_eq!(prompts.len(), 2);
        assert!(matches!(
            prompts[0],
            VerificationPrompt::EncryptionDowngrade {
                security_type: SecurityTypeId::VncAuth,
                ..
            }
        ));
        assert!(matches!(
            prompts[1],
            VerificationPrompt::EncryptionDowngrade { .. }
        ));
        Ok(())
    }

    #[test]
    fn ra2ne_rsa_identity_does_not_trigger_false_downgrade_while_x509_does()
    -> Result<(), Box<dyn std::error::Error>> {
        let store = Arc::new(InMemoryTrustStore::new());
        let cb = Arc::new(RecordingCallback::new(TrustDecision::AcceptAndTrust));
        let verifier = SecVerifier::new(Arc::clone(&store) as _, Arc::clone(&cb) as _);

        // First RA2ne connection stores RSA fingerprint first, then checks verify_unencrypted.
        let _ = verifier.verify_host_identity(
            "ra2ne:5900",
            HostIdentityKind::RsaPublicKey,
            b"rsa-ra2ne",
        )?;
        verifier.verify_unencrypted("ra2ne:5900", SecurityTypeId::Ra2ne)?;
        let prompts = cb.take_prompts();
        assert_eq!(prompts.len(), 2);
        assert!(matches!(prompts[0], VerificationPrompt::FirstUse { .. }));
        assert!(matches!(
            prompts[1],
            VerificationPrompt::UnencryptedConnection {
                security_type: SecurityTypeId::Ra2ne,
                ..
            }
        ));

        // Second RA2ne connection uses the remembered approval without prompting again.
        verifier.verify_unencrypted("ra2ne:5900", SecurityTypeId::Ra2ne)?;
        assert_eq!(cb.take_prompts(), []);

        // An existing X.509 certificate row proves TLS even without a separate encrypted_hosts row.
        let legacy_fp = HostFingerprint::from_bytes(b"legacy-x509-cert");
        store.save_fingerprint(
            "tls-host:5900",
            HostIdentityKind::X509Certificate,
            &legacy_fp,
        )?;
        verifier.verify_unencrypted("tls-host:5900", SecurityTypeId::VncAuth)?;
        let tls_prompts = cb.take_prompts();
        assert_eq!(tls_prompts.len(), 1);
        assert!(matches!(
            tls_prompts[0],
            VerificationPrompt::EncryptionDowngrade { .. }
        ));
        Ok(())
    }
}
