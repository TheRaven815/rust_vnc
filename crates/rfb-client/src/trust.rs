//! Adapter bridging `rfb-config`'s persistent SQLite [`AppStore`] to `rfb-crypto`'s [`HostTrustStore`].

use std::sync::Arc;

use rfb_config::AppStore;
use rfb_crypto::{HostFingerprint, HostIdentityKind, HostTrustStore};

/// Persistent TOFU trust store backed by [`AppStore`] SQLite tables.
#[derive(Debug, Clone)]
pub struct SqliteTrustStore {
    store: Arc<AppStore>,
}

impl SqliteTrustStore {
    /// Wraps an existing [`AppStore`] handle.
    #[must_use]
    pub const fn new(store: Arc<AppStore>) -> Self {
        Self { store }
    }
}

impl HostTrustStore for SqliteTrustStore {
    fn get_fingerprint(
        &self,
        host: &str,
        kind: HostIdentityKind,
    ) -> Result<Option<String>, String> {
        self.store
            .get_tofu_fingerprint(host, kind.as_str())
            .map_err(|err| err.to_string())
    }

    fn save_fingerprint(
        &self,
        host: &str,
        kind: HostIdentityKind,
        fingerprint: &HostFingerprint,
    ) -> Result<(), String> {
        self.store
            .save_tofu_fingerprint(
                host,
                kind.as_str(),
                &fingerprint.sha256_hex,
                &fingerprint.words,
            )
            .map_err(|err| err.to_string())
    }

    fn is_unencrypted_allowed(&self, host: &str) -> Result<bool, String> {
        self.store
            .is_unencrypted_allowed(host)
            .map_err(|err| err.to_string())
    }

    fn allow_unencrypted(&self, host: &str) -> Result<(), String> {
        self.store
            .allow_unencrypted(host)
            .map_err(|err| err.to_string())
    }

    fn has_encrypted_history(&self, host: &str) -> Result<bool, String> {
        self.store
            .has_encrypted_host(host)
            .map_err(|err| err.to_string())
    }

    fn record_encrypted_session(&self, host: &str) -> Result<(), String> {
        self.store
            .record_encrypted_host(host)
            .map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rfb_core::SecurityTypeId;
    use rfb_crypto::{
        AutoTofuCallback, SecVerifier, TrustDecision, VerificationCallback, VerificationPrompt,
    };

    use super::*;

    #[derive(Debug)]
    struct CaptureCb {
        decision: TrustDecision,
        prompts: Mutex<Vec<VerificationPrompt>>,
    }

    impl CaptureCb {
        fn new(decision: TrustDecision) -> Self {
            Self {
                decision,
                prompts: Mutex::new(Vec::new()),
            }
        }

        fn take(&self) -> Vec<VerificationPrompt> {
            let mut g = self
                .prompts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *g)
        }
    }

    impl VerificationCallback for CaptureCb {
        fn verify(&self, prompt: &VerificationPrompt) -> TrustDecision {
            if let Ok(mut g) = self.prompts.lock() {
                g.push(prompt.clone());
            }
            self.decision
        }
    }

    #[test]
    fn sqlite_trust_store_handles_downgrade_and_reset_cleanly() -> Result<(), String> {
        let app_store = Arc::new(AppStore::open_in_memory().map_err(|e| e.to_string())?);
        let trust = Arc::new(SqliteTrustStore::new(Arc::clone(&app_store)));
        let cb = Arc::new(CaptureCb::new(TrustDecision::AcceptAndTrust));
        let verifier = SecVerifier::new(Arc::clone(&trust) as _, Arc::clone(&cb) as _);

        // 1. RA2ne first connection stores RSA key and unencrypted approval without downgrade warning.
        verifier
            .verify_host_identity("ra2ne.local:5900", HostIdentityKind::RsaPublicKey, b"rsa-1")
            .map_err(|e| e.to_string())?;
        verifier
            .verify_unencrypted("ra2ne.local:5900", SecurityTypeId::Ra2ne)
            .map_err(|e| e.to_string())?;
        let prompts = cb.take();
        assert_eq!(prompts.len(), 2);
        assert!(matches!(prompts[0], VerificationPrompt::FirstUse { .. }));
        assert!(matches!(
            prompts[1],
            VerificationPrompt::UnencryptedConnection { .. }
        ));

        // 2. Subsequent encrypted connection on same host records encrypted history.
        verifier.record_encrypted_session("ra2ne.local:5900");

        // 3. AutoTofu rejects downgrade even though unencrypted approval still exists in SQLite.
        let auto = SecVerifier::new(
            Arc::clone(&trust) as _,
            Arc::new(AutoTofuCallback {
                allow_unencrypted: true,
            }),
        );
        assert!(
            auto.verify_unencrypted("ra2ne.local:5900", SecurityTypeId::Ra2ne)
                .is_err()
        );

        // 4. Removing the host's identity clears encrypted evidence so user can start over.
        app_store
            .delete_tofu_identity("ra2ne.local:5900", "rsa")
            .map_err(|e| e.to_string())?;
        app_store
            .delete_unencrypted_approval("ra2ne.local:5900")
            .map_err(|e| e.to_string())?;
        assert!(
            !app_store
                .has_encrypted_host("ra2ne.local:5900")
                .map_err(|e| e.to_string())?
        );
        verifier
            .verify_unencrypted("ra2ne.local:5900", SecurityTypeId::VncAuth)
            .map_err(|e| e.to_string())?;
        let reset_prompts = cb.take();
        assert_eq!(reset_prompts.len(), 1);
        assert!(matches!(
            reset_prompts[0],
            VerificationPrompt::UnencryptedConnection { .. }
        ));
        Ok(())
    }
}
