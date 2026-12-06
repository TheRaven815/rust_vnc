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
    fn get_fingerprint(&self, host: &str, kind: HostIdentityKind) -> Option<String> {
        self.store
            .get_tofu_fingerprint(host, kind.as_str())
            .ok()
            .flatten()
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

    fn is_unencrypted_allowed(&self, host: &str) -> bool {
        self.store.is_unencrypted_allowed(host).unwrap_or(false)
    }

    fn allow_unencrypted(&self, host: &str) -> Result<(), String> {
        self.store
            .allow_unencrypted(host)
            .map_err(|err| err.to_string())
    }
}
