//! Error types for `rfb-config`.

use thiserror::Error;

/// Errors returned by configuration registry, SQLite storage, `.vnc` parser, secret vault,
/// and signed `.pkg` verification.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Parameter is not registered in the schema.
    #[error("unknown config parameter: {0}")]
    UnknownParameter(String),

    /// Parameter value failed type or range validation.
    #[error("invalid value for config parameter '{key}': {reason}")]
    InvalidValue {
        /// Parameter key.
        key: String,
        /// Validation failure description.
        reason: String,
    },

    /// Failed to parse TOML or `.vnc` configuration content.
    #[error("configuration parse error: {0}")]
    Parse(String),

    /// SQLite database error.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// Filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// OS keyring or master-password vault error.
    #[error("secret storage error: {0}")]
    Secret(String),

    /// Master password vault is currently locked (or timed out).
    #[error("master password vault is locked")]
    VaultLocked,

    /// Signed `.pkg` signature is invalid or untrusted.
    #[error("invalid config package signature: {0}")]
    InvalidSignature(String),

    /// Signed `.pkg` has passed its `ExpiryTime`.
    #[error("config package expired at unix timestamp {expires_unix}")]
    PackageExpired {
        /// Package expiration timestamp (UTC unix seconds).
        expires_unix: i64,
    },
}
