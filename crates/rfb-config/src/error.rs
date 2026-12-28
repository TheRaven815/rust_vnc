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

    /// OS keyring service is unavailable (e.g. no Secret Service daemon on Linux).
    #[error("OS keyring unavailable: {0}")]
    KeyringUnavailable(String),

    /// Master password vault is currently locked (or timed out).
    #[error("master password vault is locked")]
    VaultLocked,

    /// Master password vault file does not exist on disk.
    #[error("master password vault file does not exist")]
    VaultNotFound,

    /// Master password vault file already exists and cannot be overwritten by initialization.
    #[error("master password vault already exists")]
    VaultAlreadyExists,

    /// Master password vault uses an unsupported file format version.
    #[error("unsupported master password vault version {0}")]
    VaultUnsupportedVersion(u32),

    /// Master password was wrong or the vault ciphertext/payload failed authentication.
    #[error("wrong master password or damaged vault file")]
    VaultWrongPasswordOrCorrupt,

    /// Vault file header, size, or KDF parameters are outside allowed bounds.
    #[error("invalid master password vault file or parameters: {0}")]
    VaultInvalidParameters(String),

    /// Vault file was modified, re-keyed, or removed by another process and could not be decrypted.
    #[error("master password vault changed externally; unlock again")]
    VaultExternallyChanged,

    /// Saving passwords is disabled by configuration (`RememberPasswords = false`).
    #[error("saving passwords is disabled by configuration")]
    RememberPasswordsDisabled,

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
