//! Error types for `rfb-server`.

use rfb_core::RfbError;
use thiserror::Error;

/// Top-level error type returned by `rfb-server` operations.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Core RFB wire/protocol/crypto error.
    #[error(transparent)]
    Rfb(#[from] RfbError),
    /// Standard I/O failure.
    #[error("server I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Screen capture subsystem error.
    #[error("screen capture error: {0}")]
    Capture(String),
    /// Input injection subsystem error.
    #[error("input injection error: {0}")]
    Input(String),
    /// TLS certificate or key setup failure.
    #[error("TLS configuration error: {0}")]
    Tls(String),
    /// Client connection rejected by host policy, viewer cap, or interactive approval dialog.
    #[error("connection rejected: {0}")]
    Rejected(String),
    /// Server configuration that must not be started.
    #[error("invalid server configuration: {0}")]
    Config(String),
    /// Broker IPC / Windows Service error.
    #[error("broker/service error: {0}")]
    Broker(String),
    /// Inbound Cloud / Code Connect error.
    #[error("cloud inbound error: {0}")]
    Cloud(String),
}
