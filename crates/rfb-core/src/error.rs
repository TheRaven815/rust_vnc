//! Comprehensive RFB error types and `RealVNC`-style `CloseReason` catalog.

use std::fmt;
use thiserror::Error;

/// Semantic reason why an RFB session was terminated (`RealVNC` `ConnClose` catalog).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReason {
    /// Clean user-initiated disconnect.
    UserDisconnect,
    /// Remote peer closed the connection gracefully.
    RemoteDisconnect,
    /// Server offered zero security types or none supported by client policy.
    NoSecurityTypes,
    /// Authentication credentials were rejected by the server.
    AuthFailed,
    /// Server rejected connection due to too many failed authentication attempts.
    TooManyAttempts,
    /// Peer violated the RFB wire protocol framing or invariants.
    ProtocolViolation,
    /// Peer advertised an unsupported RFB protocol version.
    UnsupportedVersion,
    /// Peer sent an encoding ID that the client did not advertise or cannot decode.
    UnsupportedEncoding,
    /// Network or handshake operation exceeded its configured timeout.
    Timeout,
    /// Decompressed payload exceeded the defensive safety cap (decompression bomb protection).
    DecompressionLimitExceeded,
    /// Framebuffer dimensions or rectangle bounds exceeded safety limits.
    BoundsExceeded,
    /// Remote host cryptographic identity changed unexpectedly (possible MITM).
    DeviceIdentityChanged,
    /// User rejected the remote host identity or unencrypted connection warning.
    SecurityRejected,
    /// Underlying network or transport I/O error.
    NetworkError,
    /// Internal cancellation or application shutdown.
    Cancelled,
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::UserDisconnect => "user disconnected",
            Self::RemoteDisconnect => "remote host closed the connection",
            Self::NoSecurityTypes => "no mutually supported security types",
            Self::AuthFailed => "authentication failed",
            Self::TooManyAttempts => "too many authentication attempts",
            Self::ProtocolViolation => "RFB protocol violation",
            Self::UnsupportedVersion => "unsupported RFB protocol version",
            Self::UnsupportedEncoding => "unsupported RFB encoding",
            Self::Timeout => "connection timed out",
            Self::DecompressionLimitExceeded => "decompression size limit exceeded",
            Self::BoundsExceeded => "framebuffer rectangle out of bounds",
            Self::DeviceIdentityChanged => "remote host identity changed",
            Self::SecurityRejected => "connection rejected by security policy",
            Self::NetworkError => "network I/O error",
            Self::Cancelled => "session cancelled",
        };
        f.write_str(label)
    }
}

/// Core RFB protocol and codec error type.
#[derive(Debug, Error)]
pub enum RfbError {
    /// Invalid or malformed 12-byte `RFB xxx.yyy\n` protocol version banner.
    #[error("invalid RFB protocol version banner")]
    InvalidVersionBanner,

    /// Server or client protocol version is not supported.
    #[error("unsupported RFB protocol version {major}.{minor}")]
    UnsupportedVersion {
        /// Major version number.
        major: u16,
        /// Minor version number.
        minor: u16,
    },

    /// Server offered no security types or none matched client capabilities.
    #[error("no mutually supported security types: {reason}")]
    NoSecurityTypes {
        /// Reason reported by server or local negotiation.
        reason: String,
    },

    /// The server only offers TLS without a certificate, which this client does not support.
    #[error(
        "the server only offers anonymous TLS ({offered}), which RustVNC does not support; enable an X509 security type on the server or allow an unencrypted connection"
    )]
    AnonymousTlsOnly {
        /// Names of the offered `VeNCrypt` subtypes.
        offered: String,
    },

    /// Authentication failed with optional server reason string.
    #[error("authentication failed: {reason}")]
    AuthFailed {
        /// Reason string supplied by server or local authenticator.
        reason: String,
    },

    /// Server signaled too many failed authentication attempts (status `2`).
    #[error("too many authentication attempts")]
    TooManyAttempts,

    /// Invalid `PixelFormat` field values.
    #[error("invalid pixel format: {0}")]
    InvalidPixelFormat(&'static str),

    /// Unknown or malformed wire message.
    #[error("protocol violation: {0}")]
    ProtocolViolation(String),

    /// Received an encoding that cannot be handled.
    #[error("unsupported encoding ID: {0}")]
    UnsupportedEncoding(i32),

    /// Input buffer ended before a complete wire structure could be decoded.
    #[error("incomplete packet: needed {needed} bytes, had {available}")]
    IncompletePacket {
        /// Minimum bytes required.
        needed: usize,
        /// Bytes actually available.
        available: usize,
    },

    /// Message payload or allocation request exceeded a defensive security limit.
    #[error("message limit exceeded for {context}: {actual} > {limit}")]
    LimitExceeded {
        /// Which field or structure triggered the limit.
        context: &'static str,
        /// Observed size.
        actual: usize,
        /// Configured upper bound.
        limit: usize,
    },

    /// Decompression output exceeded safety cap.
    #[error("decompression limit exceeded: limit {limit} bytes")]
    DecompressionLimitExceeded {
        /// Configured maximum decompressed bytes.
        limit: usize,
    },

    /// Rectangle coordinates fall outside framebuffer dimensions.
    #[error(
        "rectangle ({x}, {y}, {width}x{height}) out of framebuffer bounds ({fb_width}x{fb_height})"
    )]
    RectOutOfBounds {
        /// Rectangle X origin.
        x: u16,
        /// Rectangle Y origin.
        y: u16,
        /// Rectangle width.
        width: u16,
        /// Rectangle height.
        height: u16,
        /// Framebuffer width.
        fb_width: u16,
        /// Framebuffer height.
        fb_height: u16,
    },

    /// Invalid state machine transition.
    #[error("invalid RFB state transition in state {state}: {action}")]
    InvalidState {
        /// Current state name.
        state: &'static str,
        /// Attempted action.
        action: &'static str,
    },

    /// Remote host cryptographic identity changed unexpectedly (possible MITM).
    #[error("remote host identity changed for {host}: expected {expected}, observed {observed}")]
    DeviceIdentityChanged {
        /// Target host identifier.
        host: String,
        /// Previously trusted fingerprint.
        expected: String,
        /// Newly observed fingerprint.
        observed: String,
    },

    /// Connection rejected by security policy or user confirmation dialog.
    #[error("security policy rejected connection: {reason}")]
    SecurityRejected {
        /// Human-readable rejection reason.
        reason: String,
    },

    /// Operation timed out.
    #[error("operation timed out")]
    Timeout,

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl RfbError {
    /// Maps this error to its high-level [`CloseReason`].
    #[must_use]
    pub fn close_reason(&self) -> CloseReason {
        match self {
            Self::InvalidVersionBanner | Self::UnsupportedVersion { .. } => {
                CloseReason::UnsupportedVersion
            }
            Self::NoSecurityTypes { .. } | Self::AnonymousTlsOnly { .. } => {
                CloseReason::NoSecurityTypes
            }
            Self::AuthFailed { .. } => CloseReason::AuthFailed,
            Self::TooManyAttempts => CloseReason::TooManyAttempts,
            Self::InvalidPixelFormat(_)
            | Self::ProtocolViolation(_)
            | Self::IncompletePacket { .. }
            | Self::LimitExceeded { .. }
            | Self::InvalidState { .. } => CloseReason::ProtocolViolation,
            Self::UnsupportedEncoding(_) => CloseReason::UnsupportedEncoding,
            Self::DecompressionLimitExceeded { .. } => CloseReason::DecompressionLimitExceeded,
            Self::RectOutOfBounds { .. } => CloseReason::BoundsExceeded,
            Self::DeviceIdentityChanged { .. } => CloseReason::DeviceIdentityChanged,
            Self::SecurityRejected { .. } => CloseReason::SecurityRejected,
            Self::Timeout => CloseReason::Timeout,
            Self::Io(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                CloseReason::RemoteDisconnect
            }
            Self::Io(_) => CloseReason::NetworkError,
        }
    }
}
