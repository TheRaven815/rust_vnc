//! VNC server: shares this computer's screen with RFB 3.3–3.8 viewers.
//!
//! - [`server`] accepts connections, [`connection`] serves one viewer and [`auth`] logs it in with
//!   `VeNCrypt` over TLS 1.3, `RA2`/`RA256` or, if allowed, `VncAuth` or no password.
//! - [`capture`] reads the screen, [`encoder`] finds what changed and compresses it.
//! - [`input`] passes keys and the mouse to the operating system.
//! - [`rbac`] holds user roles and the question whether a viewer may connect.
//! - [`privacy`] covers the monitor and locks local input on Windows.
//! - [`service`] is the experimental Windows service.

#![deny(unsafe_code)]

pub mod auth;
pub mod capture;
pub mod connection;
pub mod encoder;
pub mod error;
pub mod file_transfer;
mod geometry;
pub mod host_clipboard;
pub mod identity;
pub mod input;
pub mod limits;
pub mod password;
pub mod privacy;
pub mod rbac;
pub mod server;
pub mod service;
#[cfg(target_os = "linux")]
mod wayland;

pub use auth::{AuthConfig, ServerAuthOutcome, ServerIdentity};
pub use capture::{
    CaptureBackendKind, CapturedCursor, CapturedFrame, MonitorInfo, ScreenCapturer, SharedScreens,
    SyntheticCapturer, create_default_capturer, list_monitors, prepare_process,
};
pub use connection::{ServerEvent, SidebandEvent};
pub use encoder::{ClientEncoderState, MoveRect, TileDiffer, VideoEncoding};
pub use error::ServerError;
pub use file_transfer::{ServerFileTransfer, SharedFiles};
pub use host_clipboard::{HostClipboard, OsClipboard};
pub use identity::{default_identity_path, default_log_path};
pub use input::hub::{InputHub, ViewerInput};
pub use input::{
    InputInjector, NoopInputInjector, RecordedInput, RecordingInputInjector, ScreenArea,
};
pub use limits::{
    AuthCheckOutcome, AuthRateLimiter, AuthRateLimiterConfig, ClientKey, HandshakeTimeouts,
    PendingHandshakeGuard, PendingHandshakeLimiter, ViewerGuard,
};
pub use password::Password;
pub use privacy::{PrivacyConfig, PrivacyController, PrivacyLease, PrivacyStatus};
pub use rbac::{
    ApprovalDecision, ApprovalRequest, AuthenticatedPrincipal, ChannelApprover, ClientPermissions,
    ConnectionApprover, NativePromptApprover, PendingApproval, Role, StaticApprover, UserAccount,
};
pub use server::{RfbServer, ServerConfig, ServerHandle};
pub use service::{
    HostSessionInfo, ServiceMain, WINDOWS_SERVICE_DISPLAY_NAME, WINDOWS_SERVICE_LIMITATION,
    WINDOWS_SERVICE_NAME, query_host_session_info, run_windows_service_dispatcher,
    windows_service_sc_commands,
};
