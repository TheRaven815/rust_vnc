//! Pure-Rust Inbound VNC Server (`rfb-server` — P6):
//! - `P6.1`: RFB 3.3–3.8 server state machine (`SConnection`/`SProto`), multi-client `shared_flag` &
//!   `max_viewers`, server-side `VeNCrypt` TLS 1.3 (default), `RA256`/`RA2`, optional `VncAuth`/`None`
//! - `P6.2`: Windows DXGI Desktop Duplication (`dirty_rects` + `move_rects` -> `CopyRect`) with
//!   automatic GDI fallback & `EnumDisplayMonitors`, plus Linux/macOS/Synthetic capture abstractions
//! - `P6.3`: Windows `SendInput` (absolute pointer, wheel, XT scancode, VK, Unicode/Turkish) &
//!   `SendSAS` (`Ctrl+Alt+Del`), plus cross-platform & `RecordingInputInjector` abstractions
//! - `P6.4`: Server encoders (`CopyRect`, `Raw`, `Hextile`, `ZRLE`, `Tight`), 64x64 `TileDiffer`,
//!   per-client `ContinuousUpdates` and `Fence` RTT echo
//! - `P6.5`: `VncAuthUser` RBAC (`Admin`, `Standard`, `ViewOnly`, `InputOnly`), fine-grained
//!   [`ClientPermissions`], and interactive timeout-aware `AllowConnection` approval workflow
//! - `P6.6`: Privacy Mode (`PrivacyController`, `BlankablePixelBuffer`, Windows capture-excluded
//!   curtain, `BlockInput` preserving `Ctrl+Alt+Del`, auto-release on disconnect)
//! - `P6.7`: Windows Service Mode (Session 0 SCM), active console/desktop detection, and
//!   authenticated Named Pipe IPC Session Broker (`\\.\pipe\RustVnc.<Session>.Broker`)
//! - `P6.8`: Inbound Cloud Presence, NAT relay stream bridging, and one-time 9-digit **Code Connect**

#![deny(unsafe_code)]

pub mod auth;
pub mod broker;
pub mod capture;
pub mod cloud_inbound;
pub mod connection;
pub mod encoder;
pub mod error;
pub mod file_transfer;
pub mod host_clipboard;
pub mod identity;
pub mod input;
pub mod limits;
pub mod privacy;
pub mod rbac;
pub mod server;
pub mod service;
#[cfg(target_os = "linux")]
mod wayland;

pub use auth::{AuthConfig, ServerAuthOutcome, ServerIdentity};
pub use broker::{
    BrokerEnvelope, BrokerHandler, BrokerRequest, BrokerResponse, broker_endpoint_name,
    generate_broker_token, run_broker_server, send_broker_request,
};
pub use capture::{
    CaptureBackendKind, CapturedCursor, CapturedFrame, MonitorInfo, ScreenCapturer,
    SyntheticCapturer, create_default_capturer, prepare_process,
};
pub use cloud_inbound::{
    CloudInboundConfig, CodeConnectRegistry, CodeConnectTicket, InboundCloudAgent, PresenceState,
    RelayControlMessage, generate_device_id, read_relay_control, write_relay_control,
};
pub use connection::{ServerEvent, SidebandEvent};
pub use encoder::{ClientEncoderState, MoveRect, TileDiffer};
pub use error::ServerError;
pub use file_transfer::ServerFileTransfer;
pub use host_clipboard::{HostClipboard, OsClipboard};
pub use identity::default_identity_path;
pub use input::hub::{InputHub, ViewerInput};
pub use input::{
    InputInjector, NoopInputInjector, RecordedInput, RecordingInputInjector, ScreenArea,
};
pub use limits::{
    AuthCheckOutcome, AuthRateLimiter, AuthRateLimiterConfig, ClientKey, HandshakeTimeouts,
    PendingHandshakeGuard, PendingHandshakeLimiter, ViewerGuard,
};
pub use privacy::{
    BlankablePixelBuffer, PrivacyConfig, PrivacyController, PrivacyLease, PrivacyStatus,
};
pub use rbac::{
    ApprovalDecision, ApprovalRequest, AuthenticatedPrincipal, ChannelApprover, ClientPermissions,
    ConnectionApprover, NativePromptApprover, PendingApproval, Role, StaticApprover, UserAccount,
};
pub use server::{RfbServer, ServerConfig, ServerHandle};
pub use service::{
    HostSessionInfo, ServerRunMode, ServiceMain, TrayStatusSnapshot, WINDOWS_SERVICE_DISPLAY_NAME,
    WINDOWS_SERVICE_LIMITATION, WINDOWS_SERVICE_NAME, query_host_session_info,
    run_windows_service_dispatcher, windows_service_sc_commands,
};
