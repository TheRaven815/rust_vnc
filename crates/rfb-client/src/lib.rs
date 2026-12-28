//! Headless VNC Viewer session engine, completely independent of any UI toolkit.

#![forbid(unsafe_code)]

pub mod clipboard;
pub mod cursor;
pub mod manager;
pub mod pipeline;
pub mod queue;
pub mod session;
pub mod trust;

pub use clipboard::{
    ClipboardConfig, ClipboardManager, DEFAULT_MAX_UNSOLICITED_CLIPBOARD, ExtendedClipboardAction,
    decode_ext_clipboard, decode_legacy_cut_text, encode_ext_caps, encode_ext_notify_text,
    encode_ext_provide_text, encode_ext_request_text, encode_legacy_cut_text,
};
pub use cursor::CursorShape;
pub use manager::{emit_session_event_on_bus, ui_command_to_session_input};
pub use queue::{QueueClosed, QueueReceiver, QueueSender, queue};
pub use session::{
    DEFAULT_POINTER_EVENT_INTERVAL, SessionConfig, SessionEvent, SessionHandle, SessionInfo,
    SessionInput, SessionStats, SharedFramebuffer, connect, connect_with_stream,
    default_pseudo_encodings,
};
pub use trust::SqliteTrustStore;
