//! UI <-> Core command/event bus, single-instance IPC wakeup, custom URI scheme parsing,
//! and startup memory-buffered structured logging (`LogDestMem`).

#![forbid(unsafe_code)]

pub mod bus;
pub mod logging;
pub mod single_instance;
pub mod uri;

pub use bus::{
    ConnectRequest, ConnectStage, CoreEvent, CoreStatsSnapshot, EventBus, SecretString, UiCommand,
};
pub use logging::{LogEntry, MemoryLogBuffer, MemoryLogLayer, format_log_entry, init_logging};
pub use single_instance::{SingleInstanceGuard, start_primary_instance, try_forward_to_primary};
pub use uri::{ParsedVncUri, generate_windows_registration_reg, parse_file_uri, parse_vnc_uri};
