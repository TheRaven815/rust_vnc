//! Single-instance IPC wakeup, custom URI scheme parsing,
//! startup memory-buffered structured logging (`LogDestMem`) and log files.

#![forbid(unsafe_code)]

pub mod log_file;
pub mod logging;
pub mod single_instance;
pub mod uri;

pub use log_file::read_recent_log;
pub use logging::{LogEntry, MemoryLogBuffer, MemoryLogLayer, format_log_entry, init_logging};
pub use single_instance::{SingleInstanceGuard, start_primary_instance, try_forward_to_primary};
pub use uri::{ParsedVncUri, parse_file_uri, parse_vnc_uri};
