//! Structured logging with startup in-memory buffering and replay (`LogDestMem` equivalent).
//!
//! Formats log records in a `RealVNC`-compatible syslog-like line layout:
//! `<pri> <RFC3339> <HOST> <process>[<pid>]: <target>: <message>`

use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rfb_core::branding;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

use crate::log_file::FileLogLayer;

/// A single captured tracing event held inside [`MemoryLogBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// UTC timestamp when the event was recorded.
    pub timestamp: OffsetDateTime,
    /// Severity level of the event.
    pub level: Level,
    /// Tracing target (module path / tag).
    pub target: String,
    /// Primary formatted message plus any structured key-value fields.
    pub message: String,
}

impl LogEntry {
    /// Captures `event` with the current time.
    #[must_use]
    pub fn from_event(event: &Event<'_>) -> Self {
        let meta = event.metadata();
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        Self {
            timestamp: OffsetDateTime::now_utc(),
            level: *meta.level(),
            target: meta.target().to_owned(),
            message: visitor.finish(),
        }
    }
}

/// Maps a [`tracing::Level`] to an RFC 5424 user-level (`facility = 1`) syslog priority code,
/// matching `RealVNC`'s `<11>`..`<15>` prefix convention.
#[must_use]
pub const fn syslog_priority(level: Level) -> u8 {
    match level {
        Level::ERROR => 11,                // user.err
        Level::WARN => 12,                 // user.warning
        Level::INFO => 14,                 // user.info
        Level::DEBUG | Level::TRACE => 15, // user.debug
    }
}

/// Formats a [`LogEntry`] into a single `RealVNC`-compatible log line.
#[must_use]
pub fn format_log_entry(entry: &LogEntry, host: &str, process: &str, pid: u32) -> String {
    let ts = entry
        .timestamp
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    let pri = syslog_priority(entry.level);
    format!(
        "<{pri}> {ts} {host} {process}[{pid}]: {}: {}",
        entry.target, entry.message
    )
}

/// Bounded in-memory ring buffer storing early startup log entries until persistent
/// sinks (log file, UI diagnostics panel) are ready for replay.
#[derive(Debug, Clone)]
pub struct MemoryLogBuffer {
    inner: Arc<Mutex<BufferState>>,
}

#[derive(Debug)]
struct BufferState {
    capacity: usize,
    entries: VecDeque<LogEntry>,
    dropped_count: u64,
}

impl MemoryLogBuffer {
    /// Creates a new bounded buffer holding at most `capacity` entries (minimum 1).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Arc::new(Mutex::new(BufferState {
                capacity: cap,
                entries: VecDeque::with_capacity(cap),
                dropped_count: 0,
            })),
        }
    }

    /// Pushes a log entry, evicting the oldest entry if capacity is reached.
    pub fn push(&self, entry: LogEntry) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.entries.len() == guard.capacity {
            guard.entries.pop_front();
            guard.dropped_count = guard.dropped_count.saturating_add(1);
        }
        guard.entries.push_back(entry);
    }

    /// Returns a cloned snapshot of all currently buffered entries without draining them.
    #[must_use]
    pub fn snapshot(&self) -> Vec<LogEntry> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entries.iter().cloned().collect()
    }

    /// Returns the total number of oldest entries dropped due to ring-buffer overflow.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.dropped_count
    }

    /// Writes a non-destructive snapshot of all currently buffered entries into `writer`
    /// without draining the ring buffer, so subsequent diagnostics exports still include them.
    pub fn snapshot_into<W: io::Write>(
        &self,
        writer: &mut W,
        host: &str,
        process: &str,
        pid: u32,
    ) -> io::Result<usize> {
        let entries = self.snapshot();
        write_entries_into(&entries, writer, host, process, pid)
    }

    /// Creates a [`tracing_subscriber::Layer`] that forwards all tracing events into this buffer.
    #[must_use]
    pub fn layer(&self) -> MemoryLogLayer {
        MemoryLogLayer {
            buffer: self.clone(),
        }
    }
}

fn write_entries_into<W: io::Write>(
    entries: &[LogEntry],
    writer: &mut W,
    host: &str,
    process: &str,
    pid: u32,
) -> io::Result<usize> {
    if entries.is_empty() {
        return Ok(0);
    }

    let start_marker = LogEntry {
        timestamp: OffsetDateTime::now_utc(),
        level: Level::INFO,
        target: "LogDestMem".to_owned(),
        message: "Start replaying stored messages".to_owned(),
    };
    writeln!(
        writer,
        "{}",
        format_log_entry(&start_marker, host, process, pid)
    )?;

    let count = entries.len();
    for entry in entries {
        writeln!(writer, "{}", format_log_entry(entry, host, process, pid))?;
    }

    let end_marker = LogEntry {
        timestamp: OffsetDateTime::now_utc(),
        level: Level::INFO,
        target: "LogDestMem".to_owned(),
        message: "Finished replaying stored messages".to_owned(),
    };
    writeln!(
        writer,
        "{}",
        format_log_entry(&end_marker, host, process, pid)
    )?;
    Ok(count)
}

/// A [`tracing_subscriber::Layer`] capturing structured events into a [`MemoryLogBuffer`].
#[derive(Debug, Clone)]
pub struct MemoryLogLayer {
    buffer: MemoryLogBuffer,
}

impl<S: Subscriber> Layer<S> for MemoryLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        self.buffer.push(LogEntry::from_event(event));
    }
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl MessageVisitor {
    fn finish(self) -> String {
        let mut out = self.message.unwrap_or_default();
        for (k, v) in self.fields {
            if !out.is_empty() {
                out.push(' ');
            }
            let _ = write!(out, "{k}={v}");
        }
        out
    }
}

impl Visit for MessageVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields
                .push((field.name().to_owned(), value.to_owned()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let formatted = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(formatted);
        } else {
            self.fields.push((field.name().to_owned(), formatted));
        }
    }
}

/// Returns the name of this computer, or `"localhost"` if it is unknown.
#[must_use]
pub fn current_hostname() -> String {
    let name = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME"));
    // Shells on Linux rarely pass `HOSTNAME` on to programs.
    #[cfg(target_os = "linux")]
    let name = name.or_else(|_| std::fs::read_to_string("/proc/sys/kernel/hostname"));
    name.ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
}

/// Initializes the global `tracing` subscriber with an `EnvFilter`, console stderr output,
/// an in-memory [`MemoryLogBuffer`] for startup replay and, with `log_file`, a log file.
#[must_use]
pub fn init_logging(
    default_filter: &str,
    memory_capacity: usize,
    log_file: Option<&Path>,
) -> MemoryLogBuffer {
    let buffer = MemoryLogBuffer::new(memory_capacity);
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));

    let (file_layer, file_error) = match log_file.map(FileLogLayer::open).transpose() {
        Ok(layer) => (layer, None),
        Err(err) => (None, Some(err)),
    };

    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(buffer.layer())
        .with(file_layer)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(io::stderr)
                .with_target(true),
        )
        .try_init();

    tracing::info!(
        target: "AppInit",
        version = branding::APP_VERSION,
        "{} initialized",
        branding::APP_DISPLAY_NAME
    );
    if let Some(err) = file_error {
        tracing::warn!(target: "AppInit", %err, "Could not open the log file");
    }

    buffer
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn formats_entry_in_realvnc_compatible_layout() {
        let entry = LogEntry {
            timestamp: datetime!(2026-12-05 14:30:00 UTC),
            level: Level::INFO,
            target: "RfbCore".to_owned(),
            message: "Using RFB protocol version 3.8".to_owned(),
        };
        let line = format_log_entry(&entry, "WORKSTATION", "rustvnc", 4242);
        assert_eq!(
            line,
            "<14> 2026-12-05T14:30:00Z WORKSTATION rustvnc[4242]: RfbCore: Using RFB protocol version 3.8"
        );
    }

    #[test]
    fn ring_buffer_evicts_oldest_when_full() {
        let buf = MemoryLogBuffer::new(2);
        for i in 0..4_u32 {
            buf.push(LogEntry {
                timestamp: OffsetDateTime::now_utc(),
                level: Level::INFO,
                target: "Test".to_owned(),
                message: format!("msg-{i}"),
            });
        }
        assert_eq!(buf.dropped_count(), 2);
        let items = buf.snapshot();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].message, "msg-2");
        assert_eq!(items[1].message, "msg-3");
    }

    #[test]
    fn captures_tracing_events_and_replays_in_order() {
        let buf = MemoryLogBuffer::new(16);
        let subscriber = tracing_subscriber::registry().with(buf.layer());

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "Localize", "Locales tr_TR:en_US");
            tracing::warn!(target: "SecVerifier", host = "10.0.0.5", "Unverified host");
        });

        let mut output = Vec::new();
        let replayed = buf.snapshot_into(&mut output, "TESTHOST", "rustvnc", 100);
        assert!(replayed.is_ok());
        assert_eq!(replayed.unwrap_or_default(), 2);
        assert_eq!(buf.snapshot().len(), 2);

        let text = String::from_utf8(output).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("LogDestMem: Start replaying stored messages"));
        assert!(lines[1].contains("<14>") && lines[1].contains("Localize: Locales tr_TR:en_US"));
        assert!(
            lines[2].contains("<12>")
                && lines[2].contains("SecVerifier: Unverified host host=10.0.0.5")
        );
        assert!(lines[3].contains("LogDestMem: Finished replaying stored messages"));
    }
}
