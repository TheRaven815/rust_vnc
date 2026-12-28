//! Keeps the host's own clipboard in step with the viewers that may use it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;

use rfb_core::clipboard::to_native_newlines;
use rfb_core::protocol::MAX_CUT_TEXT_LEN;
use tokio::sync::broadcast;

use crate::connection::SidebandEvent;

/// How often the host clipboard is checked for something new while a viewer is connected.
const POLL_INTERVAL: Duration = Duration::from_millis(300);

/// Clipboard of the computer being shared.
pub trait HostClipboard: Send {
    /// Returns the current text, or `None` when there is none or it cannot be read right now.
    fn read(&mut self) -> Option<String>;

    /// Replaces the contents.
    fn write(&mut self, text: &str);

    /// Returns `false` only if the contents are certainly the same as at the previous call.
    fn may_have_changed(&mut self) -> bool {
        true
    }
}

/// The operating system's clipboard. Opened on first use.
#[derive(Default)]
pub struct OsClipboard {
    inner: Option<arboard::Clipboard>,
    #[cfg(windows)]
    sequence: u32,
}

impl std::fmt::Debug for OsClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsClipboard").finish_non_exhaustive()
    }
}

impl OsClipboard {
    fn open(&mut self) -> Option<&mut arboard::Clipboard> {
        if self.inner.is_none() {
            match arboard::Clipboard::new() {
                Ok(clipboard) => self.inner = Some(clipboard),
                Err(err) => {
                    tracing::debug!(target: "RfbServer", %err, "Host clipboard unavailable");
                }
            }
        }
        self.inner.as_mut()
    }
}

impl HostClipboard for OsClipboard {
    fn read(&mut self) -> Option<String> {
        self.open()?.get_text().ok()
    }

    fn write(&mut self, text: &str) {
        let Some(clipboard) = self.open() else {
            return;
        };
        if let Err(err) = clipboard.set_text(to_native_newlines(text)) {
            tracing::debug!(target: "RfbServer", %err, "Could not update the host clipboard");
        }
    }

    /// Reading locks the clipboard for other programs, so only do it after a change.
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn may_have_changed(&mut self) -> bool {
        use windows::Win32::System::DataExchange::GetClipboardSequenceNumber;
        // SAFETY: `GetClipboardSequenceNumber` has no preconditions.
        let sequence = unsafe { GetClipboardSequenceNumber() };
        // Zero means this process may not ask.
        let changed = sequence == 0 || sequence != self.sequence;
        self.sequence = sequence;
        changed
    }
}

/// Decides which host clipboard contents viewers get to see.
struct Sync {
    clipboard: Box<dyn HostClipboard>,
    last: Option<String>,
    watching: bool,
}

impl Sync {
    /// Returns text copied on the host since the last call. What was copied before the first
    /// viewer connected is never returned.
    fn poll(&mut self, viewers_connected: bool) -> Option<String> {
        let started = viewers_connected && !self.watching;
        self.watching = viewers_connected;
        if !viewers_connected || (!self.clipboard.may_have_changed() && !started) {
            return None;
        }
        // An unreadable clipboard keeps `last`, so the same text is not sent again afterwards.
        let text = self.clipboard.read().filter(|text| !text.is_empty())?;
        if self.last.as_ref() == Some(&text) {
            return None;
        }
        self.last = Some(text.clone());
        (!started && text.len() < MAX_CUT_TEXT_LEN / 2).then_some(text)
    }

    /// Stores text from a viewer without reporting it as copied on the host.
    fn apply(&mut self, text: &str) {
        self.clipboard.write(text);
        // The OS may store it differently, e.g. with other line endings.
        let _ = self.clipboard.may_have_changed();
        if let Some(stored) = self.clipboard.read() {
            self.last = Some(stored);
        }
        self.watching = true;
    }
}

/// Starts watching `clipboard`. Text sent to the returned channel is put on it, and text copied
/// on the host goes to `viewers`. Stops when the returned sender is gone.
pub(crate) fn spawn(
    clipboard: Box<dyn HostClipboard>,
    viewers: broadcast::Sender<SidebandEvent>,
    viewer_count: Arc<AtomicUsize>,
) -> std::io::Result<Sender<String>> {
    let (tx, rx) = channel();
    std::thread::Builder::new()
        .name("rfb-server-clipboard".to_owned())
        .spawn(move || run(clipboard, &rx, &viewers, &viewer_count))?;
    Ok(tx)
}

fn run(
    clipboard: Box<dyn HostClipboard>,
    from_viewers: &Receiver<String>,
    viewers: &broadcast::Sender<SidebandEvent>,
    viewer_count: &AtomicUsize,
) {
    let mut sync = Sync {
        clipboard,
        last: None,
        watching: false,
    };
    loop {
        match from_viewers.recv_timeout(POLL_INTERVAL) {
            Ok(text) => sync.apply(&text),
            Err(RecvTimeoutError::Timeout) => {
                if let Some(text) = sync.poll(viewer_count.load(Ordering::Relaxed) > 0) {
                    let _ = viewers.send(SidebandEvent::Clipboard { origin_id: 0, text });
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, PoisonError};

    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<String>>);

    impl Fake {
        fn copy(&self, text: &str) {
            text.clone_into(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner));
        }
    }

    impl HostClipboard for Fake {
        fn read(&mut self) -> Option<String> {
            Some(self.0.lock().ok()?.clone())
        }
        fn write(&mut self, text: &str) {
            self.copy(&text.replace('\n', "\r\n"));
        }
    }

    #[test]
    fn only_new_host_text_is_reported() {
        let host = Fake::default();
        let mut sync = Sync {
            clipboard: Box::new(host.clone()),
            last: None,
            watching: false,
        };
        let sent = |text: &str| Some(text.to_owned());

        host.copy("old password");
        assert_eq!(sync.poll(false), None);
        assert_eq!(sync.poll(true), None, "copied before anyone connected");
        host.copy("ğüşİ");
        assert_eq!(sync.poll(true), sent("ğüşİ"));
        assert_eq!(sync.poll(true), None);

        sync.apply("from\nviewer");
        assert_eq!(sync.poll(true), None, "no echo");
        assert_eq!(host.clone().read(), sent("from\r\nviewer"));

        assert_eq!(sync.poll(false), None);
        host.copy("copied while alone");
        assert_eq!(sync.poll(true), None);
        host.copy("shared");
        assert_eq!(sync.poll(true), sent("shared"));
    }
}
