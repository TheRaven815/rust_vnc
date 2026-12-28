//! Local OS clipboard bridge (`arboard`) with echo-loop suppression and focused-session sync.

use std::collections::HashMap;

use arboard::Clipboard;
use rfb_core::clipboard::to_native_newlines;

/// Outcome of reading text from the OS clipboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardRead {
    /// Non-empty plain text currently on the OS clipboard.
    Text(String),
    /// The OS clipboard is empty or currently holds non-text data (such as an image).
    Empty,
    /// The OS clipboard could not be accessed right now (unavailable or temporarily busy).
    Unavailable,
}

/// Pure clipboard synchronization state tracking which sessions have received the current
/// locally-copied text without echoing remote updates or leaking startup contents.
pub struct ClipboardSyncState {
    last_observed: Option<String>,
    local_generation: u64,
    sendable_local: Option<(u64, String)>,
    delivered_gen: HashMap<u64, u64>,
}

impl std::fmt::Debug for ClipboardSyncState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClipboardSyncState")
            .field("has_observed", &self.last_observed.is_some())
            .field("local_generation", &self.local_generation)
            .field("has_sendable_local", &self.sendable_local.is_some())
            .field("tracked_sessions", &self.delivered_gen.len())
            .finish()
    }
}

impl Default for ClipboardSyncState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ClipboardSyncState {
    /// Creates sync state seeded with the clipboard contents present at program start so
    /// pre-existing clipboard data is never sent just because a session connects.
    #[must_use]
    pub fn new(initial_text: Option<String>) -> Self {
        Self {
            last_observed: initial_text.filter(|s| !s.is_empty()),
            local_generation: 0,
            sendable_local: None,
            delivered_gen: HashMap::new(),
        }
    }

    /// Records text received from a remote server so it is neither echoed back to that
    /// server nor forwarded to other servers when switching tabs or windows.
    pub fn record_remote_text(&mut self, text: &str) {
        self.last_observed = (!text.is_empty()).then(|| text.to_owned());
        self.sendable_local = None;
    }

    /// Removes per-session tracking state when a session closes or reconnects.
    pub fn forget_session(&mut self, session_id: u64) {
        self.delivered_gen.remove(&session_id);
    }

    /// Determines whether the currently focused eligible session should receive local clipboard
    /// text right now.
    ///
    /// `read_os_clipboard` is only called when `focused_eligible_session` is `Some(_)`, so
    /// changes made while `RustVNC` is unfocused or has no eligible recipient are never consumed
    /// and lost before the user focuses a session.
    pub fn next_send(
        &mut self,
        focused_eligible_session: Option<u64>,
        read_os_clipboard: impl FnOnce() -> ClipboardRead,
    ) -> Option<(u64, String)> {
        let session_id = focused_eligible_session?;
        match read_os_clipboard() {
            ClipboardRead::Text(current) if !current.is_empty() => {
                if self.last_observed.as_deref() != Some(current.as_str()) {
                    self.local_generation = self.local_generation.saturating_add(1);
                    self.last_observed = Some(current.clone());
                    self.sendable_local = Some((self.local_generation, current));
                }
            }
            ClipboardRead::Text(_) | ClipboardRead::Empty => {
                self.last_observed = None;
                self.sendable_local = None;
            }
            ClipboardRead::Unavailable => {}
        }

        let (generation, text) = self.sendable_local.as_ref()?;
        if self.delivered_gen.get(&session_id) == Some(generation) {
            return None;
        }
        Some((session_id, text.clone()))
    }

    /// Marks the current local clipboard generation as delivered to `session_id`.
    pub fn mark_delivered(&mut self, session_id: u64) {
        if let Some((generation, _)) = self.sendable_local {
            self.delivered_gen.insert(session_id, generation);
        }
    }
}

/// Eligibility attributes of a session for receiving local OS clipboard text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardRecipientInfo {
    /// Session identifier.
    pub id: u64,
    /// Whether the session is still open (not disconnected/closed).
    pub is_open: bool,
    /// Whether the session is in view-only mode.
    pub view_only: bool,
    /// Whether sending local clipboard updates to this session is enabled.
    pub send_clipboard: bool,
}

/// Returns `focused_session_id` only if that session exists and is allowed to receive local
/// clipboard updates.
#[must_use]
pub fn select_clipboard_recipient(
    focused_session_id: Option<u64>,
    sessions: &[ClipboardRecipientInfo],
) -> Option<u64> {
    let target_id = focused_session_id?;
    sessions
        .iter()
        .find(|s| s.id == target_id && s.is_open && !s.view_only && s.send_clipboard)
        .map(|s| s.id)
}

/// Wraps the OS clipboard for bidirectional RFB clipboard synchronization and
/// `SendClipboardKeystrokes` injection.
pub struct LocalClipboard {
    inner: Option<Clipboard>,
    sync: ClipboardSyncState,
}

impl std::fmt::Debug for LocalClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalClipboard")
            .field("available", &self.inner.is_some())
            .field("sync", &self.sync)
            .finish_non_exhaustive()
    }
}

impl Default for LocalClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalClipboard {
    /// Initializes access to the native OS clipboard, gracefully degrading if unavailable.
    #[must_use]
    pub fn new() -> Self {
        let mut inner = match Clipboard::new() {
            Ok(cb) => Some(cb),
            Err(err) => {
                tracing::warn!(target: "Clipboard", %err, "OS clipboard unavailable");
                None
            }
        };
        let initial = match read_os_clipboard(inner.as_mut()) {
            ClipboardRead::Text(text) => Some(text),
            ClipboardRead::Empty | ClipboardRead::Unavailable => None,
        };
        Self {
            inner,
            sync: ClipboardSyncState::new(initial),
        }
    }

    /// Reads current plain text from the OS clipboard, if available.
    pub fn read_text(&mut self) -> Option<String> {
        match read_os_clipboard(self.inner.as_mut()) {
            ClipboardRead::Text(text) => Some(text),
            ClipboardRead::Empty | ClipboardRead::Unavailable => None,
        }
    }

    /// Resolves whether local clipboard text should be sent to `focused_eligible_session`.
    pub fn next_send_for_focused(
        &mut self,
        focused_eligible_session: Option<u64>,
    ) -> Option<(u64, String)> {
        let inner = &mut self.inner;
        self.sync.next_send(focused_eligible_session, || {
            read_os_clipboard(inner.as_mut())
        })
    }

    /// Records that the current clipboard text was successfully queued for `session_id`.
    pub fn mark_delivered(&mut self, session_id: u64) {
        self.sync.mark_delivered(session_id);
    }

    /// Clears delivery tracking for a closed or reconnecting session.
    pub fn forget_session(&mut self, session_id: u64) {
        self.sync.forget_session(session_id);
    }

    /// Applies remote clipboard text to the OS clipboard and records it to suppress echo loops
    /// and cross-session forwarding.
    pub fn apply_remote_text(&mut self, text: &str) {
        let Some(cb) = self.inner.as_mut() else {
            return;
        };
        if let Err(err) = cb.set_text(to_native_newlines(text)) {
            // The previous contents are still there and must not look like a new local copy.
            tracing::debug!(target: "Clipboard", %err, "Failed to update local OS clipboard");
            return;
        }
        // The OS may store the text differently (Windows cuts it at a NUL character). Remember
        // what it returns, or the next poll would take it for a local copy.
        match read_os_clipboard(Some(cb)) {
            ClipboardRead::Text(stored) => self.sync.record_remote_text(&stored),
            ClipboardRead::Empty => self.sync.record_remote_text(""),
            ClipboardRead::Unavailable => self.sync.record_remote_text(text),
        }
    }
}

fn read_os_clipboard(inner: Option<&mut Clipboard>) -> ClipboardRead {
    let Some(cb) = inner else {
        return ClipboardRead::Unavailable;
    };
    match cb.get_text() {
        Ok(text) if !text.is_empty() => ClipboardRead::Text(text),
        Ok(_) | Err(arboard::Error::ContentNotAvailable) => ClipboardRead::Empty,
        Err(_) => ClipboardRead::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_clipboard_is_not_sent_on_connect_or_tab_switch() {
        let mut sync = ClipboardSyncState::new(Some("pre-existing-secret".to_owned()));
        assert_eq!(
            sync.next_send(Some(1), || ClipboardRead::Text(
                "pre-existing-secret".to_owned()
            )),
            None
        );
        assert_eq!(
            sync.next_send(Some(2), || ClipboardRead::Text(
                "pre-existing-secret".to_owned()
            )),
            None
        );
    }

    #[test]
    fn copy_while_unfocused_is_not_lost_and_only_reaches_focused_session() {
        let mut sync = ClipboardSyncState::new(Some("initial".to_owned()));
        let mut polled_while_unfocused = false;
        assert_eq!(
            sync.next_send(None, || {
                polled_while_unfocused = true;
                ClipboardRead::Text("copied-outside".to_owned())
            }),
            None
        );
        assert!(
            !polled_while_unfocused,
            "periodic poll must not consume clipboard while no session is focused"
        );

        // User focuses session 1: only session 1 receives it.
        let send = sync.next_send(Some(1), || ClipboardRead::Text("copied-outside".to_owned()));
        assert_eq!(send, Some((1, "copied-outside".to_owned())));
        sync.mark_delivered(1);

        // Repeated poll on session 1 does not resend the same text.
        assert_eq!(
            sync.next_send(Some(1), || ClipboardRead::Text("copied-outside".to_owned())),
            None
        );

        // Switching to session 2 offers the current local clipboard text to session 2.
        let switch = sync.next_send(Some(2), || ClipboardRead::Text("copied-outside".to_owned()));
        assert_eq!(switch, Some((2, "copied-outside".to_owned())));
        sync.mark_delivered(2);

        // Switching back to session 1 does not resend.
        assert_eq!(
            sync.next_send(Some(1), || ClipboardRead::Text("copied-outside".to_owned())),
            None
        );
    }

    #[test]
    fn reconnected_session_is_offered_the_current_text_again() {
        let read = || ClipboardRead::Text("copied".to_owned());
        let mut sync = ClipboardSyncState::new(None);
        assert!(sync.next_send(Some(1), read).is_some());
        sync.mark_delivered(1);
        assert_eq!(sync.next_send(Some(1), read), None);
        sync.forget_session(1);
        assert!(sync.next_send(Some(1), read).is_some());
    }

    #[test]
    fn remote_clipboard_text_is_never_echoed_or_forwarded_to_other_sessions() {
        let mut sync = ClipboardSyncState::new(None);
        sync.record_remote_text("from-server-1");

        // Must not echo back to server 1.
        assert_eq!(
            sync.next_send(Some(1), || ClipboardRead::Text("from-server-1".to_owned())),
            None
        );
        // Must not forward to server 2 on tab or window switch.
        assert_eq!(
            sync.next_send(Some(2), || ClipboardRead::Text("from-server-1".to_owned())),
            None
        );

        // Once the user copies something new locally, only the focused session gets it.
        assert_eq!(
            sync.next_send(Some(2), || ClipboardRead::Text("new-local".to_owned())),
            Some((2, "new-local".to_owned()))
        );
    }

    #[test]
    fn transient_unavailable_does_not_reset_echo_suppression_and_empty_clears_stale_text() {
        let mut sync = ClipboardSyncState::new(Some("startup".to_owned()));
        assert_eq!(sync.next_send(Some(1), || ClipboardRead::Unavailable), None);
        assert_eq!(
            sync.next_send(Some(1), || ClipboardRead::Text("startup".to_owned())),
            None
        );

        // Local copy reaches session 1, then clipboard is cleared (e.g. image copied).
        assert_eq!(
            sync.next_send(Some(1), || ClipboardRead::Text("fresh".to_owned())),
            Some((1, "fresh".to_owned()))
        );
        sync.mark_delivered(1);
        assert_eq!(sync.next_send(Some(2), || ClipboardRead::Empty), None);
    }

    #[test]
    fn recipient_selection_excludes_closed_view_only_and_disabled_sessions() {
        let sessions = [
            ClipboardRecipientInfo {
                id: 1,
                is_open: true,
                view_only: false,
                send_clipboard: true,
            },
            ClipboardRecipientInfo {
                id: 2,
                is_open: false,
                view_only: false,
                send_clipboard: true,
            },
            ClipboardRecipientInfo {
                id: 3,
                is_open: true,
                view_only: true,
                send_clipboard: true,
            },
            ClipboardRecipientInfo {
                id: 4,
                is_open: true,
                view_only: false,
                send_clipboard: false,
            },
        ];
        assert_eq!(select_clipboard_recipient(None, &sessions), None);
        assert_eq!(select_clipboard_recipient(Some(1), &sessions), Some(1));
        assert_eq!(select_clipboard_recipient(Some(2), &sessions), None);
        assert_eq!(select_clipboard_recipient(Some(3), &sessions), None);
        assert_eq!(select_clipboard_recipient(Some(4), &sessions), None);
        assert_eq!(select_clipboard_recipient(Some(99), &sessions), None);
    }

    #[test]
    fn debug_output_never_contains_clipboard_contents() {
        let mut sync = ClipboardSyncState::new(Some("super-secret-password".to_owned()));
        let _ = sync.next_send(Some(1), || {
            ClipboardRead::Text("another-secret-token".to_owned())
        });
        let rendered = format!("{sync:?}");
        assert!(!rendered.contains("super-secret-password"));
        assert!(!rendered.contains("another-secret-token"));
    }
}
