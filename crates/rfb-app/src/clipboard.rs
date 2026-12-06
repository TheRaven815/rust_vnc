//! Local OS clipboard bridge (`arboard`) with echo-loop suppression and graceful fallback.

use arboard::Clipboard;

/// Wraps the OS clipboard for bidirectional RFB clipboard synchronization and
/// `SendClipboardKeystrokes` injection.
pub struct LocalClipboard {
    inner: Option<Clipboard>,
    last_seen_text: Option<String>,
}

impl std::fmt::Debug for LocalClipboard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalClipboard")
            .field("available", &self.inner.is_some())
            .field("has_cached_text", &self.last_seen_text.is_some())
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
        let inner = match Clipboard::new() {
            Ok(cb) => Some(cb),
            Err(err) => {
                tracing::warn!(target: "Clipboard", %err, "OS clipboard unavailable");
                None
            }
        };
        let mut this = Self {
            inner,
            last_seen_text: None,
        };
        // Seed initial contents so connecting does not unsolicitedly overwrite the remote clipboard.
        this.last_seen_text = this.read_text();
        this
    }

    /// Reads current plain text from the OS clipboard, if available.
    pub fn read_text(&mut self) -> Option<String> {
        let cb = self.inner.as_mut()?;
        cb.get_text().ok().filter(|s| !s.is_empty())
    }

    /// Polls the OS clipboard and returns `Some(new_text)` only if it changed since the last
    /// poll or remote update (preventing echo loops).
    pub fn poll_changed(&mut self) -> Option<String> {
        let text = self.read_text()?;
        if self.last_seen_text.as_deref() == Some(text.as_str()) {
            return None;
        }
        self.last_seen_text = Some(text.clone());
        Some(text)
    }

    /// Applies remote clipboard text to the OS clipboard and records it to suppress echo loops.
    pub fn apply_remote_text(&mut self, text: &str) {
        self.last_seen_text = Some(text.to_owned());
        if let Some(cb) = self.inner.as_mut() {
            if let Err(err) = cb.set_text(text.to_owned()) {
                tracing::debug!(target: "Clipboard", %err, "Failed to update local OS clipboard");
            }
        }
    }
}
