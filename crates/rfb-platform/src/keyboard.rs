//! Grabbing of keyboard shortcuts that the local desktop would otherwise handle itself.
//!
//! - **Windows:** a low-level keyboard hook swallows the shortcuts and reports them to the
//!   callback given to [`SystemKeyGrab::new`].
//! - **Linux:** the Wayland compositor or the X11 server is asked to send all keys to the
//!   window, so they arrive as normal key events and the callback is not used.
//!
//! Ctrl+Alt+Del always stays with the local system.

use std::fmt;
use std::sync::Arc;

use raw_window_handle::{HasDisplayHandle, HasWindowHandle};

#[cfg(target_os = "linux")]
#[path = "keyboard/linux.rs"]
mod platform;
#[cfg(target_os = "windows")]
#[path = "keyboard/windows.rs"]
mod platform;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
#[path = "keyboard/unsupported.rs"]
mod platform;

/// Key that is part of a system shortcut.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SystemKey {
    /// Tab, grabbed together with Alt.
    Tab,
    /// Escape, grabbed together with Alt or Ctrl.
    Escape,
    /// Space, grabbed together with Alt.
    Space,
    /// F4, grabbed together with Alt.
    F4,
    /// Print Screen.
    PrintScreen,
    /// Left Windows key.
    SuperLeft,
    /// Right Windows key.
    SuperRight,
}

/// Modifier key that can be held while a [`SystemKey`] is pressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum ModifierKey {
    ShiftLeft,
    ShiftRight,
    ControlLeft,
    ControlRight,
    AltLeft,
    AltRight,
}

/// Key press or release that was kept away from the local desktop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrabbedKey {
    /// The key.
    pub key: SystemKey,
    /// `true` for a press (or a repeat), `false` for a release.
    pub down: bool,
    /// Modifiers held at that moment. The key event can overtake their own events on the way
    /// to the window, so the receiver may not know about them yet.
    pub modifiers: Vec<ModifierKey>,
}

/// Why system shortcuts could not be grabbed.
#[derive(Debug, thiserror::Error)]
pub enum GrabError {
    /// The desktop has no way to do this. Trying again does not help.
    #[error("system shortcuts cannot be grabbed on this desktop: {0}")]
    Unsupported(String),
    /// The request failed, for example because another program holds the keyboard right now.
    #[error("failed to grab system shortcuts: {0}")]
    Failed(String),
}

type OnKey = Arc<dyn Fn(GrabbedKey) + Send + Sync>;

/// Grab of system shortcuts for one window at a time. Dropping it ends the grab.
pub struct SystemKeyGrab {
    inner: platform::Grab,
    active: bool,
}

impl fmt::Debug for SystemKeyGrab {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemKeyGrab")
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl SystemKeyGrab {
    /// Creates an inactive grab. `on_key` runs on another thread and must return quickly,
    /// because the whole desktop waits for it.
    #[must_use]
    pub fn new(on_key: impl Fn(GrabbedKey) + Send + Sync + 'static) -> Self {
        Self {
            inner: platform::Grab::new(Arc::new(on_key)),
            active: false,
        }
    }

    /// Sends system shortcuts to `window`, which must have the keyboard focus, until
    /// [`Self::release`] is called. The caller must release the grab when the focus leaves.
    pub fn grab<W>(&mut self, window: &Arc<W>) -> Result<(), GrabError>
    where
        W: HasWindowHandle + HasDisplayHandle + 'static,
    {
        self.release();
        self.inner.grab(window)?;
        self.active = true;
        Ok(())
    }

    /// Gives system shortcuts back to the local desktop.
    pub fn release(&mut self) {
        if self.active {
            self.active = false;
            self.inner.release();
        }
    }
}

impl Drop for SystemKeyGrab {
    fn drop(&mut self) {
        // The Linux display connection may already be closed here; closing it ends the grab.
        if cfg!(target_os = "windows") {
            self.release();
        }
    }
}
