//! Cross-platform OS input injection (`P6.3`):
//! - **Windows:** Win32 `SendInput` (absolute virtual desktop pointer, wheel, XT Set 1 scancodes,
//!   reverse `KeySym -> VK` mapping, `KEYEVENTF_UNICODE` for full Turkish/Unicode text) + `SendSAS`
//! - **Linux:** `xdg-desktop-portal` `RemoteDesktop` or X11 `xdotool`
//! - **macOS:** `CGEventPost` descriptor
//! - **Recording:** In-memory deterministic injector for CI & unit tests

pub mod hub;
#[cfg(windows)]
pub(crate) mod os_thread;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod unix;
#[cfg(windows)]
pub mod windows;
#[cfg(target_os = "linux")]
mod x11;

use std::sync::{Arc, Mutex};

use crate::error::ServerError;

/// Part of the desktop shown to viewers, in desktop pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenArea {
    /// Left edge on the virtual desktop, negative for a monitor left of the primary one.
    pub x: i32,
    /// Top edge on the virtual desktop.
    pub y: i32,
    /// Width of the framebuffer.
    pub width: u16,
    /// Height of the framebuffer.
    pub height: u16,
}

/// Platform-independent OS input injector trait consumed by [`crate::RfbServer`].
///
/// [`hub::InputHub`] releases what each viewer holds when it leaves.
pub trait InputInjector: Send {
    /// Called after the last viewer left, for backends that keep state of their own.
    fn release_all(&mut self) {}

    /// Injects a pointer move, button transition, or scroll wheel event. `x` and `y` are
    /// framebuffer coordinates inside `area`.
    fn inject_pointer(
        &mut self,
        button_mask: u8,
        ext_buttons: u8,
        x: u16,
        y: u16,
        area: ScreenArea,
    ) -> Result<(), ServerError>;

    /// Injects a keyboard press/release from an X11 `KeySym` and optional XT Set 1 scancode.
    fn inject_key(
        &mut self,
        down: bool,
        keysym: u32,
        xt_scancode: Option<u32>,
    ) -> Result<(), ServerError>;

    /// Injects the OS Secure Attention Sequence (`Ctrl+Alt+Del` / `SendSAS` on Windows).
    fn inject_sas(&mut self) -> Result<(), ServerError>;
}

/// Creates the default OS [`InputInjector`] for the current platform.
#[must_use]
pub fn create_default_injector() -> Box<dyn InputInjector> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsInputInjector::new())
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        Box::new(unix::UnixInputInjector::new())
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Box::new(NoopInputInjector)
    }
}

/// No-op input injector used for view-only hosts or non-Windows headless sessions.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopInputInjector;

impl InputInjector for NoopInputInjector {
    fn inject_pointer(
        &mut self,
        _button_mask: u8,
        _ext_buttons: u8,
        _x: u16,
        _y: u16,
        _area: ScreenArea,
    ) -> Result<(), ServerError> {
        Ok(())
    }

    fn inject_key(
        &mut self,
        _down: bool,
        _keysym: u32,
        _xt_scancode: Option<u32>,
    ) -> Result<(), ServerError> {
        Ok(())
    }

    fn inject_sas(&mut self) -> Result<(), ServerError> {
        Ok(())
    }
}

/// Recorded input event emitted by [`RecordingInputInjector`] (for deterministic tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedInput {
    /// Pointer move/click/wheel event.
    Pointer {
        /// Standard RFB button mask.
        button_mask: u8,
        /// Extended mouse buttons mask.
        ext_buttons: u8,
        /// X coordinate.
        x: u16,
        /// Y coordinate.
        y: u16,
    },
    /// Key press/release event.
    Key {
        /// `true` for press, `false` for release.
        down: bool,
        /// X11 `KeySym`.
        keysym: u32,
        /// Optional XT Set 1 scancode.
        xt_scancode: Option<u32>,
    },
    /// Secure Attention Sequence (`Ctrl+Alt+Del`).
    Sas,
}

/// Thread-safe test [`InputInjector`] that records every injected event.
#[derive(Debug, Default, Clone)]
pub struct RecordingInputInjector {
    /// Shared log of injected events.
    pub events: Arc<Mutex<Vec<RecordedInput>>>,
}

impl RecordingInputInjector {
    /// Creates a new empty [`RecordingInputInjector`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned snapshot of all recorded events.
    #[must_use]
    pub fn snapshot(&self) -> Vec<RecordedInput> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl InputInjector for RecordingInputInjector {
    fn inject_pointer(
        &mut self,
        button_mask: u8,
        ext_buttons: u8,
        x: u16,
        y: u16,
        _area: ScreenArea,
    ) -> Result<(), ServerError> {
        if let Ok(mut g) = self.events.lock() {
            g.push(RecordedInput::Pointer {
                button_mask,
                ext_buttons,
                x,
                y,
            });
        }
        Ok(())
    }

    fn inject_key(
        &mut self,
        down: bool,
        keysym: u32,
        xt_scancode: Option<u32>,
    ) -> Result<(), ServerError> {
        if let Ok(mut g) = self.events.lock() {
            g.push(RecordedInput::Key {
                down,
                keysym,
                xt_scancode,
            });
        }
        Ok(())
    }

    fn inject_sas(&mut self) -> Result<(), ServerError> {
        if let Ok(mut g) = self.events.lock() {
            g.push(RecordedInput::Sas);
        }
        Ok(())
    }
}

/// Decodes a Unicode scalar from an X11 `KeySym` (supports Latin-1 `0x0020..=0x00FF` and
/// X11 `0x0100_0000 | codepoint` Unicode keysyms, including Turkish `ğ, ü, ş, ı, İ, ö, ç`).
#[must_use]
pub fn keysym_to_unicode(keysym: u32) -> Option<char> {
    if (0x0020..=0x00FF).contains(&keysym) {
        return char::from_u32(keysym);
    }
    if (keysym & 0xFF00_0000) == 0x0100_0000 {
        let cp = keysym & 0x00FF_FFFF;
        return char::from_u32(cp);
    }
    // Legacy X11 Turkish keysyms (ISO-8859-9)
    match keysym {
        0x02AB => Some('Ğ'),
        0x02BB => Some('ğ'),
        0x02B9 => Some('ı'),
        0x02A9 => Some('İ'),
        0x01BA => Some('ş'),
        0x01AA => Some('Ş'),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keysym_unicode_decodes_ascii_and_turkish() {
        assert_eq!(keysym_to_unicode(0x0041), Some('A'));
        assert_eq!(keysym_to_unicode(0x0100_011F), Some('ğ'));
        assert_eq!(keysym_to_unicode(0x0100_015F), Some('ş'));
        assert_eq!(keysym_to_unicode(0x0100_0130), Some('İ'));
        assert_eq!(keysym_to_unicode(0x02AB), Some('Ğ'));
        assert_eq!(keysym_to_unicode(0x02BB), Some('ğ'));
        assert_eq!(keysym_to_unicode(0xFF0D), None); // Return is a named key, not Unicode
    }
}
