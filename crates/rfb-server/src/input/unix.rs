//! Unix input injection: native `x11rb` `XTest` on Linux X11, and `CoreGraphics` `CGEventPost`
//! on macOS. Wayland input is tied to the `xdg-desktop-portal` `RemoteDesktop` session.

#![allow(unsafe_code)]

use crate::error::ServerError;
use crate::input::{InputInjector, ScreenArea};

/// Cross-Unix input injector (`XTest` on Linux X11, `CoreGraphics` `CGEventPost` on macOS).
#[derive(Debug)]
pub struct UnixInputInjector {
    #[cfg(target_os = "linux")]
    x11: Option<crate::input::x11::X11InputInjector>,
    #[cfg(target_os = "macos")]
    mac: macos::MacOsInputInjector,
}

impl Default for UnixInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl UnixInputInjector {
    /// Initializes the best available Unix input injector for the current display server.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(target_os = "linux")]
        {
            let x11 = if !crate::wayland::is_session()
                && std::env::var_os("DISPLAY").is_some_and(|d| !d.is_empty())
            {
                match crate::input::x11::X11InputInjector::new() {
                    Ok(inj) => Some(inj),
                    Err(err) => {
                        tracing::warn!(target: "RfbServerInput", %err, "X11 XTest injector unavailable");
                        None
                    }
                }
            } else {
                None
            };
            Self { x11 }
        }
        #[cfg(target_os = "macos")]
        {
            tracing::info!(target: "RfbServerInput", "Initialized macOS CoreGraphics CGEventPost injector");
            Self {
                mac: macos::MacOsInputInjector::default(),
            }
        }
    }
}

impl InputInjector for UnixInputInjector {
    fn release_all(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(ref mut x11) = self.x11 {
            x11.release_all();
        }
        #[cfg(target_os = "macos")]
        self.mac.release_all();
    }

    fn inject_pointer(
        &mut self,
        button_mask: u8,
        ext_buttons: u8,
        x: u16,
        y: u16,
        area: ScreenArea,
    ) -> Result<(), ServerError> {
        #[cfg(target_os = "linux")]
        {
            if let Some(ref mut x11) = self.x11 {
                return x11.inject_pointer(button_mask, ext_buttons, x, y, area);
            }
            Ok(())
        }
        #[cfg(target_os = "macos")]
        {
            self.mac
                .inject_pointer(button_mask, ext_buttons, x, y, area)
        }
    }

    fn inject_key(
        &mut self,
        down: bool,
        keysym: u32,
        xt_scancode: Option<u32>,
    ) -> Result<(), ServerError> {
        #[cfg(target_os = "linux")]
        {
            if let Some(ref mut x11) = self.x11 {
                return x11.inject_key(down, keysym, xt_scancode);
            }
            Ok(())
        }
        #[cfg(target_os = "macos")]
        {
            self.mac.inject_key(down, keysym, xt_scancode)
        }
    }

    fn inject_sas(&mut self) -> Result<(), ServerError> {
        #[cfg(target_os = "linux")]
        {
            if let Some(ref mut x11) = self.x11 {
                return x11.inject_sas();
            }
            Ok(())
        }
        #[cfg(target_os = "macos")]
        {
            self.mac.inject_sas()
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::HashSet;
    use std::ffi::c_void;

    use rfb_core::pointer_buttons;

    use crate::error::ServerError;
    use crate::input::{ScreenArea, keysym_to_unicode};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    const K_CG_HID_EVENT_TAP: u32 = 0;
    const K_CG_SCROLL_EVENT_UNIT_LINE: u32 = 1;

    const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
    const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
    const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
    const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
    const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
    const K_CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
    const K_CG_EVENT_RIGHT_MOUSE_DRAGGED: u32 = 7;
    const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
    const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;
    const K_CG_EVENT_OTHER_MOUSE_DRAGGED: u32 = 27;

    const K_CG_MOUSE_BUTTON_LEFT: u32 = 0;
    const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
    const K_CG_MOUSE_BUTTON_CENTER: u32 = 2;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventCreateMouseEvent(
            source: *const c_void,
            mouse_type: u32,
            mouse_cursor_position: CGPoint,
            mouse_button: u32,
        ) -> *mut c_void;
        fn CGEventCreateKeyboardEvent(
            source: *const c_void,
            virtual_key: u16,
            key_down: bool,
        ) -> *mut c_void;
        fn CGEventKeyboardSetUnicodeString(
            event: *mut c_void,
            string_length: usize,
            unicode_string: *const u16,
        );
        fn CGEventCreateScrollWheelEvent(
            source: *const c_void,
            units: u32,
            wheel_count: u32,
            wheel1: i32,
            wheel2: i32,
        ) -> *mut c_void;
        fn CGEventPost(tap: u32, event: *mut c_void);
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    #[derive(Debug, Default)]
    pub(super) struct MacOsInputInjector {
        last_buttons: u8,
        last_pos: (f64, f64),
        pressed_keycodes: HashSet<u16>,
    }

    impl MacOsInputInjector {
        fn post_mouse(&self, ev_type: u32, pos: CGPoint, button: u32) {
            // SAFETY: CoreGraphics mouse event creation, posting, and CFRelease.
            unsafe {
                let ev = CGEventCreateMouseEvent(std::ptr::null(), ev_type, pos, button);
                if !ev.is_null() {
                    CGEventPost(K_CG_HID_EVENT_TAP, ev);
                    CFRelease(ev.cast());
                }
            }
        }

        fn post_key(&mut self, vk: u16, down: bool, unicode: Option<char>) {
            if down {
                self.pressed_keycodes.insert(vk);
            } else {
                self.pressed_keycodes.remove(&vk);
            }
            // SAFETY: CoreGraphics keyboard event creation, optional UTF-16 string, posting, and CFRelease.
            unsafe {
                let ev = CGEventCreateKeyboardEvent(std::ptr::null(), vk, down);
                if !ev.is_null() {
                    if let Some(ch) = unicode {
                        let mut buf = [0u16; 2];
                        let slice = ch.encode_utf16(&mut buf);
                        CGEventKeyboardSetUnicodeString(ev, slice.len(), slice.as_ptr());
                    }
                    CGEventPost(K_CG_HID_EVENT_TAP, ev);
                    CFRelease(ev.cast());
                }
            }
        }

        pub(super) fn release_all(&mut self) {
            let pos = CGPoint {
                x: self.last_pos.0,
                y: self.last_pos.1,
            };
            if (self.last_buttons & pointer_buttons::LEFT) != 0 {
                self.post_mouse(K_CG_EVENT_LEFT_MOUSE_UP, pos, K_CG_MOUSE_BUTTON_LEFT);
            }
            if (self.last_buttons & pointer_buttons::RIGHT) != 0 {
                self.post_mouse(K_CG_EVENT_RIGHT_MOUSE_UP, pos, K_CG_MOUSE_BUTTON_RIGHT);
            }
            if (self.last_buttons & pointer_buttons::MIDDLE) != 0 {
                self.post_mouse(K_CG_EVENT_OTHER_MOUSE_UP, pos, K_CG_MOUSE_BUTTON_CENTER);
            }
            self.last_buttons = 0;
            let keys: Vec<u16> = self.pressed_keycodes.drain().collect();
            for vk in keys {
                self.post_key(vk, false, None);
            }
        }

        pub(super) fn inject_pointer(
            &mut self,
            button_mask: u8,
            _ext_buttons: u8,
            x: u16,
            y: u16,
            area: ScreenArea,
        ) -> Result<(), ServerError> {
            let pos = CGPoint {
                x: f64::from(area.x) + f64::from(x),
                y: f64::from(area.y) + f64::from(y),
            };
            self.last_pos = (pos.x, pos.y);
            let prev = self.last_buttons;
            self.last_buttons = button_mask;

            let mut button_changed = false;
            for (bit, down_ev, up_ev, btn) in [
                (
                    pointer_buttons::LEFT,
                    K_CG_EVENT_LEFT_MOUSE_DOWN,
                    K_CG_EVENT_LEFT_MOUSE_UP,
                    K_CG_MOUSE_BUTTON_LEFT,
                ),
                (
                    pointer_buttons::RIGHT,
                    K_CG_EVENT_RIGHT_MOUSE_DOWN,
                    K_CG_EVENT_RIGHT_MOUSE_UP,
                    K_CG_MOUSE_BUTTON_RIGHT,
                ),
                (
                    pointer_buttons::MIDDLE,
                    K_CG_EVENT_OTHER_MOUSE_DOWN,
                    K_CG_EVENT_OTHER_MOUSE_UP,
                    K_CG_MOUSE_BUTTON_CENTER,
                ),
            ] {
                let was = (prev & bit) != 0;
                let now = (button_mask & bit) != 0;
                if now != was {
                    button_changed = true;
                    self.post_mouse(if now { down_ev } else { up_ev }, pos, btn);
                }
            }

            if !button_changed {
                let (ev_type, btn) = if (button_mask & pointer_buttons::LEFT) != 0 {
                    (K_CG_EVENT_LEFT_MOUSE_DRAGGED, K_CG_MOUSE_BUTTON_LEFT)
                } else if (button_mask & pointer_buttons::RIGHT) != 0 {
                    (K_CG_EVENT_RIGHT_MOUSE_DRAGGED, K_CG_MOUSE_BUTTON_RIGHT)
                } else if (button_mask & pointer_buttons::MIDDLE) != 0 {
                    (K_CG_EVENT_OTHER_MOUSE_DRAGGED, K_CG_MOUSE_BUTTON_CENTER)
                } else {
                    (K_CG_EVENT_MOUSE_MOVED, K_CG_MOUSE_BUTTON_LEFT)
                };
                self.post_mouse(ev_type, pos, btn);
            }

            let dy = if (button_mask & pointer_buttons::WHEEL_UP) != 0 {
                3
            } else if (button_mask & pointer_buttons::WHEEL_DOWN) != 0 {
                -3
            } else {
                0
            };
            let dx = if (button_mask & pointer_buttons::WHEEL_LEFT) != 0 {
                3
            } else if (button_mask & pointer_buttons::WHEEL_RIGHT) != 0 {
                -3
            } else {
                0
            };
            if dy != 0 || dx != 0 {
                // SAFETY: CoreGraphics scroll wheel event creation, posting, and CFRelease.
                unsafe {
                    let ev = CGEventCreateScrollWheelEvent(
                        std::ptr::null(),
                        K_CG_SCROLL_EVENT_UNIT_LINE,
                        2,
                        dy,
                        dx,
                    );
                    if !ev.is_null() {
                        CGEventPost(K_CG_HID_EVENT_TAP, ev);
                        CFRelease(ev.cast());
                    }
                }
            }
            Ok(())
        }

        pub(super) fn inject_key(
            &mut self,
            down: bool,
            keysym: u32,
            _xt_scancode: Option<u32>,
        ) -> Result<(), ServerError> {
            if let Some(vk) = keysym_to_macos_vk(keysym) {
                self.post_key(vk, down, None);
            } else if let Some(ch) = keysym_to_unicode(keysym) {
                self.post_key(0, down, Some(ch));
            }
            Ok(())
        }

        pub(super) fn inject_sas(&mut self) -> Result<(), ServerError> {
            Ok(())
        }
    }

    const fn keysym_to_macos_vk(keysym: u32) -> Option<u16> {
        match keysym {
            0xFF08 => Some(0x33),          // BackSpace -> kVK_Delete
            0xFF09 => Some(0x30),          // Tab
            0xFF0D | 0xFF8D => Some(0x24), // Return / KP_Enter
            0xFF1B => Some(0x35),          // Escape
            0xFFFF => Some(0x75),          // Forward Delete
            0xFF50 => Some(0x73),          // Home
            0xFF57 => Some(0x77),          // End
            0xFF55 => Some(0x74),          // Page_Up
            0xFF56 => Some(0x79),          // Page_Down
            0xFF51 => Some(0x7B),          // Left
            0xFF52 => Some(0x7E),          // Up
            0xFF53 => Some(0x7C),          // Right
            0xFF54 => Some(0x7D),          // Down
            0xFFE1 => Some(0x38),          // Shift_L
            0xFFE2 => Some(0x3C),          // Shift_R
            0xFFE3 => Some(0x3B),          // Control_L
            0xFFE4 => Some(0x3E),          // Control_R
            0xFFE5 => Some(0x39),          // Caps_Lock
            0xFFE9 => Some(0x3A),          // Option_L
            0xFFEA => Some(0x3D),          // Option_R
            0xFFEB | 0xFFEC => Some(0x37), // Command
            0xFFBE => Some(0x7A),          // F1
            0xFFBF => Some(0x78),          // F2
            0xFFC0 => Some(0x63),          // F3
            0xFFC1 => Some(0x76),          // F4
            0xFFC2 => Some(0x60),          // F5
            0xFFC3 => Some(0x61),          // F6
            0xFFC4 => Some(0x62),          // F7
            0xFFC5 => Some(0x64),          // F8
            0xFFC6 => Some(0x65),          // F9
            0xFFC7 => Some(0x6D),          // F10
            0xFFC8 => Some(0x67),          // F11
            0xFFC9 => Some(0x6F),          // F12
            _ => None,
        }
    }
}
