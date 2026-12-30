//! Coordinate mapping and `winit` -> RFB `KeyEvent` / `PointerEvent` translation.

use std::collections::{HashMap, HashSet};

use rfb_core::keysym::{AltGrTracker, NamedKey, char_to_keysym, named_key_to_keysym, sym};
use rfb_core::pointer_buttons;
use rfb_platform::{GrabbedKey, ModifierKey, SystemKey};
use winit::event::{ElementState, KeyEvent as WinitKeyEvent, MouseButton, MouseScrollDelta};
use winit::keyboard::{
    Key, KeyCode, KeyLocation, ModifiersState, NamedKey as WinitNamedKey, PhysicalKey,
};

/// A single translated RFB keyboard event carrying both X11 `KeySym` and an optional
/// QEMU/RFB XT Set 1 scancode (`-258`).
///
/// When `keycode` is `None`, the session sends a standard RFC 6143 `KeyEvent (4)` so
/// remote servers (`WayVNC`, `TigerVNC`, `RealVNC`, `QEMU`, etc.) resolve the exact
/// `keysym` independently of remote `NumLock` state or remote keyboard layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranslatedKey {
    /// `true` for key press, `false` for release.
    pub down: bool,
    /// X11 `KeySym`.
    pub keysym: u32,
    /// Optional RFB/XT Set 1 scancode (`None` forces keysym-only `KeyEvent`).
    pub keycode: Option<u32>,
}

/// Per-session keyboard translation state tracking Windows `AltGr` chords and currently
/// held physical keys so press/release events always stay balanced (even if `NumLock`,
/// `Shift`, or window focus changes while keys are held).
#[derive(Debug, Default)]
pub struct KeyboardState {
    altgr: AltGrTracker,
    pressed: HashMap<PhysicalKey, (u32, Option<u32>)>,
    /// Held keys whose release was already sent together with the press.
    tapped: HashSet<PhysicalKey>,
}

impl KeyboardState {
    /// Creates a fresh keyboard state with no keys held.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Translates a `winit` keyboard event into a sequence of [`TranslatedKey`] events.
    ///
    /// Guarantees:
    /// - Numpad digits (`0..=9`, `.`, `,`) when local `NumLock` is ON emit standard ASCII
    ///   `KeyEvent`s (`keycode: None`) so they type digits reliably even when remote
    ///   `NumLock` is OFF (e.g., `WayVNC` / Linux defaults).
    /// - Numpad navigation (`Home`, `Up`, `PgUp`, `Left`, `Right`, `End`, `Down`, `PgDn`,
    ///   `Insert`, `Delete`) when local `NumLock` is OFF emits dedicated non-numpad
    ///   extended XT scancodes (`0xC7..=0xD3`) so they navigate reliably even when remote
    ///   `NumLock` is ON.
    /// - Numpad 5 with `NumLock` OFF (`WinitNamedKey::Clear` / `VK_CLEAR`) maps to
    ///   `KP_Begin` (`0xFF9D`) instead of being dropped.
    /// - Windows `AltGr` chords (`Control_L + Alt_R + char`) release real modifier
    ///   scancodes (`0x1D`, `0xB8`) before sending the composed Unicode `keysym`.
    /// - Key releases always mirror the exact `(keysym, keycode)` sent at press time.
    /// - Releases and repeats of keys that were not pressed here (e.g. pressed in a text field
    ///   that closed in the meantime) are ignored.
    pub fn translate(
        &mut self,
        event: &WinitKeyEvent,
        modifiers: ModifiersState,
    ) -> Vec<TranslatedKey> {
        let down = event.state == ElementState::Pressed;
        if event.repeat && !self.is_held(event.physical_key) {
            return Vec::new();
        }
        self.translate_parts(
            down,
            event.physical_key,
            &event.logical_key,
            event.location,
            event.text.as_deref(),
            modifiers,
        )
    }

    /// Translates a shortcut key that was kept away from the local desktop.
    pub fn translate_grabbed(&mut self, grabbed: &GrabbedKey) -> Vec<TranslatedKey> {
        let mut out = Vec::new();
        if grabbed.down {
            // The events of these modifiers may still be on their way to the window.
            for modifier in &grabbed.modifiers {
                let (code, named, location) = match modifier {
                    ModifierKey::ShiftLeft => {
                        (KeyCode::ShiftLeft, WinitNamedKey::Shift, KeyLocation::Left)
                    }
                    ModifierKey::ShiftRight => (
                        KeyCode::ShiftRight,
                        WinitNamedKey::Shift,
                        KeyLocation::Right,
                    ),
                    ModifierKey::ControlLeft => (
                        KeyCode::ControlLeft,
                        WinitNamedKey::Control,
                        KeyLocation::Left,
                    ),
                    ModifierKey::ControlRight => (
                        KeyCode::ControlRight,
                        WinitNamedKey::Control,
                        KeyLocation::Right,
                    ),
                    ModifierKey::AltLeft => {
                        (KeyCode::AltLeft, WinitNamedKey::Alt, KeyLocation::Left)
                    }
                    ModifierKey::AltRight => {
                        (KeyCode::AltRight, WinitNamedKey::Alt, KeyLocation::Right)
                    }
                };
                if !self.is_held(PhysicalKey::Code(code)) {
                    out.extend(self.translate_named(true, code, named, location));
                }
            }
        }
        let (code, named, location) = match grabbed.key {
            SystemKey::Tab => (KeyCode::Tab, WinitNamedKey::Tab, KeyLocation::Standard),
            SystemKey::Escape => (
                KeyCode::Escape,
                WinitNamedKey::Escape,
                KeyLocation::Standard,
            ),
            SystemKey::Space => (KeyCode::Space, WinitNamedKey::Space, KeyLocation::Standard),
            SystemKey::F4 => (KeyCode::F4, WinitNamedKey::F4, KeyLocation::Standard),
            SystemKey::PrintScreen => (
                KeyCode::PrintScreen,
                WinitNamedKey::PrintScreen,
                KeyLocation::Standard,
            ),
            SystemKey::SuperLeft => (KeyCode::SuperLeft, WinitNamedKey::Super, KeyLocation::Left),
            SystemKey::SuperRight => (
                KeyCode::SuperRight,
                WinitNamedKey::Super,
                KeyLocation::Right,
            ),
        };
        out.extend(self.translate_named(grabbed.down, code, named, location));
        out
    }

    fn translate_named(
        &mut self,
        down: bool,
        code: KeyCode,
        named: WinitNamedKey,
        location: KeyLocation,
    ) -> Vec<TranslatedKey> {
        self.translate_parts(
            down,
            PhysicalKey::Code(code),
            &Key::Named(named),
            location,
            None,
            ModifiersState::empty(),
        )
    }

    fn is_held(&self, physical: PhysicalKey) -> bool {
        self.pressed.contains_key(&physical) || self.tapped.contains(&physical)
    }

    /// Whether the remote side still sees at least one key as pressed.
    #[must_use]
    pub fn has_pressed_keys(&self) -> bool {
        !self.pressed.is_empty()
    }

    /// Records a press and returns the events for it.
    fn press(
        &mut self,
        physical: PhysicalKey,
        keysym: u32,
        keycode: Option<u32>,
    ) -> Vec<TranslatedKey> {
        let mut out = Vec::with_capacity(1);
        // A repeat can have another symbol than the first press, e.g. after Shift changed.
        if let Some(old) = self.pressed.insert(physical, (keysym, keycode))
            && old != (keysym, keycode)
        {
            out.push(TranslatedKey {
                down: false,
                keysym: old.0,
                keycode: old.1,
            });
        }
        out.push(TranslatedKey {
            down: true,
            keysym,
            keycode,
        });
        out
    }

    /// Releases every currently held key and resets `AltGr` tracking (call on window focus loss).
    pub fn release_all(&mut self) -> Vec<TranslatedKey> {
        self.altgr.reset();
        self.tapped.clear();
        self.pressed
            .drain()
            .map(|(_, (keysym, keycode))| TranslatedKey {
                down: false,
                keysym,
                keycode,
            })
            .collect()
    }

    #[allow(clippy::too_many_lines)]
    fn translate_parts(
        &mut self,
        down: bool,
        physical: PhysicalKey,
        logical: &Key,
        location: KeyLocation,
        text: Option<&str>,
        modifiers: ModifiersState,
    ) -> Vec<TranslatedKey> {
        // 1. Key release: always mirror exact (keysym, keycode) sent on press to prevent stuck keys.
        if !down {
            if let Some(mod_ks) = physical_modifier_keysym(physical) {
                self.altgr.on_modifier(mod_ks, false);
            }
            self.tapped.remove(&physical);
            let Some((keysym, keycode)) = self.pressed.remove(&physical) else {
                return Vec::new();
            };
            self.altgr.on_modifier(keysym, false);
            return vec![TranslatedKey {
                down: false,
                keysym,
                keycode,
            }];
        }

        // 2. NumLock-affected Numpad keys (`0..=9`, `.`, `,`):
        //    Resolve using local OS logical_key so behavior ALWAYS matches local NumLock LED,
        //    never inverting when remote NumLock differs (WayVNC/Linux vs Windows).
        if is_numlock_numpad_key(physical, location)
            && let Some((keysym, keycode)) = resolve_numlock_numpad(physical, logical)
        {
            return self.press(physical, keysym, keycode);
        }

        // 3. Standard logical key resolution (named keys, ASCII, Turkish/Unicode).
        if let Some(keysym) = logical_key_to_keysym(logical, location) {
            self.altgr.on_modifier(keysym, true);

            // Windows synthetic AltGr chord (`Control_L + Alt_R + printable`):
            // Release actual Control_L (0x1D) and Alt_R (0xB8) scancodes, emit the composed
            // character via standard KeyEvent (keycode: None), then restore modifiers.
            if self.altgr.is_altgr_chord_active() && !is_modifier_keysym(keysym) {
                self.tapped.insert(physical);
                return vec![
                    TranslatedKey {
                        down: false,
                        keysym: sym::CONTROL_L,
                        keycode: Some(0x1D),
                    },
                    TranslatedKey {
                        down: false,
                        keysym: sym::ALT_R,
                        keycode: Some(0xB8),
                    },
                    TranslatedKey {
                        down: true,
                        keysym,
                        keycode: None,
                    },
                    TranslatedKey {
                        down: false,
                        keysym,
                        keycode: None,
                    },
                    TranslatedKey {
                        down: true,
                        keysym: sym::ALT_R,
                        keycode: Some(0xB8),
                    },
                    TranslatedKey {
                        down: true,
                        keysym: sym::CONTROL_L,
                        keycode: Some(0x1D),
                    },
                ];
            }

            // For non-ASCII printable characters (e.g. Turkish ğ/Ğ/ş/Ş/ı/İ/ö/Ö/ü/Ü/ç/Ç/€)
            // when no Ctrl/Alt/Super shortcut modifier is held, send standard KeyEvent
            // (keycode: None) so remote servers with a different keyboard layout (e.g. US Pi)
            // do not discard the Unicode keysym in favor of a raw US scancode.
            let has_shortcut_mod =
                modifiers.control_key() || modifiers.alt_key() || modifiers.super_key();
            let keycode = if !has_shortcut_mod && is_non_ascii_character_key(logical) {
                None
            } else {
                physical_key_to_xt_scancode(physical)
            };

            return self.press(physical, keysym, keycode);
        }

        // 4. Fallback: inspect committed UTF-8 text (e.g. IME / dead-key composed characters).
        if let Some(txt) = text {
            let mut out = Vec::new();
            for ch in txt.chars() {
                if let Some(ks) = char_to_keysym(ch) {
                    // The release event carries no text, so it could not be translated.
                    out.extend([true, false].map(|down| TranslatedKey {
                        down,
                        keysym: ks,
                        keycode: None,
                    }));
                }
            }
            if !out.is_empty() {
                self.tapped.insert(physical);
            }
            return out;
        }

        Vec::new()
    }
}

/// Maps a logical viewport point `(px, py)` inside `viewport` onto remote framebuffer
/// coordinates `(fb_x, fb_y)` clamped to `0..fb_width` and `0..fb_height`.
#[must_use]
#[allow(dead_code)]
pub fn viewport_to_framebuffer(
    pos: egui::Pos2,
    viewport: egui::Rect,
    fb_width: u16,
    fb_height: u16,
) -> Option<(u16, u16)> {
    if !viewport.contains(pos)
        || viewport.width() <= 0.0
        || viewport.height() <= 0.0
        || fb_width == 0
        || fb_height == 0
    {
        return None;
    }

    let nx = ((pos.x - viewport.left()) / viewport.width()).clamp(0.0, 1.0);
    let ny = ((pos.y - viewport.top()) / viewport.height()).clamp(0.0, 1.0);

    let max_x = fb_width.saturating_sub(1);
    let max_y = fb_height.saturating_sub(1);

    let x = floor_clamped_u16(nx * f32::from(fb_width), max_x);
    let y = floor_clamped_u16(ny * f32::from(fb_height), max_y);
    Some((x, y))
}

/// Maps a remote framebuffer coordinate `(fb_x, fb_y)` back into logical screen coordinates
/// inside `viewport` (pixel-center aligned) for rendering the remote cursor overlay.
#[must_use]
#[allow(dead_code)]
pub fn framebuffer_to_viewport(
    fb_x: u16,
    fb_y: u16,
    viewport: egui::Rect,
    fb_width: u16,
    fb_height: u16,
) -> Option<egui::Pos2> {
    if viewport.width() <= 0.0 || viewport.height() <= 0.0 || fb_width == 0 || fb_height == 0 {
        return None;
    }
    let clamped_x = fb_x.min(fb_width.saturating_sub(1));
    let clamped_y = fb_y.min(fb_height.saturating_sub(1));
    let u = (f32::from(clamped_x) + 0.5) / f32::from(fb_width);
    let v = (f32::from(clamped_y) + 0.5) / f32::from(fb_height);
    Some(egui::pos2(
        viewport.left() + u * viewport.width(),
        viewport.top() + v * viewport.height(),
    ))
}

#[allow(dead_code, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn floor_clamped_u16(val: f32, max_val: u16) -> u16 {
    (val.floor().clamp(0.0, f32::from(max_val)) as u16).min(max_val)
}

/// Converts a `winit::event::MouseButton` into its RFC 6143 standard button mask bit (bits 0..=6).
#[must_use]
pub const fn mouse_button_bit(button: MouseButton) -> Option<u8> {
    match button {
        MouseButton::Left => Some(pointer_buttons::LEFT),
        MouseButton::Middle => Some(pointer_buttons::MIDDLE),
        MouseButton::Right => Some(pointer_buttons::RIGHT),
        _ => None,
    }
}

/// Converts extra mouse buttons (`Back`, `Forward`) into the `ExtendedMouseButtons (-316)` mask.
#[must_use]
pub const fn extended_mouse_button_bit(button: MouseButton) -> Option<u8> {
    match button {
        MouseButton::Back => Some(pointer_buttons::EXT_BACK),
        MouseButton::Forward => Some(pointer_buttons::EXT_FORWARD),
        _ => None,
    }
}

/// Maps a physical `winit::keyboard::PhysicalKey` to its RFB/QEMU XT Set 1 scancode (`-258`).
///
/// Single-byte XT scancodes (`< 0x80`) are returned directly; `0xE0`-prefixed extended XT
/// scancodes are encoded as `0x80 | code` per the QEMU Extended Key Event RFB specification.
#[must_use]
#[allow(clippy::too_many_lines)]
pub const fn physical_key_to_xt_scancode(physical: PhysicalKey) -> Option<u32> {
    let PhysicalKey::Code(code) = physical else {
        return None;
    };
    let sc: u32 = match code {
        KeyCode::Escape => 0x01,
        KeyCode::Digit1 => 0x02,
        KeyCode::Digit2 => 0x03,
        KeyCode::Digit3 => 0x04,
        KeyCode::Digit4 => 0x05,
        KeyCode::Digit5 => 0x06,
        KeyCode::Digit6 => 0x07,
        KeyCode::Digit7 => 0x08,
        KeyCode::Digit8 => 0x09,
        KeyCode::Digit9 => 0x0A,
        KeyCode::Digit0 => 0x0B,
        KeyCode::Minus => 0x0C,
        KeyCode::Equal => 0x0D,
        KeyCode::Backspace => 0x0E,
        KeyCode::Tab => 0x0F,
        KeyCode::KeyQ => 0x10,
        KeyCode::KeyW => 0x11,
        KeyCode::KeyE => 0x12,
        KeyCode::KeyR => 0x13,
        KeyCode::KeyT => 0x14,
        KeyCode::KeyY => 0x15,
        KeyCode::KeyU => 0x16,
        KeyCode::KeyI => 0x17,
        KeyCode::KeyO => 0x18,
        KeyCode::KeyP => 0x19,
        KeyCode::BracketLeft => 0x1A,
        KeyCode::BracketRight => 0x1B,
        KeyCode::Enter => 0x1C,
        KeyCode::ControlLeft => 0x1D,
        KeyCode::KeyA => 0x1E,
        KeyCode::KeyS => 0x1F,
        KeyCode::KeyD => 0x20,
        KeyCode::KeyF => 0x21,
        KeyCode::KeyG => 0x22,
        KeyCode::KeyH => 0x23,
        KeyCode::KeyJ => 0x24,
        KeyCode::KeyK => 0x25,
        KeyCode::KeyL => 0x26,
        KeyCode::Semicolon => 0x27,
        KeyCode::Quote => 0x28,
        KeyCode::Backquote => 0x29,
        KeyCode::ShiftLeft => 0x2A,
        KeyCode::Backslash => 0x2B,
        KeyCode::KeyZ => 0x2C,
        KeyCode::KeyX => 0x2D,
        KeyCode::KeyC => 0x2E,
        KeyCode::KeyV => 0x2F,
        KeyCode::KeyB => 0x30,
        KeyCode::KeyN => 0x31,
        KeyCode::KeyM => 0x32,
        KeyCode::Comma => 0x33,
        KeyCode::Period => 0x34,
        KeyCode::Slash => 0x35,
        KeyCode::ShiftRight => 0x36,
        KeyCode::NumpadMultiply => 0x37,
        KeyCode::AltLeft => 0x38,
        KeyCode::Space => 0x39,
        KeyCode::CapsLock => 0x3A,
        KeyCode::F1 => 0x3B,
        KeyCode::F2 => 0x3C,
        KeyCode::F3 => 0x3D,
        KeyCode::F4 => 0x3E,
        KeyCode::F5 => 0x3F,
        KeyCode::F6 => 0x40,
        KeyCode::F7 => 0x41,
        KeyCode::F8 => 0x42,
        KeyCode::F9 => 0x43,
        KeyCode::F10 => 0x44,
        KeyCode::NumLock => 0x45,
        KeyCode::ScrollLock => 0x46,
        KeyCode::Numpad7 => 0x47,
        KeyCode::Numpad8 => 0x48,
        KeyCode::Numpad9 => 0x49,
        KeyCode::NumpadSubtract => 0x4A,
        KeyCode::Numpad4 => 0x4B,
        KeyCode::Numpad5 => 0x4C,
        KeyCode::Numpad6 => 0x4D,
        KeyCode::NumpadAdd => 0x4E,
        KeyCode::Numpad1 => 0x4F,
        KeyCode::Numpad2 => 0x50,
        KeyCode::Numpad3 => 0x51,
        KeyCode::Numpad0 => 0x52,
        KeyCode::NumpadDecimal => 0x53,
        KeyCode::IntlBackslash => 0x56,
        KeyCode::F11 => 0x57,
        KeyCode::F12 => 0x58,
        // F13..F24 (standard QEMU/RFB AT Set 1 extended scancodes)
        KeyCode::F13 => 0x64,
        KeyCode::F14 => 0x65,
        KeyCode::F15 => 0x66,
        KeyCode::F16 => 0x67,
        KeyCode::F17 => 0x68,
        KeyCode::F18 => 0x69,
        KeyCode::F19 => 0x6A,
        KeyCode::F20 => 0x6B,
        KeyCode::F21 => 0x6C,
        KeyCode::F22 => 0x6D,
        KeyCode::F23 => 0x6E,
        KeyCode::F24 => 0x76,
        // Japanese / international physical keys (Set 1)
        KeyCode::KanaMode => 0x70,
        KeyCode::IntlRo => 0x73,
        KeyCode::Convert => 0x79,
        KeyCode::NonConvert => 0x7B,
        KeyCode::IntlYen => 0x7D,
        // 0xE0-prefixed extended XT scancodes encoded as `0x80 | code`
        KeyCode::NumpadEnter => 0x9C,
        KeyCode::ControlRight => 0x9D,
        KeyCode::NumpadDivide => 0xB5,
        KeyCode::PrintScreen => 0xB7,
        KeyCode::AltRight => 0xB8,
        // QEMU RFB extended Pause/Break scancode
        KeyCode::Pause => 0xC6,
        KeyCode::Home => 0xC7,
        KeyCode::ArrowUp => 0xC8,
        KeyCode::PageUp => 0xC9,
        KeyCode::ArrowLeft => 0xCB,
        KeyCode::ArrowRight => 0xCD,
        KeyCode::End => 0xCF,
        KeyCode::ArrowDown => 0xD0,
        KeyCode::PageDown => 0xD1,
        KeyCode::Insert => 0xD2,
        KeyCode::Delete => 0xD3,
        KeyCode::SuperLeft => 0xDB,
        KeyCode::SuperRight => 0xDC,
        KeyCode::ContextMenu => 0xDD,
        // Media keys (0xE0-prefixed Set 1 -> 0x80 | code)
        KeyCode::MediaTrackPrevious => 0x90,
        KeyCode::MediaTrackNext => 0x99,
        KeyCode::AudioVolumeMute => 0xA0,
        KeyCode::MediaPlayPause => 0xA2,
        KeyCode::MediaStop => 0xA4,
        KeyCode::AudioVolumeDown => 0xAE,
        KeyCode::AudioVolumeUp => 0xB0,
        _ => return None,
    };
    Some(sc)
}

/// Fractional scroll wheel accumulator converting smooth touchpad `PixelDelta` and
/// multi-line `LineDelta` events into proportional discrete RFB wheel button pulses.
#[derive(Debug, Default, Clone)]
pub struct ScrollAccumulator {
    accum_x: f32,
    accum_y: f32,
}

impl ScrollAccumulator {
    /// Touchpad pixels equivalent to one discrete RFB wheel notch.
    const PIXELS_PER_STEP: f32 = 40.0;
    /// Maximum discrete wheel steps emitted from a single event (prevents event storms).
    const MAX_STEPS_PER_EVENT: usize = 12;

    /// Resets accumulated fractional remainder (call on focus loss or reconnect).
    pub const fn reset(&mut self) {
        self.accum_x = 0.0;
        self.accum_y = 0.0;
    }

    /// Consumes a `winit::event::MouseScrollDelta` and returns the ordered list of RFB wheel
    /// button bit pulses to send (`WHEEL_UP`, `WHEEL_DOWN`, `WHEEL_LEFT`, `WHEEL_RIGHT`).
    pub fn push(&mut self, delta: MouseScrollDelta) -> Vec<u8> {
        let (dx, dy) = match delta {
            MouseScrollDelta::LineDelta(x, y) => (x, y),
            MouseScrollDelta::PixelDelta(pos) =>
            {
                #[allow(clippy::cast_possible_truncation)]
                (
                    (pos.x as f32) / Self::PIXELS_PER_STEP,
                    (pos.y as f32) / Self::PIXELS_PER_STEP,
                )
            }
        };

        // Reset residual remainder if scroll direction reversed so response stays crisp.
        if (dx > 0.0 && self.accum_x < 0.0) || (dx < 0.0 && self.accum_x > 0.0) {
            self.accum_x = 0.0;
        }
        if (dy > 0.0 && self.accum_y < 0.0) || (dy < 0.0 && self.accum_y > 0.0) {
            self.accum_y = 0.0;
        }

        self.accum_x += dx;
        self.accum_y += dy;

        let mut pulses = Vec::new();

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let v_steps = (self.accum_y.abs().floor() as usize).min(Self::MAX_STEPS_PER_EVENT);
        if v_steps > 0 {
            let v_steps_f = f32::from(u8::try_from(v_steps).unwrap_or(u8::MAX));
            let bit = if self.accum_y > 0.0 {
                self.accum_y -= v_steps_f;
                pointer_buttons::WHEEL_UP
            } else {
                self.accum_y += v_steps_f;
                pointer_buttons::WHEEL_DOWN
            };
            pulses.extend(std::iter::repeat_n(bit, v_steps));
        }

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let h_steps = (self.accum_x.abs().floor() as usize).min(Self::MAX_STEPS_PER_EVENT);
        if h_steps > 0 {
            let h_steps_f = f32::from(u8::try_from(h_steps).unwrap_or(u8::MAX));
            let bit = if self.accum_x < 0.0 {
                self.accum_x += h_steps_f;
                pointer_buttons::WHEEL_LEFT
            } else {
                self.accum_x -= h_steps_f;
                pointer_buttons::WHEEL_RIGHT
            };
            pulses.extend(std::iter::repeat_n(bit, h_steps));
        }

        pulses
    }
}

/// Converts a `winit::event::MouseScrollDelta` into `(vertical_bit, horizontal_bit)` pulses.
///
/// RFB encodes mouse wheel steps as momentary button presses (bit 3=up, 4=down, 5=left, 6=right)
/// immediately followed by a release.
#[must_use]
#[allow(dead_code)]
pub fn scroll_delta_bits(delta: MouseScrollDelta) -> (Option<u8>, Option<u8>) {
    let (dx, dy) = match delta {
        MouseScrollDelta::LineDelta(x, y) => (x, y),
        MouseScrollDelta::PixelDelta(pos) =>
        {
            #[allow(clippy::cast_possible_truncation)]
            ((pos.x as f32), (pos.y as f32))
        }
    };

    let vert = if dy > 0.0 {
        Some(pointer_buttons::WHEEL_UP)
    } else if dy < 0.0 {
        Some(pointer_buttons::WHEEL_DOWN)
    } else {
        None
    };

    let horiz = if dx < 0.0 {
        Some(pointer_buttons::WHEEL_LEFT)
    } else if dx > 0.0 {
        Some(pointer_buttons::WHEEL_RIGHT)
    } else {
        None
    };

    (vert, horiz)
}

const fn is_numlock_numpad_key(physical: PhysicalKey, location: KeyLocation) -> bool {
    matches!(
        physical,
        PhysicalKey::Code(
            KeyCode::Numpad0
                | KeyCode::Numpad1
                | KeyCode::Numpad2
                | KeyCode::Numpad3
                | KeyCode::Numpad4
                | KeyCode::Numpad5
                | KeyCode::Numpad6
                | KeyCode::Numpad7
                | KeyCode::Numpad8
                | KeyCode::Numpad9
                | KeyCode::NumpadDecimal
                | KeyCode::NumpadComma
        )
    ) || (matches!(location, KeyLocation::Numpad)
        && matches!(physical, PhysicalKey::Unidentified(_)))
}

fn resolve_numlock_numpad(physical: PhysicalKey, logical: &Key) -> Option<(u32, Option<u32>)> {
    match logical {
        // Local NumLock ON: emit ASCII digit / decimal via keysym-only KeyEvent (keycode: None)
        // so it works identically even when remote NumLock is OFF.
        Key::Character(text) => {
            let mut chars = text.chars();
            let ch = chars.next()?;
            if chars.next().is_some() {
                return None;
            }
            let ks = char_to_keysym(ch)?;
            Some((ks, None))
        }
        // Local NumLock OFF (or Shift-override): emit dedicated non-numpad extended XT scancodes
        // for navigation keys, and KP_Begin (keycode: None) for Numpad5/Clear.
        Key::Named(named) => {
            if let Some(nav_sc) = nav_named_key_to_xt_scancode(*named) {
                let ks =
                    map_winit_named(*named, KeyLocation::Standard).and_then(named_key_to_keysym)?;
                return Some((ks, Some(nav_sc)));
            }
            if matches!(named, WinitNamedKey::Clear) {
                return Some((sym::KP_BEGIN, None));
            }
            map_winit_named(*named, KeyLocation::Numpad)
                .and_then(named_key_to_keysym)
                .map(|ks| (ks, None))
        }
        // Some platforms/keyboards emit Unidentified for Numpad5 when NumLock is OFF.
        Key::Unidentified(_) if physical == PhysicalKey::Code(KeyCode::Numpad5) => {
            Some((sym::KP_BEGIN, None))
        }
        _ => None,
    }
}

const fn nav_named_key_to_xt_scancode(named: WinitNamedKey) -> Option<u32> {
    match named {
        WinitNamedKey::Home => Some(0xC7),
        WinitNamedKey::ArrowUp => Some(0xC8),
        WinitNamedKey::PageUp => Some(0xC9),
        WinitNamedKey::ArrowLeft => Some(0xCB),
        WinitNamedKey::ArrowRight => Some(0xCD),
        WinitNamedKey::End => Some(0xCF),
        WinitNamedKey::ArrowDown => Some(0xD0),
        WinitNamedKey::PageDown => Some(0xD1),
        WinitNamedKey::Insert => Some(0xD2),
        WinitNamedKey::Delete => Some(0xD3),
        _ => None,
    }
}

const fn physical_modifier_keysym(physical: PhysicalKey) -> Option<u32> {
    match physical {
        PhysicalKey::Code(KeyCode::ControlLeft) => Some(sym::CONTROL_L),
        PhysicalKey::Code(KeyCode::AltRight) => Some(sym::ALT_R),
        _ => None,
    }
}

fn is_non_ascii_character_key(logical: &Key) -> bool {
    let Key::Character(text) = logical else {
        return false;
    };
    let mut chars = text.chars();
    let Some(ch) = chars.next() else {
        return false;
    };
    chars.next().is_none() && !ch.is_ascii()
}

const fn is_modifier_keysym(ks: u32) -> bool {
    matches!(
        ks,
        sym::SHIFT_L
            | sym::SHIFT_R
            | sym::CONTROL_L
            | sym::CONTROL_R
            | sym::ALT_L
            | sym::ALT_R
            | sym::SUPER_L
            | sym::SUPER_R
            | sym::ISO_LEVEL3_SHIFT
    )
}

fn logical_key_to_keysym(key: &Key, location: KeyLocation) -> Option<u32> {
    match key {
        Key::Named(named) => map_winit_named(*named, location).and_then(named_key_to_keysym),
        Key::Character(text) => {
            let mut chars = text.chars();
            let ch = chars.next()?;
            if chars.next().is_some() {
                return None;
            }
            if location == KeyLocation::Numpad
                && let Some(kp) = map_numpad_char(ch)
            {
                return named_key_to_keysym(kp);
            }
            char_to_keysym(ch)
        }
        _ => None,
    }
}

const fn map_numpad_char(ch: char) -> Option<NamedKey> {
    match ch {
        '+' => Some(NamedKey::NumpadAdd),
        '-' => Some(NamedKey::NumpadSubtract),
        '*' => Some(NamedKey::NumpadMultiply),
        '/' => Some(NamedKey::NumpadDivide),
        _ => None,
    }
}

const fn map_winit_named(named: WinitNamedKey, location: KeyLocation) -> Option<NamedKey> {
    match named {
        WinitNamedKey::Backspace => Some(NamedKey::Backspace),
        WinitNamedKey::Tab => Some(NamedKey::Tab),
        WinitNamedKey::Enter => match location {
            KeyLocation::Numpad => Some(NamedKey::NumpadEnter),
            _ => Some(NamedKey::Enter),
        },
        WinitNamedKey::Escape => Some(NamedKey::Escape),
        WinitNamedKey::Space => Some(NamedKey::Space),
        WinitNamedKey::Delete => Some(NamedKey::Delete),
        WinitNamedKey::Insert => Some(NamedKey::Insert),
        WinitNamedKey::Home => Some(NamedKey::Home),
        WinitNamedKey::End => Some(NamedKey::End),
        WinitNamedKey::PageUp => Some(NamedKey::PageUp),
        WinitNamedKey::PageDown => Some(NamedKey::PageDown),
        WinitNamedKey::ArrowLeft => Some(NamedKey::ArrowLeft),
        WinitNamedKey::ArrowUp => Some(NamedKey::ArrowUp),
        WinitNamedKey::ArrowRight => Some(NamedKey::ArrowRight),
        WinitNamedKey::ArrowDown => Some(NamedKey::ArrowDown),
        WinitNamedKey::PrintScreen => Some(NamedKey::PrintScreen),
        WinitNamedKey::Pause => Some(NamedKey::Pause),
        WinitNamedKey::ContextMenu => Some(NamedKey::ContextMenu),
        WinitNamedKey::Clear => Some(NamedKey::Clear),
        WinitNamedKey::CapsLock => Some(NamedKey::CapsLock),
        WinitNamedKey::NumLock => Some(NamedKey::NumLock),
        WinitNamedKey::ScrollLock => Some(NamedKey::ScrollLock),
        WinitNamedKey::Shift => match location {
            KeyLocation::Right => Some(NamedKey::ShiftRight),
            _ => Some(NamedKey::ShiftLeft),
        },
        WinitNamedKey::Control => match location {
            KeyLocation::Right => Some(NamedKey::ControlRight),
            _ => Some(NamedKey::ControlLeft),
        },
        WinitNamedKey::Alt => match location {
            KeyLocation::Right => Some(NamedKey::AltRight),
            _ => Some(NamedKey::AltLeft),
        },
        WinitNamedKey::AltGraph => Some(NamedKey::AltGraph),
        WinitNamedKey::Super => match location {
            KeyLocation::Right => Some(NamedKey::SuperRight),
            _ => Some(NamedKey::SuperLeft),
        },
        WinitNamedKey::F1 => Some(NamedKey::Function(1)),
        WinitNamedKey::F2 => Some(NamedKey::Function(2)),
        WinitNamedKey::F3 => Some(NamedKey::Function(3)),
        WinitNamedKey::F4 => Some(NamedKey::Function(4)),
        WinitNamedKey::F5 => Some(NamedKey::Function(5)),
        WinitNamedKey::F6 => Some(NamedKey::Function(6)),
        WinitNamedKey::F7 => Some(NamedKey::Function(7)),
        WinitNamedKey::F8 => Some(NamedKey::Function(8)),
        WinitNamedKey::F9 => Some(NamedKey::Function(9)),
        WinitNamedKey::F10 => Some(NamedKey::Function(10)),
        WinitNamedKey::F11 => Some(NamedKey::Function(11)),
        WinitNamedKey::F12 => Some(NamedKey::Function(12)),
        WinitNamedKey::F13 => Some(NamedKey::Function(13)),
        WinitNamedKey::F14 => Some(NamedKey::Function(14)),
        WinitNamedKey::F15 => Some(NamedKey::Function(15)),
        WinitNamedKey::F16 => Some(NamedKey::Function(16)),
        WinitNamedKey::F17 => Some(NamedKey::Function(17)),
        WinitNamedKey::F18 => Some(NamedKey::Function(18)),
        WinitNamedKey::F19 => Some(NamedKey::Function(19)),
        WinitNamedKey::F20 => Some(NamedKey::Function(20)),
        WinitNamedKey::F21 => Some(NamedKey::Function(21)),
        WinitNamedKey::F22 => Some(NamedKey::Function(22)),
        WinitNamedKey::F23 => Some(NamedKey::Function(23)),
        WinitNamedKey::F24 => Some(NamedKey::Function(24)),
        WinitNamedKey::AudioVolumeDown => Some(NamedKey::AudioVolumeDown),
        WinitNamedKey::AudioVolumeUp => Some(NamedKey::AudioVolumeUp),
        WinitNamedKey::AudioVolumeMute => Some(NamedKey::AudioVolumeMute),
        WinitNamedKey::MediaPlayPause | WinitNamedKey::MediaPlay => Some(NamedKey::MediaPlayPause),
        WinitNamedKey::MediaPause => Some(NamedKey::MediaPause),
        WinitNamedKey::MediaStop => Some(NamedKey::MediaStop),
        WinitNamedKey::MediaTrackPrevious => Some(NamedKey::MediaTrackPrevious),
        WinitNamedKey::MediaTrackNext => Some(NamedKey::MediaTrackNext),
        WinitNamedKey::Convert => Some(NamedKey::Convert),
        WinitNamedKey::NonConvert => Some(NamedKey::NonConvert),
        WinitNamedKey::KanaMode
        | WinitNamedKey::Hiragana
        | WinitNamedKey::Katakana
        | WinitNamedKey::HiraganaKatakana => Some(NamedKey::KanaMode),
        WinitNamedKey::KanjiMode => Some(NamedKey::KanjiMode),
        WinitNamedKey::ZenkakuHankaku | WinitNamedKey::Hankaku | WinitNamedKey::Zenkaku => {
            Some(NamedKey::ZenkakuHankaku)
        }
        WinitNamedKey::Eisu => Some(NamedKey::Eisu),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewport_coordinate_mapping_clamps_and_scales() {
        let vp = egui::Rect::from_min_size(egui::pos2(10.0, 20.0), egui::vec2(200.0, 100.0));
        assert_eq!(
            viewport_to_framebuffer(egui::pos2(10.0, 20.0), vp, 1920, 1080),
            Some((0, 0))
        );
        assert_eq!(
            viewport_to_framebuffer(egui::pos2(210.0, 120.0), vp, 1920, 1080),
            Some((1919, 1079))
        );
        assert_eq!(
            viewport_to_framebuffer(egui::pos2(110.0, 70.0), vp, 101, 101),
            Some((50, 50))
        );
        assert_eq!(
            viewport_to_framebuffer(egui::pos2(5.0, 20.0), vp, 1920, 1080),
            None
        );
    }

    #[test]
    fn framebuffer_and_viewport_round_trip_with_letterbox() {
        // 16:9 image centered inside a taller 4:3 window (60px top/bottom letterbox bars).
        let vp = egui::Rect::from_min_size(egui::pos2(0.0, 86.0), egui::vec2(960.0, 540.0));
        // Point inside top black bar must not map.
        assert_eq!(
            viewport_to_framebuffer(egui::pos2(480.0, 50.0), vp, 1920, 1080),
            None
        );
        // Round-trip remote coordinate (1234, 789) -> viewport -> framebuffer.
        let screen_pos = framebuffer_to_viewport(1234, 789, vp, 1920, 1080);
        assert!(screen_pos.is_some());
        if let Some(pos) = screen_pos {
            let mapped = viewport_to_framebuffer(pos, vp, 1920, 1080);
            assert_eq!(mapped, Some((1234, 789)));
        }
    }

    #[test]
    fn scroll_delta_maps_vertical_and_horizontal_bits() {
        assert_eq!(
            scroll_delta_bits(MouseScrollDelta::LineDelta(0.0, 1.0)),
            (Some(pointer_buttons::WHEEL_UP), None)
        );
        assert_eq!(
            scroll_delta_bits(MouseScrollDelta::LineDelta(0.0, -1.0)),
            (Some(pointer_buttons::WHEEL_DOWN), None)
        );
        assert_eq!(
            scroll_delta_bits(MouseScrollDelta::LineDelta(-1.0, 0.0)),
            (None, Some(pointer_buttons::WHEEL_LEFT))
        );
        assert_eq!(
            scroll_delta_bits(MouseScrollDelta::LineDelta(1.0, 0.0)),
            (None, Some(pointer_buttons::WHEEL_RIGHT))
        );
    }

    #[test]
    fn xt_scancodes_and_extended_mouse_buttons_map_correctly() {
        assert_eq!(
            physical_key_to_xt_scancode(PhysicalKey::Code(KeyCode::KeyA)),
            Some(0x1E)
        );
        assert_eq!(
            physical_key_to_xt_scancode(PhysicalKey::Code(KeyCode::ArrowRight)),
            Some(0xCD)
        );
        assert_eq!(
            physical_key_to_xt_scancode(PhysicalKey::Code(KeyCode::SuperLeft)),
            Some(0xDB)
        );
        assert_eq!(
            extended_mouse_button_bit(MouseButton::Back),
            Some(pointer_buttons::EXT_BACK)
        );
        assert_eq!(
            extended_mouse_button_bit(MouseButton::Forward),
            Some(pointer_buttons::EXT_FORWARD)
        );
    }

    #[test]
    fn numpad_digits_including_5_emit_keysym_only_independent_of_remote_numlock() {
        let mut kb = KeyboardState::new();
        let cases = [
            (KeyCode::Numpad0, "0", u32::from(b'0')),
            (KeyCode::Numpad1, "1", u32::from(b'1')),
            (KeyCode::Numpad5, "5", u32::from(b'5')),
            (KeyCode::Numpad9, "9", u32::from(b'9')),
            (KeyCode::NumpadDecimal, ".", u32::from(b'.')),
            (KeyCode::NumpadDecimal, ",", u32::from(b',')),
        ];
        for (code, ch, expected_ks) in cases {
            let down = kb.translate_parts(
                true,
                PhysicalKey::Code(code),
                &Key::Character(ch.into()),
                KeyLocation::Numpad,
                Some(ch),
                ModifiersState::empty(),
            );
            assert_eq!(
                down,
                vec![TranslatedKey {
                    down: true,
                    keysym: expected_ks,
                    keycode: None,
                }]
            );
            let up = kb.translate_parts(
                false,
                PhysicalKey::Code(code),
                &Key::Character(ch.into()),
                KeyLocation::Numpad,
                None,
                ModifiersState::empty(),
            );
            assert_eq!(
                up,
                vec![TranslatedKey {
                    down: false,
                    keysym: expected_ks,
                    keycode: None,
                }]
            );
        }
    }

    #[test]
    fn numpad_off_navigation_and_clear_5_are_never_dropped_or_inverted() {
        let mut kb = KeyboardState::new();

        // Numpad1 with NumLock OFF -> dedicated End scancode (0xCF), not KEY_KP1 (0x4F)
        let end_down = kb.translate_parts(
            true,
            PhysicalKey::Code(KeyCode::Numpad1),
            &Key::Named(WinitNamedKey::End),
            KeyLocation::Numpad,
            None,
            ModifiersState::empty(),
        );
        assert_eq!(
            end_down,
            vec![TranslatedKey {
                down: true,
                keysym: sym::END,
                keycode: Some(0xCF),
            }]
        );

        // Numpad5 with NumLock OFF (Windows VK_CLEAR -> WinitNamedKey::Clear) -> KP_Begin
        let clear_down = kb.translate_parts(
            true,
            PhysicalKey::Code(KeyCode::Numpad5),
            &Key::Named(WinitNamedKey::Clear),
            KeyLocation::Numpad,
            None,
            ModifiersState::empty(),
        );
        assert_eq!(
            clear_down,
            vec![TranslatedKey {
                down: true,
                keysym: sym::KP_BEGIN,
                keycode: None,
            }]
        );

        // Even if NumLock toggles while Numpad5 is held, release mirrors exact press keysym
        let clear_up = kb.translate_parts(
            false,
            PhysicalKey::Code(KeyCode::Numpad5),
            &Key::Character("5".into()),
            KeyLocation::Numpad,
            None,
            ModifiersState::empty(),
        );
        assert_eq!(
            clear_up,
            vec![TranslatedKey {
                down: false,
                keysym: sym::KP_BEGIN,
                keycode: None,
            }]
        );
    }

    #[test]
    fn altgr_chord_uses_real_modifier_scancodes_and_keysym_only_symbol() {
        let mut kb = KeyboardState::new();
        let _ = kb.translate_parts(
            true,
            PhysicalKey::Code(KeyCode::ControlLeft),
            &Key::Named(WinitNamedKey::Control),
            KeyLocation::Left,
            None,
            ModifiersState::CONTROL,
        );
        let _ = kb.translate_parts(
            true,
            PhysicalKey::Code(KeyCode::AltRight),
            &Key::Named(WinitNamedKey::Alt),
            KeyLocation::Right,
            None,
            ModifiersState::CONTROL | ModifiersState::ALT,
        );

        let at_events = kb.translate_parts(
            true,
            PhysicalKey::Code(KeyCode::KeyQ),
            &Key::Character("@".into()),
            KeyLocation::Standard,
            Some("@"),
            ModifiersState::CONTROL | ModifiersState::ALT,
        );
        assert_eq!(
            at_events,
            vec![
                TranslatedKey {
                    down: false,
                    keysym: sym::CONTROL_L,
                    keycode: Some(0x1D),
                },
                TranslatedKey {
                    down: false,
                    keysym: sym::ALT_R,
                    keycode: Some(0xB8),
                },
                TranslatedKey {
                    down: true,
                    keysym: u32::from(b'@'),
                    keycode: None,
                },
                TranslatedKey {
                    down: false,
                    keysym: u32::from(b'@'),
                    keycode: None,
                },
                TranslatedKey {
                    down: true,
                    keysym: sym::ALT_R,
                    keycode: Some(0xB8),
                },
                TranslatedKey {
                    down: true,
                    keysym: sym::CONTROL_L,
                    keycode: Some(0x1D),
                },
            ]
        );

        // Release of Q after synthesized AltGr chord must not emit duplicate key-up
        let at_up = kb.translate_parts(
            false,
            PhysicalKey::Code(KeyCode::KeyQ),
            &Key::Character("@".into()),
            KeyLocation::Standard,
            None,
            ModifiersState::CONTROL | ModifiersState::ALT,
        );
        assert_eq!(at_up, []);

        // Focus loss releases held Control_L and Alt_R cleanly
        let released = kb.release_all();
        assert_eq!(released.len(), 2);
        assert!(released.iter().all(|k| !k.down));
    }

    fn key(kb: &mut KeyboardState, down: bool, code: KeyCode, text: &str) -> Vec<(bool, u32)> {
        kb.translate_parts(
            down,
            PhysicalKey::Code(code),
            &Key::Character(text.into()),
            KeyLocation::Standard,
            down.then_some(text),
            ModifiersState::empty(),
        )
        .iter()
        .map(|k| (k.down, k.keysym))
        .collect()
    }

    #[test]
    fn every_press_gets_exactly_one_matching_release() {
        let mut kb = KeyboardState::new();
        let (lower, upper) = (u32::from(b'a'), u32::from(b'A'));
        // Pressed in a text field, released here.
        assert_eq!(key(&mut kb, false, KeyCode::KeyA, "a"), []);
        // Shift is pressed while the key repeats.
        assert_eq!(key(&mut kb, true, KeyCode::KeyA, "a"), [(true, lower)]);
        assert_eq!(
            key(&mut kb, true, KeyCode::KeyA, "A"),
            [(false, lower), (true, upper)]
        );
        assert_eq!(key(&mut kb, true, KeyCode::KeyA, "A"), [(true, upper)]);
        assert_eq!(key(&mut kb, false, KeyCode::KeyA, "a"), [(false, upper)]);
        assert!(!kb.has_pressed_keys());
        // Composed text has no release event of its own.
        let composed = key(&mut kb, true, KeyCode::KeyE, "ab");
        assert_eq!(composed.iter().filter(|(down, _)| *down).count(), 2);
        assert_eq!(composed.iter().filter(|(down, _)| !*down).count(), 2);
        assert_eq!(key(&mut kb, false, KeyCode::KeyE, "ab"), []);
        assert!(!kb.has_pressed_keys());
    }

    #[test]
    fn grabbed_shortcuts_press_missing_modifiers_first() {
        let mut kb = KeyboardState::new();
        let mut send = |key, down, modifiers: &[ModifierKey]| -> Vec<(bool, u32)> {
            kb.translate_grabbed(&GrabbedKey {
                key,
                down,
                modifiers: modifiers.to_vec(),
            })
            .iter()
            .map(|k| (k.down, k.keysym))
            .collect()
        };
        let alt = [ModifierKey::AltLeft];
        assert_eq!(
            send(SystemKey::Tab, true, &alt),
            [(true, sym::ALT_L), (true, sym::TAB)]
        );
        assert_eq!(send(SystemKey::Tab, false, &alt), [(false, sym::TAB)]);
        assert_eq!(send(SystemKey::Tab, true, &alt), [(true, sym::TAB)]);
        // Alt was released before Tab.
        assert_eq!(send(SystemKey::Tab, false, &[]), [(false, sym::TAB)]);
        assert_eq!(send(SystemKey::SuperLeft, false, &[]), []);
        assert_eq!(
            send(SystemKey::SuperLeft, true, &alt),
            [(true, sym::SUPER_L)]
        );
        let mut held: Vec<u32> = kb.release_all().iter().map(|k| k.keysym).collect();
        held.sort_unstable();
        assert_eq!(held, [sym::ALT_L, sym::SUPER_L]);
    }

    #[test]
    fn turkish_unicode_characters_bypass_raw_scancode_when_no_shortcut_modifier() {
        let mut kb = KeyboardState::new();
        let events = kb.translate_parts(
            true,
            PhysicalKey::Code(KeyCode::BracketLeft),
            &Key::Character("ğ".into()),
            KeyLocation::Standard,
            Some("ğ"),
            ModifiersState::empty(),
        );
        assert_eq!(
            events,
            vec![TranslatedKey {
                down: true,
                keysym: sym::UNICODE_OFFSET | ('ğ' as u32),
                keycode: None,
            }]
        );
    }

    /// A key as the window system reports it.
    fn event(
        kb: &mut KeyboardState,
        down: bool,
        code: KeyCode,
        logical: &Key,
        text: Option<&str>,
        modifiers: ModifiersState,
    ) -> Vec<(bool, u32, Option<u32>)> {
        let location = match code {
            KeyCode::ControlLeft | KeyCode::ShiftLeft => KeyLocation::Left,
            KeyCode::AltRight => KeyLocation::Right,
            _ => KeyLocation::Standard,
        };
        kb.translate_parts(
            down,
            PhysicalKey::Code(code),
            logical,
            location,
            text.filter(|_| down),
            modifiers,
        )
        .iter()
        .map(|k| (k.down, k.keysym, k.keycode))
        .collect()
    }

    #[test]
    fn tab_and_ctrl_c_arrive_as_keys_and_not_as_control_characters() {
        let mut kb = KeyboardState::new();
        let (none, ctrl) = (ModifiersState::empty(), ModifiersState::CONTROL);
        let tab = Key::Named(WinitNamedKey::Tab);
        let control = Key::Named(WinitNamedKey::Control);
        let c = Key::Character("c".into());
        let mut sent = Vec::new();
        for (down, code, logical, text, modifiers) in [
            (true, KeyCode::Tab, &tab, Some("\t"), none),
            (false, KeyCode::Tab, &tab, None, none),
            (true, KeyCode::ControlLeft, &control, None, none),
            (true, KeyCode::KeyC, &c, Some("\u{3}"), ctrl),
            (false, KeyCode::KeyC, &c, None, ctrl),
            (false, KeyCode::ControlLeft, &control, None, ctrl),
        ] {
            sent.extend(event(&mut kb, down, code, logical, text, modifiers));
        }
        let c = u32::from(b'c');
        assert_eq!(
            sent,
            [
                (true, sym::TAB, Some(0x0F)),
                (false, sym::TAB, Some(0x0F)),
                (true, sym::CONTROL_L, Some(0x1D)),
                (true, c, Some(0x2E)),
                (false, c, Some(0x2E)),
                (false, sym::CONTROL_L, Some(0x1D)),
            ]
        );
        assert!(!kb.has_pressed_keys());
    }

    #[test]
    fn turkish_q_and_f_layouts_send_the_letter_on_the_key() {
        use KeyCode as K;
        let q_layout = [
            (K::BracketLeft, "ğ", "Ğ"),
            (K::BracketRight, "ü", "Ü"),
            (K::Semicolon, "ş", "Ş"),
            (K::Quote, "i", "İ"),
            (K::KeyI, "ı", "I"),
            (K::Comma, "ö", "Ö"),
            (K::Period, "ç", "Ç"),
            (K::KeyQ, "q", "Q"),
        ];
        let f_layout = [
            (K::KeyQ, "f", "F"),
            (K::KeyE, "ğ", "Ğ"),
            (K::KeyR, "ı", "I"),
            (K::KeyS, "i", "İ"),
            (K::KeyG, "ü", "Ü"),
            (K::Semicolon, "y", "Y"),
            (K::Quote, "ş", "Ş"),
            (K::KeyX, "ö", "Ö"),
            (K::KeyV, "ç", "Ç"),
        ];
        let mut kb = KeyboardState::new();
        for (code, lower, upper) in q_layout.into_iter().chain(f_layout) {
            for (text, modifiers) in [
                (lower, ModifiersState::empty()),
                (upper, ModifiersState::SHIFT),
            ] {
                let letter = text.chars().next().unwrap_or_default();
                let keysym = char_to_keysym(letter).unwrap_or_default();
                // The key code would become another letter on a computer with another layout.
                let keycode = letter
                    .is_ascii()
                    .then(|| physical_key_to_xt_scancode(PhysicalKey::Code(code)))
                    .flatten();
                let logical = Key::Character(text.into());
                let mut press = |down| event(&mut kb, down, code, &logical, Some(text), modifiers);
                assert_eq!(press(true), [(true, keysym, keycode)], "{text}");
                assert_eq!(press(false), [(false, keysym, keycode)], "{text}");
            }
        }
        // Not the same key symbols: X11 has Latin-5 names for these, i and ı must not be mixed up.
        let keysym = |letter| char_to_keysym(letter).unwrap_or_default();
        assert_ne!(keysym('ı'), keysym('i'));
        assert_ne!(keysym('İ'), keysym('I'));
    }

    /// Linux reports `AltGr` as a key of its own, without Ctrl.
    #[test]
    fn altgr_on_linux_stays_pressed_around_the_symbol() {
        let mut kb = KeyboardState::new();
        let altgr = Key::Named(WinitNamedKey::AltGraph);
        let at = Key::Character("@".into());
        let none = ModifiersState::empty();
        let mut sent = Vec::new();
        for (down, code, logical, text) in [
            (true, KeyCode::AltRight, &altgr, None),
            (true, KeyCode::KeyQ, &at, Some("@")),
            (false, KeyCode::KeyQ, &at, None),
            (false, KeyCode::AltRight, &altgr, None),
        ] {
            sent.extend(event(&mut kb, down, code, logical, text, none));
        }
        let symbols: Vec<_> = sent.iter().map(|(down, sym, _)| (*down, *sym)).collect();
        assert_eq!(
            symbols,
            [
                (true, sym::ISO_LEVEL3_SHIFT),
                (true, u32::from(b'@')),
                (false, u32::from(b'@')),
                (false, sym::ISO_LEVEL3_SHIFT),
            ]
        );
        assert!(!kb.has_pressed_keys());
    }

    #[test]
    fn losing_focus_releases_held_keys_once() {
        let mut kb = KeyboardState::new();
        let control = Key::Named(WinitNamedKey::Control);
        let g = Key::Character("ğ".into());
        let ctrl = ModifiersState::CONTROL;
        let held = [
            event(&mut kb, true, KeyCode::ControlLeft, &control, None, ctrl),
            event(&mut kb, true, KeyCode::BracketLeft, &g, None, ctrl),
        ]
        .concat();
        assert!(held.iter().all(|(down, ..)| *down));
        let mut released: Vec<_> = kb
            .release_all()
            .iter()
            .map(|k| (!k.down, k.keysym, k.keycode))
            .collect();
        released.sort_unstable();
        let mut expected = held;
        expected.sort_unstable();
        assert_eq!(released, expected);
        // The real releases arrive later, when the window is active again.
        for (code, logical) in [(KeyCode::BracketLeft, &g), (KeyCode::ControlLeft, &control)] {
            let none = ModifiersState::empty();
            assert_eq!(event(&mut kb, false, code, logical, None, none), []);
        }
        assert_eq!(kb.release_all(), []);
    }
}
