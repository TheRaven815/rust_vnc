//! Native Linux X11 input injection via `x11rb` (`XTest` extension).
//!
//! Replaces per-event `xdotool` process spawning, supports F1–F24, Insert, Caps Lock, the number pad,
//! modifiers, and Unicode keysyms, and tracks pressed keys/buttons for `release_all()`.

use std::collections::{HashMap, HashSet};

use rfb_core::pointer_buttons;
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{
    BUTTON_PRESS_EVENT, BUTTON_RELEASE_EVENT, ConnectionExt, KEY_PRESS_EVENT, KEY_RELEASE_EVENT,
    MOTION_NOTIFY_EVENT,
};
use x11rb::protocol::xtest::ConnectionExt as XTestExt;
use x11rb::rust_connection::RustConnection;

use crate::error::ServerError;
use crate::input::{InputInjector, ScreenArea};

/// Native X11 `XTest` input injector.
pub struct X11InputInjector {
    conn: RustConnection,
    root: u32,
    keysym_map: HashMap<u32, (u8, bool)>,
    shift_keycode: Option<u8>,
    last_buttons: u8,
    last_ext_buttons: u8,
    pressed_keycodes: HashSet<u8>,
    pressed_buttons: HashSet<u8>,
}

impl std::fmt::Debug for X11InputInjector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X11InputInjector")
            .field("mapped_keysyms", &self.keysym_map.len())
            .field("pressed_keys", &self.pressed_keycodes.len())
            .finish_non_exhaustive()
    }
}

impl X11InputInjector {
    /// Connects to `$DISPLAY` and verifies the `XTest` extension is available.
    pub fn new() -> Result<Self, ServerError> {
        let (conn, screen_num) = x11rb::connect(None)
            .map_err(|e| ServerError::Input(format!("failed to connect to X11 display: {e}")))?;
        let screen = conn
            .setup()
            .roots
            .get(screen_num)
            .ok_or_else(|| ServerError::Input("X11 default screen not found".to_owned()))?;
        let root = screen.root;
        conn.xtest_get_version(2, 2)
            .map_err(|e| ServerError::Input(format!("XTest query failed: {e}")))?
            .reply()
            .map_err(|e| ServerError::Input(format!("XTest extension unavailable: {e}")))?;

        let (keysym_map, shift_keycode) = load_keyboard_mapping(&conn)?;
        tracing::info!(
            target: "RfbServerInput",
            mapped_keysyms = keysym_map.len(),
            "Initialized native x11rb XTest input injector"
        );
        Ok(Self {
            conn,
            root,
            keysym_map,
            shift_keycode,
            last_buttons: 0,
            last_ext_buttons: 0,
            pressed_keycodes: HashSet::new(),
            pressed_buttons: HashSet::new(),
        })
    }

    fn send_button(&mut self, button: u8, down: bool) -> Result<(), ServerError> {
        let event_type = if down {
            BUTTON_PRESS_EVENT
        } else {
            BUTTON_RELEASE_EVENT
        };
        if down {
            self.pressed_buttons.insert(button);
        } else {
            self.pressed_buttons.remove(&button);
        }
        self.conn
            .xtest_fake_input(event_type, button, 0, self.root, 0, 0, 0)
            .map_err(|e| ServerError::Input(format!("XTest button failed: {e}")))?;
        Ok(())
    }

    fn send_key(&mut self, keycode: u8, down: bool) -> Result<(), ServerError> {
        let event_type = if down {
            KEY_PRESS_EVENT
        } else {
            KEY_RELEASE_EVENT
        };
        if down {
            self.pressed_keycodes.insert(keycode);
        } else {
            self.pressed_keycodes.remove(&keycode);
        }
        self.conn
            .xtest_fake_input(event_type, keycode, 0, self.root, 0, 0, 0)
            .map_err(|e| ServerError::Input(format!("XTest key failed: {e}")))?;
        Ok(())
    }
}

impl InputInjector for X11InputInjector {
    fn release_all(&mut self) {
        let keys: Vec<u8> = self.pressed_keycodes.drain().collect();
        for kc in keys {
            let _ = self
                .conn
                .xtest_fake_input(KEY_RELEASE_EVENT, kc, 0, self.root, 0, 0, 0);
        }
        let buttons: Vec<u8> = self.pressed_buttons.drain().collect();
        for btn in buttons {
            let _ = self
                .conn
                .xtest_fake_input(BUTTON_RELEASE_EVENT, btn, 0, self.root, 0, 0, 0);
        }
        self.last_buttons = 0;
        self.last_ext_buttons = 0;
        let _ = self.conn.flush();
    }

    fn inject_pointer(
        &mut self,
        button_mask: u8,
        ext_buttons: u8,
        x: u16,
        y: u16,
        area: ScreenArea,
    ) -> Result<(), ServerError> {
        let rx = i16::try_from(area.x.saturating_add(i32::from(x))).unwrap_or(i16::MAX);
        let ry = i16::try_from(area.y.saturating_add(i32::from(y))).unwrap_or(i16::MAX);
        self.conn
            .xtest_fake_input(MOTION_NOTIFY_EVENT, 0, 0, self.root, rx, ry, 0)
            .map_err(|e| ServerError::Input(format!("XTest motion failed: {e}")))?;

        let prev = self.last_buttons;
        self.last_buttons = button_mask;
        for (bit, btn) in [
            (pointer_buttons::LEFT, 1u8),
            (pointer_buttons::MIDDLE, 2),
            (pointer_buttons::RIGHT, 3),
        ] {
            let was = (prev & bit) != 0;
            let now = (button_mask & bit) != 0;
            if now != was {
                self.send_button(btn, now)?;
            }
        }
        // Wheel pulses: X11 buttons 4=up, 5=down, 6=left, 7=right.
        for (bit, btn) in [
            (pointer_buttons::WHEEL_UP, 4u8),
            (pointer_buttons::WHEEL_DOWN, 5),
            (pointer_buttons::WHEEL_LEFT, 6),
            (pointer_buttons::WHEEL_RIGHT, 7),
        ] {
            if (button_mask & bit) != 0 {
                self.send_button(btn, true)?;
                self.send_button(btn, false)?;
            }
        }
        // Extended mouse buttons (Back=8, Forward=9).
        let prev_ext = self.last_ext_buttons;
        self.last_ext_buttons = ext_buttons;
        for (bit, btn) in [(0x01u8, 8u8), (0x02u8, 9u8)] {
            let was = (prev_ext & bit) != 0;
            let now = (ext_buttons & bit) != 0;
            if now != was {
                self.send_button(btn, now)?;
            }
        }

        self.conn
            .flush()
            .map_err(|e| ServerError::Input(format!("XTest flush failed: {e}")))?;
        Ok(())
    }

    fn inject_key(
        &mut self,
        down: bool,
        keysym: u32,
        _xt_scancode: Option<u32>,
    ) -> Result<(), ServerError> {
        let Some(&(keycode, needs_shift)) = self.keysym_map.get(&keysym) else {
            return Ok(());
        };
        let shift_held = self
            .shift_keycode
            .is_some_and(|s| self.pressed_keycodes.contains(&s));
        let synth_shift = down && needs_shift && !shift_held;
        if synth_shift && let Some(shift_kc) = self.shift_keycode {
            self.send_key(shift_kc, true)?;
        }
        self.send_key(keycode, down)?;
        if synth_shift && let Some(shift_kc) = self.shift_keycode {
            self.send_key(shift_kc, false)?;
        }
        self.conn
            .flush()
            .map_err(|e| ServerError::Input(format!("XTest key flush failed: {e}")))?;
        Ok(())
    }

    fn inject_sas(&mut self) -> Result<(), ServerError> {
        // Control_L (0xFFE3) + Alt_L (0xFFE9) + Delete (0xFFFF)
        let combo = [0xFFE3u32, 0xFFE9, 0xFFFF];
        let keycodes: Vec<u8> = combo
            .iter()
            .filter_map(|ks| self.keysym_map.get(ks).map(|&(kc, _)| kc))
            .collect();
        for &kc in &keycodes {
            self.send_key(kc, true)?;
        }
        for &kc in keycodes.iter().rev() {
            self.send_key(kc, false)?;
        }
        self.conn
            .flush()
            .map_err(|e| ServerError::Input(format!("XTest SAS flush failed: {e}")))?;
        Ok(())
    }
}

/// Keycode for each keysym, and whether it needs Shift.
type KeyMap = HashMap<u32, (u8, bool)>;

/// Returns the keyboard mapping and the keycode of the left Shift key.
fn load_keyboard_mapping(conn: &RustConnection) -> Result<(KeyMap, Option<u8>), ServerError> {
    let min_kc = conn.setup().min_keycode;
    let max_kc = conn.setup().max_keycode;
    let count = max_kc.saturating_sub(min_kc).saturating_add(1);
    let reply = conn
        .get_keyboard_mapping(min_kc, count)
        .map_err(|e| ServerError::Input(format!("GetKeyboardMapping send failed: {e}")))?
        .reply()
        .map_err(|e| ServerError::Input(format!("GetKeyboardMapping reply failed: {e}")))?;

    let per_kc = usize::from(reply.keysyms_per_keycode).max(1);
    let mut map = KeyMap::new();
    let mut shift_kc = None;

    for offset in 0..usize::from(count) {
        let kc = min_kc.saturating_add(u8::try_from(offset).unwrap_or(0));
        let base = offset * per_kc;
        let slice = reply.keysyms.get(base..base + per_kc).unwrap_or(&[]);
        for (col, &ks) in slice.iter().enumerate() {
            if ks == 0 {
                continue;
            }
            if ks == 0xFFE1 && shift_kc.is_none() {
                shift_kc = Some(kc);
            }
            let needs_shift = col == 1;
            // Prefer unshifted (column 0) mappings over shifted (column 1) ones.
            if col == 0 {
                map.insert(ks, (kc, false));
            } else if col == 1 {
                map.entry(ks).or_insert((kc, needs_shift));
            }
        }
    }
    Ok((map, shift_kc))
}
