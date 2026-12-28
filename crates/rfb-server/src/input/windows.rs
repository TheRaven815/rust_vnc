//! Windows OS input injection via Win32 `SendInput` and `SendSAS` (`sas.dll`) (`P6.3`).

#![allow(unsafe_code)]

use rfb_core::pointer_buttons;
use windows::Win32::Foundation::FreeLibrary;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyboardLayout, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE,
    MOUSE_EVENT_FLAGS, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
    MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, SendInput, VIRTUAL_KEY, VK_ADD, VK_BACK,
    VK_CAPITAL, VK_CLEAR, VK_CONTROL, VK_DECIMAL, VK_DELETE, VK_DIVIDE, VK_DOWN, VK_END, VK_ESCAPE,
    VK_F1, VK_HOME, VK_INSERT, VK_LCONTROL, VK_LEFT, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MENU,
    VK_MULTIPLY, VK_NEXT, VK_NUMLOCK, VK_NUMPAD0, VK_PAUSE, VK_PRIOR, VK_RCONTROL, VK_RETURN,
    VK_RIGHT, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SCROLL, VK_SHIFT, VK_SNAPSHOT, VK_SPACE,
    VK_SUBTRACT, VK_TAB, VK_UP, VkKeyScanExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetSystemMetrics, GetWindowThreadProcessId, SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};
use windows::core::s;

use super::{InputInjector, ScreenArea, keysym_to_unicode};
use crate::error::ServerError;

/// Standard Windows scroll wheel delta per notch (`WHEEL_DELTA = 120`).
const WHEEL_DELTA: i32 = 120;

/// What a pressed key was sent to Windows as. Its release must be sent the same way, even if
/// Ctrl or Alt went up in between.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stroke {
    /// Physical key from the viewer's scancode.
    Scan { code: u16, extended: bool },
    /// Virtual key, which combines with held modifiers.
    Key { vk: VIRTUAL_KEY, extended: bool },
    /// Character typed regardless of the host's keyboard layout.
    Text(char),
}

/// Modifier keys currently held by viewers.
#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::struct_excessive_bools)]
struct Modifiers {
    ctrl: bool,
    alt: bool,
    right_alt: bool,
    win: bool,
}

impl Modifiers {
    fn held(strokes: impl Iterator<Item = Stroke>) -> Self {
        let mut mods = Self::default();
        for stroke in strokes {
            match stroke {
                Stroke::Scan { code: 0x1D, .. } => mods.ctrl = true,
                Stroke::Scan {
                    code: 0x38,
                    extended,
                } => {
                    mods.alt = true;
                    mods.right_alt |= extended;
                }
                Stroke::Scan {
                    code: 0x5B | 0x5C,
                    extended: true,
                } => mods.win = true,
                Stroke::Key { vk, .. } => match vk {
                    VK_LCONTROL | VK_RCONTROL | VK_CONTROL => mods.ctrl = true,
                    VK_LMENU | VK_MENU => mods.alt = true,
                    VK_RMENU => {
                        mods.alt = true;
                        mods.right_alt = true;
                    }
                    VK_LWIN | VK_RWIN => mods.win = true,
                    _ => {}
                },
                _ => {}
            }
        }
        mods
    }
}

/// Decides how to send a key. `layout` returns the virtual key and Shift state (`VkKeyScanExW`)
/// that type a character on the host's keyboard.
fn plan_stroke(
    keysym: u32,
    xt_scancode: Option<u32>,
    mods: Modifiers,
    layout: impl Fn(char) -> Option<(VIRTUAL_KEY, u8)>,
) -> Option<Stroke> {
    // Shift state bits 2 and 4: the layout types the character with Ctrl+Alt (AltGr).
    const ALT_GR: u8 = 6;

    // 1. Prefer QEMU Extended Key Event physical XT Set 1 scancode when provided.
    if let Some(raw) = xt_scancode {
        #[allow(clippy::cast_possible_truncation)]
        let code = (raw & 0x7F) as u16;
        if code != 0 {
            let extended = (raw & 0x80) != 0 || (raw & 0xE000) == 0xE000;
            return Some(Stroke::Scan { code, extended });
        }
    }
    // 2. Named X11 KeySyms -> Win32 Virtual Keys.
    if let Some((vk, extended)) = keysym_to_vk(keysym) {
        return Some(Stroke::Key { vk, extended });
    }
    let ch = keysym_to_unicode(keysym)?;
    // 3. Shortcuts such as Ctrl+C need a real key: `KEYEVENTF_UNICODE` ignores modifiers.
    if mods.ctrl || mods.alt || mods.win {
        // A viewer types characters such as '@' by holding AltGr itself. Those stay text unless
        // the host's layout has them on AltGr too.
        let alt_gr = mods.right_alt || (mods.ctrl && mods.alt);
        let key = |vk| {
            Some(Stroke::Key {
                vk,
                extended: false,
            })
        };
        match layout(ch) {
            Some((vk, state))
                if !alt_gr || ch.is_ascii_alphanumeric() || (state & ALT_GR) == ALT_GR =>
            {
                return key(vk);
            }
            // Letters missing from a non-Latin layout. Their virtual keys equal their ASCII codes.
            None if ch.is_ascii_alphanumeric() => {
                return key(VIRTUAL_KEY(ch.to_ascii_uppercase() as u16));
            }
            _ => {}
        }
    }
    // 4. Plain text (including Turkish ğ, ü, ş, ı, İ, ö, ç).
    Some(Stroke::Text(ch))
}

/// Looks `ch` up in the keyboard layout of the window that receives the input.
fn host_layout_key(ch: char) -> Option<(VIRTUAL_KEY, u8)> {
    let mut units = [0u16; 2];
    let [unit] = *ch.encode_utf16(&mut units) else {
        return None;
    };
    // SAFETY: None of these calls has pointer preconditions; a null window yields thread 0, which
    // selects the current thread's layout.
    let found = unsafe {
        let thread = GetWindowThreadProcessId(GetForegroundWindow(), None);
        VkKeyScanExW(unit, GetKeyboardLayout(thread))
    };
    let [vk, state] = found.to_le_bytes();
    (found != -1).then_some((VIRTUAL_KEY(u16::from(vk)), state))
}

fn stroke_inputs(stroke: Stroke, down: bool) -> Vec<INPUT> {
    let up_flag = if down {
        KEYBD_EVENT_FLAGS(0)
    } else {
        KEYEVENTF_KEYUP
    };
    let extended_flag = |extended| {
        if extended {
            KEYEVENTF_EXTENDEDKEY
        } else {
            KEYBD_EVENT_FLAGS(0)
        }
    };
    match stroke {
        Stroke::Scan { code, extended } => vec![kbd_input(
            VIRTUAL_KEY(0),
            code,
            KEYEVENTF_SCANCODE | up_flag | extended_flag(extended),
        )],
        Stroke::Key { vk, extended } => {
            vec![kbd_input(vk, 0, up_flag | extended_flag(extended))]
        }
        Stroke::Text(ch) => ch
            .encode_utf16(&mut [0u16; 2])
            .iter()
            .map(|&unit| kbd_input(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE | up_flag))
            .collect(),
    }
}

/// Converts a desktop pixel to the `0..=65535` range `SendInput` spreads over the virtual
/// desktop, which starts at `start` and is `extent` pixels long. Rounds up, because Windows
/// rounds down when it converts back.
fn absolute_coordinate(pixel: i32, start: i32, extent: i32) -> i32 {
    let extent = i64::from(extent.max(1));
    let offset = (i64::from(pixel) - i64::from(start)).clamp(0, extent - 1);
    let value = (offset * 65_536 + extent - 1) / extent;
    i32::try_from(value.min(65_535)).unwrap_or(65_535)
}

/// Win32 `SendInput` + `SendSAS` input injector.
#[derive(Debug, Default)]
pub struct WindowsInputInjector {
    prev_buttons: u8,
    prev_ext_buttons: u8,
    /// Pressed keys by `(keysym, scancode)`.
    held: Vec<((u32, Option<u32>), Stroke)>,
}

impl WindowsInputInjector {
    /// Creates a new [`WindowsInputInjector`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            prev_buttons: 0,
            prev_ext_buttons: 0,
            held: Vec::new(),
        }
    }
}

impl InputInjector for WindowsInputInjector {
    fn inject_pointer(
        &mut self,
        button_mask: u8,
        ext_buttons: u8,
        x: u16,
        y: u16,
        area: ScreenArea,
    ) -> Result<(), ServerError> {
        // SAFETY: `GetSystemMetrics` has no preconditions.
        let (left, top, width, height) = unsafe {
            (
                GetSystemMetrics(SM_XVIRTUALSCREEN),
                GetSystemMetrics(SM_YVIRTUALSCREEN),
                GetSystemMetrics(SM_CXVIRTUALSCREEN),
                GetSystemMetrics(SM_CYVIRTUALSCREEN),
            )
        };
        let x = i32::from(x.min(area.width.saturating_sub(1)));
        let y = i32::from(y.min(area.height.saturating_sub(1)));
        let norm_x = absolute_coordinate(area.x.saturating_add(x), left, width);
        let norm_y = absolute_coordinate(area.y.saturating_add(y), top, height);

        let mut inputs: Vec<INPUT> = Vec::with_capacity(6);

        // 1. Absolute virtual desktop move
        inputs.push(mouse_input(
            norm_x,
            norm_y,
            0,
            MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        ));

        // 2. Standard button transitions (Left/Middle/Right)
        let diff = button_mask ^ self.prev_buttons;
        if (diff & pointer_buttons::LEFT) != 0 {
            let flag = if (button_mask & pointer_buttons::LEFT) != 0 {
                MOUSEEVENTF_LEFTDOWN
            } else {
                MOUSEEVENTF_LEFTUP
            };
            inputs.push(mouse_input(norm_x, norm_y, 0, flag));
        }
        if (diff & pointer_buttons::MIDDLE) != 0 {
            let flag = if (button_mask & pointer_buttons::MIDDLE) != 0 {
                MOUSEEVENTF_MIDDLEDOWN
            } else {
                MOUSEEVENTF_MIDDLEUP
            };
            inputs.push(mouse_input(norm_x, norm_y, 0, flag));
        }
        if (diff & pointer_buttons::RIGHT) != 0 {
            let flag = if (button_mask & pointer_buttons::RIGHT) != 0 {
                MOUSEEVENTF_RIGHTDOWN
            } else {
                MOUSEEVENTF_RIGHTUP
            };
            inputs.push(mouse_input(norm_x, norm_y, 0, flag));
        }

        // 3. Scroll wheel pulses (trigger on press edge)
        let wheel_pos = u32::from_ne_bytes(WHEEL_DELTA.to_ne_bytes());
        let wheel_neg = u32::from_ne_bytes((-WHEEL_DELTA).to_ne_bytes());
        if (button_mask & pointer_buttons::WHEEL_UP) != 0
            && (self.prev_buttons & pointer_buttons::WHEEL_UP) == 0
        {
            inputs.push(mouse_input(norm_x, norm_y, wheel_pos, MOUSEEVENTF_WHEEL));
        }
        if (button_mask & pointer_buttons::WHEEL_DOWN) != 0
            && (self.prev_buttons & pointer_buttons::WHEEL_DOWN) == 0
        {
            inputs.push(mouse_input(norm_x, norm_y, wheel_neg, MOUSEEVENTF_WHEEL));
        }
        if (button_mask & pointer_buttons::WHEEL_LEFT) != 0
            && (self.prev_buttons & pointer_buttons::WHEEL_LEFT) == 0
        {
            inputs.push(mouse_input(norm_x, norm_y, wheel_neg, MOUSEEVENTF_HWHEEL));
        }
        if (button_mask & pointer_buttons::WHEEL_RIGHT) != 0
            && (self.prev_buttons & pointer_buttons::WHEEL_RIGHT) == 0
        {
            inputs.push(mouse_input(norm_x, norm_y, wheel_pos, MOUSEEVENTF_HWHEEL));
        }

        // 4. Extended mouse buttons (XBUTTON1 = Back, XBUTTON2 = Forward)
        let ext_diff = ext_buttons ^ self.prev_ext_buttons;
        if (ext_diff & pointer_buttons::EXT_BACK) != 0 {
            let flag = if (ext_buttons & pointer_buttons::EXT_BACK) != 0 {
                MOUSEEVENTF_XDOWN
            } else {
                MOUSEEVENTF_XUP
            };
            inputs.push(mouse_input(norm_x, norm_y, 1, flag));
        }
        if (ext_diff & pointer_buttons::EXT_FORWARD) != 0 {
            let flag = if (ext_buttons & pointer_buttons::EXT_FORWARD) != 0 {
                MOUSEEVENTF_XDOWN
            } else {
                MOUSEEVENTF_XUP
            };
            inputs.push(mouse_input(norm_x, norm_y, 2, flag));
        }

        self.prev_buttons = button_mask;
        self.prev_ext_buttons = ext_buttons;

        send_inputs(&inputs)
    }

    fn inject_key(
        &mut self,
        down: bool,
        keysym: u32,
        xt_scancode: Option<u32>,
    ) -> Result<(), ServerError> {
        let id = (keysym, xt_scancode);
        let position = self.held.iter().position(|(held, _)| *held == id);
        let stroke = match position {
            Some(index) if down => self.held[index].1,
            Some(index) => self.held.remove(index).1,
            None => {
                let mods = Modifiers::held(self.held.iter().map(|(_, stroke)| *stroke));
                let Some(stroke) = plan_stroke(keysym, xt_scancode, mods, host_layout_key) else {
                    return Ok(());
                };
                if down {
                    self.held.push((id, stroke));
                }
                stroke
            }
        };
        send_inputs(&stroke_inputs(stroke, down))
    }

    fn inject_sas(&mut self) -> Result<(), ServerError> {
        // Dynamically invoke `SendSAS(FALSE)` from `sas.dll` (requires SYSTEM/Service + SoftwareSASGeneration policy).
        // SAFETY: `LoadLibraryA` / `GetProcAddress` / `FreeLibrary` use valid NUL-terminated names and matching ABI.
        unsafe {
            let module = LoadLibraryA(s!("sas.dll"))
                .map_err(|e| ServerError::Input(format!("failed to load sas.dll: {e}")))?;
            let proc = GetProcAddress(module, s!("SendSAS"));
            let res = if let Some(fn_ptr) = proc {
                let send_sas: unsafe extern "system" fn(i32) = std::mem::transmute(fn_ptr);
                send_sas(0); // FALSE = called from service
                Ok(())
            } else {
                Err(ServerError::Input(
                    "SendSAS export not found in sas.dll".to_owned(),
                ))
            };
            let _ = FreeLibrary(module);
            res
        }
    }
}

fn mouse_input(dx: i32, dy: i32, mouse_data: u32, flags: MOUSE_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: mouse_data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn kbd_input(vk: VIRTUAL_KEY, scan: u16, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn send_inputs(inputs: &[INPUT]) -> Result<(), ServerError> {
    if inputs.is_empty() {
        return Ok(());
    }
    let cb_size = i32::try_from(std::mem::size_of::<INPUT>()).unwrap_or(40);
    let inputs = inputs.to_vec();
    let sent = super::os_thread::run(move || {
        // SAFETY: `inputs` is a valid contiguous slice of `INPUT` structs.
        unsafe { SendInput(&inputs, cb_size) }
    })
    .unwrap_or(0);
    if sent == 0 {
        return Err(ServerError::Input(
            "Win32 SendInput returned 0 (possibly blocked by UIPI/elevated window)".to_owned(),
        ));
    }
    Ok(())
}

/// Maps X11 special/named `KeySym`s to `(Win32 VIRTUAL_KEY, is_extended)`.
const fn keysym_to_vk(ks: u32) -> Option<(VIRTUAL_KEY, bool)> {
    match ks {
        0xFF08 => Some((VK_BACK, false)),
        0xFF09 => Some((VK_TAB, false)),
        0xFF0B | 0xFF9D => Some((VK_CLEAR, false)),
        0xFF0D | 0xFF8D => Some((VK_RETURN, false)),
        0xFF13 => Some((VK_PAUSE, false)),
        0xFF14 => Some((VK_SCROLL, false)),
        0xFF1B => Some((VK_ESCAPE, false)),
        0xFFFF | 0xFF9F => Some((VK_DELETE, true)),
        0xFF50 | 0xFF95 => Some((VK_HOME, true)),
        0xFF51 | 0xFF96 => Some((VK_LEFT, true)),
        0xFF52 | 0xFF97 => Some((VK_UP, true)),
        0xFF53 | 0xFF98 => Some((VK_RIGHT, true)),
        0xFF54 | 0xFF99 => Some((VK_DOWN, true)),
        0xFF55 | 0xFF9A => Some((VK_PRIOR, true)),
        0xFF56 | 0xFF9B => Some((VK_NEXT, true)),
        0xFF57 | 0xFF9C => Some((VK_END, true)),
        0xFF61 => Some((VK_SNAPSHOT, true)),
        0xFF63 | 0xFF9E => Some((VK_INSERT, true)),
        0xFF7F => Some((VK_NUMLOCK, true)),
        0xFFAA => Some((VK_MULTIPLY, false)),
        0xFFAB => Some((VK_ADD, false)),
        0xFFAD => Some((VK_SUBTRACT, false)),
        0xFFAE => Some((VK_DECIMAL, false)),
        0xFFAF => Some((VK_DIVIDE, true)),
        0xFFB0..=0xFFB9 => {
            #[allow(clippy::cast_possible_truncation)]
            let offset = (ks - 0xFFB0) as u16;
            Some((VIRTUAL_KEY(VK_NUMPAD0.0 + offset), false))
        }
        0xFFE1 => Some((VK_LSHIFT, false)),
        0xFFE2 => Some((VK_RSHIFT, false)),
        0xFFE3 => Some((VK_LCONTROL, false)),
        0xFFE4 => Some((VK_RCONTROL, true)),
        0xFFE5 => Some((VK_CAPITAL, false)),
        0xFFE9 => Some((VK_LMENU, false)),
        0xFFEA | 0xFE03 => Some((VK_RMENU, true)),
        0xFFEB => Some((VK_LWIN, true)),
        0xFFEC => Some((VK_RWIN, true)),
        0x0020 => Some((VK_SPACE, false)),
        // F1..F12
        0xFFBE..=0xFFC9 => {
            #[allow(clippy::cast_possible_truncation)]
            let offset = (ks - 0xFFBE) as u16;
            Some((VIRTUAL_KEY(VK_F1.0 + offset), false))
        }
        // Fallback generic modifiers
        0xFFE7 => Some((VK_MENU, false)),
        0xFFE8 => Some((VK_CONTROL, false)),
        0xFFE6 => Some((VK_SHIFT, false)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTRL: u32 = 0xFFE3;
    const ALT_GR: u32 = 0xFE03;

    /// Turkish Q layout: '@' is AltGr+Q.
    fn turkish(ch: char) -> Option<(VIRTUAL_KEY, u8)> {
        match ch {
            'c' => Some((VIRTUAL_KEY(0x43), 0)),
            '@' => Some((VIRTUAL_KEY(0x51), 6)),
            '#' => Some((VIRTUAL_KEY(0x33), 6)),
            _ => None,
        }
    }

    /// US layout: '@' is Shift+2.
    fn us(ch: char) -> Option<(VIRTUAL_KEY, u8)> {
        (ch == '@').then_some((VIRTUAL_KEY(0x32), 1))
    }

    fn plan(
        held: &[u32],
        ch: char,
        layout: fn(char) -> Option<(VIRTUAL_KEY, u8)>,
    ) -> Option<Stroke> {
        let held: Vec<_> = held
            .iter()
            .filter_map(|&keysym| plan_stroke(keysym, None, Modifiers::default(), layout))
            .collect();
        plan_stroke(
            rfb_core::char_to_keysym(ch)?,
            None,
            Modifiers::held(held.into_iter()),
            layout,
        )
    }

    fn vk(code: u16) -> Stroke {
        Stroke::Key {
            vk: VIRTUAL_KEY(code),
            extended: false,
        }
    }

    #[test]
    fn shortcuts_use_real_keys_and_text_stays_unicode() {
        assert_eq!(plan(&[], 'c', turkish), Some(Stroke::Text('c')));
        assert_eq!(plan(&[CTRL], 'c', turkish), Some(vk(0x43)));
        assert_eq!(plan(&[0xFFEB], 'c', turkish), Some(vk(0x43)));
        // A Cyrillic or Greek host layout has no 'v', but Ctrl+V must still work.
        assert_eq!(plan(&[CTRL], 'v', turkish), Some(vk(0x56)));
        // Shift alone is not a shortcut.
        assert_eq!(plan(&[0xFFE1], 'ğ', turkish), Some(Stroke::Text('ğ')));
        // Characters the viewer composed with AltGr.
        assert_eq!(plan(&[ALT_GR], '@', turkish), Some(vk(0x51)));
        assert_eq!(plan(&[ALT_GR], '@', us), Some(Stroke::Text('@')));
        // Scancodes always win.
        assert_eq!(
            plan_stroke(0x63, Some(0x2E), Modifiers::default(), us),
            Some(Stroke::Scan {
                code: 0x2E,
                extended: false
            })
        );
    }

    #[test]
    fn coordinates_reach_the_exact_pixel_on_every_monitor() {
        // Two 1920 px monitors, the second one left of the primary.
        let (start, extent) = (-1920, 3840);
        for pixel in start..start + extent {
            let sent = absolute_coordinate(pixel, start, extent);
            assert_eq!(((sent * extent) >> 16) + start, pixel);
        }
        assert_eq!(absolute_coordinate(9999, start, extent), 65_519);
    }
}
