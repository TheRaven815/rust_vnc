//! Windows OS input injection via Win32 `SendInput` and `SendSAS` (`sas.dll`) (`P6.3`).

#![allow(unsafe_code)]

use rfb_core::pointer_buttons;
use windows::Win32::Foundation::FreeLibrary;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE,
    MOUSE_EVENT_FLAGS, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
    MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, SendInput, VIRTUAL_KEY, VK_ADD, VK_BACK,
    VK_CAPITAL, VK_CLEAR, VK_CONTROL, VK_DECIMAL, VK_DELETE, VK_DIVIDE, VK_DOWN, VK_END, VK_ESCAPE,
    VK_F1, VK_HOME, VK_INSERT, VK_LCONTROL, VK_LEFT, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_MENU,
    VK_MULTIPLY, VK_NEXT, VK_NUMLOCK, VK_NUMPAD0, VK_PAUSE, VK_PRIOR, VK_RCONTROL, VK_RETURN,
    VK_RIGHT, VK_RMENU, VK_RSHIFT, VK_RWIN, VK_SCROLL, VK_SHIFT, VK_SNAPSHOT, VK_SPACE,
    VK_SUBTRACT, VK_TAB, VK_UP,
};
use windows::core::s;

use super::{InputInjector, keysym_to_unicode};
use crate::error::ServerError;

/// Standard Windows scroll wheel delta per notch (`WHEEL_DELTA = 120`).
const WHEEL_DELTA: i32 = 120;

/// Win32 `SendInput` + `SendSAS` input injector.
#[derive(Debug, Default)]
pub struct WindowsInputInjector {
    prev_buttons: u8,
    prev_ext_buttons: u8,
}

impl WindowsInputInjector {
    /// Creates a new [`WindowsInputInjector`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            prev_buttons: 0,
            prev_ext_buttons: 0,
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
        fb_width: u16,
        fb_height: u16,
    ) -> Result<(), ServerError> {
        let width = i32::from(fb_width.max(1));
        let height = i32::from(fb_height.max(1));
        let norm_x = (i32::from(x) * 65_535) / (width - 1).max(1);
        let norm_y = (i32::from(y) * 65_535) / (height - 1).max(1);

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
        let up_flag = if down {
            KEYBD_EVENT_FLAGS(0)
        } else {
            KEYEVENTF_KEYUP
        };

        // 1. Prefer QEMU Extended Key Event physical XT Set 1 scancode when provided.
        if let Some(code) = xt_scancode {
            let is_extended = (code & 0x80) != 0 || (code & 0xE000) == 0xE000;
            #[allow(clippy::cast_possible_truncation)]
            let scan = (code & 0x7F) as u16;
            if scan != 0 {
                let mut flags = KEYEVENTF_SCANCODE | up_flag;
                if is_extended {
                    flags |= KEYEVENTF_EXTENDEDKEY;
                }
                return send_inputs(&[kbd_input(VIRTUAL_KEY(0), scan, flags)]);
            }
        }

        // 2. Named X11 KeySyms -> Win32 Virtual Keys.
        if let Some((vk, extended)) = keysym_to_vk(keysym) {
            let mut flags = up_flag;
            if extended {
                flags |= KEYEVENTF_EXTENDEDKEY;
            }
            return send_inputs(&[kbd_input(vk, 0, flags)]);
        }

        // 3. Unicode characters (including Turkish ğ, ü, ş, ı, İ, ö, ç) via `KEYEVENTF_UNICODE`.
        if let Some(ch) = keysym_to_unicode(keysym) {
            let mut utf16 = [0u16; 2];
            let units = ch.encode_utf16(&mut utf16);
            let inputs: Vec<INPUT> = units
                .iter()
                .map(|&unit| kbd_input(VIRTUAL_KEY(0), unit, KEYEVENTF_UNICODE | up_flag))
                .collect();
            return send_inputs(&inputs);
        }

        Ok(())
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
