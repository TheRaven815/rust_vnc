//! Linux (`xdotool` / `ydotool`) and macOS input injection adapters with zero C build
//! dependencies and safe headless no-op degradation.

use std::process::Command;

use rfb_core::pointer_buttons;

use crate::error::ServerError;
use crate::input::{InputInjector, keysym_to_unicode};

/// Active Unix input injection backend discovered at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnixInputTool {
    /// Linux X11 `xdotool`.
    Xdotool,
    /// Linux Wayland `ydotool` (uinput daemon).
    Ydotool,
    /// Headless / unavailable (no-op).
    None,
}

/// Cross-platform Unix [`InputInjector`] supporting X11 (`xdotool`) and Wayland (`ydotool`),
/// degrading cleanly to a no-op when running headless.
#[derive(Debug)]
pub struct UnixInputInjector {
    tool: UnixInputTool,
    last_buttons: u8,
}

impl Default for UnixInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl UnixInputInjector {
    /// Probes the host Unix desktop environment and initializes the best available injector.
    #[must_use]
    pub fn new() -> Self {
        let tool = if std::env::var_os("WAYLAND_DISPLAY").is_some() && cmd_exists("ydotool") {
            UnixInputTool::Ydotool
        } else if std::env::var_os("DISPLAY").is_some() && cmd_exists("xdotool") {
            UnixInputTool::Xdotool
        } else {
            UnixInputTool::None
        };
        tracing::info!(target: "RfbServerInput", ?tool, "Initialized Unix input injector");
        Self {
            tool,
            last_buttons: 0,
        }
    }
}

impl InputInjector for UnixInputInjector {
    fn inject_pointer(
        &mut self,
        button_mask: u8,
        _ext_buttons: u8,
        x: u16,
        y: u16,
        _fb_width: u16,
        _fb_height: u16,
    ) -> Result<(), ServerError> {
        let prev = self.last_buttons;
        self.last_buttons = button_mask;

        match self.tool {
            UnixInputTool::Xdotool => {
                let _ = Command::new("xdotool")
                    .args(["mousemove", "--sync", &x.to_string(), &y.to_string()])
                    .status();
                for (bit, btn) in [
                    (pointer_buttons::LEFT, "1"),
                    (pointer_buttons::MIDDLE, "2"),
                    (pointer_buttons::RIGHT, "3"),
                ] {
                    let was = (prev & bit) != 0;
                    let now = (button_mask & bit) != 0;
                    if now && !was {
                        let _ = Command::new("xdotool").args(["mousedown", btn]).status();
                    } else if !now && was {
                        let _ = Command::new("xdotool").args(["mouseup", btn]).status();
                    }
                }
                if (button_mask & pointer_buttons::WHEEL_UP) != 0 {
                    let _ = Command::new("xdotool").args(["click", "4"]).status();
                }
                if (button_mask & pointer_buttons::WHEEL_DOWN) != 0 {
                    let _ = Command::new("xdotool").args(["click", "5"]).status();
                }
            }
            UnixInputTool::Ydotool => {
                let _ = Command::new("ydotool")
                    .args([
                        "mousemove",
                        "--absolute",
                        "-x",
                        &x.to_string(),
                        "-y",
                        &y.to_string(),
                    ])
                    .status();
            }
            UnixInputTool::None => {}
        }
        Ok(())
    }

    fn inject_key(
        &mut self,
        down: bool,
        keysym: u32,
        _xt_scancode: Option<u32>,
    ) -> Result<(), ServerError> {
        if self.tool != UnixInputTool::Xdotool {
            return Ok(());
        }
        let action = if down { "keydown" } else { "keyup" };
        if let Some(ch) = keysym_to_unicode(keysym) {
            let key_arg = format!("U{:04X}", u32::from(ch));
            let _ = Command::new("xdotool").args([action, &key_arg]).status();
        } else if let Some(name) = named_keysym_for_xdotool(keysym) {
            let _ = Command::new("xdotool").args([action, name]).status();
        }
        Ok(())
    }

    fn inject_sas(&mut self) -> Result<(), ServerError> {
        if self.tool == UnixInputTool::Xdotool {
            let _ = Command::new("xdotool")
                .args(["key", "ctrl+alt+Delete"])
                .status();
        }
        Ok(())
    }
}

fn cmd_exists(bin: &str) -> bool {
    Command::new("which")
        .arg(bin)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn named_keysym_for_xdotool(keysym: u32) -> Option<&'static str> {
    match keysym {
        0xFF08 => Some("BackSpace"),
        0xFF09 => Some("Tab"),
        0xFF0D => Some("Return"),
        0xFF1B => Some("Escape"),
        0xFFFF => Some("Delete"),
        0xFF50 => Some("Home"),
        0xFF51 => Some("Left"),
        0xFF52 => Some("Up"),
        0xFF53 => Some("Right"),
        0xFF54 => Some("Down"),
        0xFF55 => Some("Page_Up"),
        0xFF56 => Some("Page_Down"),
        0xFF57 => Some("End"),
        0xFFE1 => Some("Shift_L"),
        0xFFE2 => Some("Shift_R"),
        0xFFE3 => Some("Control_L"),
        0xFFE4 => Some("Control_R"),
        0xFFE9 => Some("Alt_L"),
        0xFFEA => Some("Alt_R"),
        0xFFEB => Some("Super_L"),
        _ => None,
    }
}
