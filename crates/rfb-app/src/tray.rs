//! Cross-platform OS System Tray icon & menu (`tray-icon` on Windows/macOS — `#![forbid(unsafe_code)]`).
//!
//! Displays the `RustVNC` icon in the host OS notification area with live Inbound Server /
//! active viewer status tooltip and quick actions (Show Window, Toggle Inbound Server, Quit).
//! Caches the last tooltip string so `Shell_NotifyIconW` is only invoked on real state changes,
//! preventing event-loop stalls during window dragging.

/// High-level action triggered from the OS system tray icon or its context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum TrayAction {
    /// Bring the main application window to the foreground.
    ShowWindow,
    /// Start or stop the embedded Inbound VNC Server.
    ToggleInboundServer,
    /// Exit the application cleanly.
    Quit,
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
mod native {
    use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    };

    use super::TrayAction;
    use crate::i18n::{Locale, t};

    /// Live OS system tray icon handle.
    pub struct AppTray {
        tray: TrayIcon,
        show_id: MenuId,
        toggle_server_id: MenuId,
        quit_id: MenuId,
        last_tooltip: String,
    }

    impl std::fmt::Debug for AppTray {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AppTray").finish_non_exhaustive()
        }
    }

    impl AppTray {
        /// Attempts to register the `RustVNC` system tray icon using decoded `rgba` pixels.
        ///
        /// Returns `None` without panicking if the host desktop has no tray service.
        #[must_use]
        pub fn try_new(rgba: Vec<u8>, width: u32, height: u32, locale: Locale) -> Option<Self> {
            let icon = Icon::from_rgba(rgba, width, height).ok()?;
            let menu = Menu::new();
            let show_item =
                MenuItem::new(t(locale, "RustVNC'yi göster", "Show RustVNC"), true, None);
            let toggle_server_item = MenuItem::new(
                t(locale, "Sunucuyu başlat / durdur", "Start / stop server"),
                true,
                None,
            );
            let sep = PredefinedMenuItem::separator();
            let quit_item = MenuItem::new(t(locale, "Çık", "Quit"), true, None);

            let show_id = show_item.id().clone();
            let toggle_server_id = toggle_server_item.id().clone();
            let quit_id = quit_item.id().clone();

            let _ = menu.append(&show_item);
            let _ = menu.append(&toggle_server_item);
            let _ = menu.append(&sep);
            let _ = menu.append(&quit_item);

            let initial_tip = t(locale, "RustVNC", "RustVNC").to_owned();
            let tray = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip(&initial_tip)
                .with_icon(icon)
                .build()
                .ok()?;

            Some(Self {
                tray,
                show_id,
                toggle_server_id,
                quit_id,
                last_tooltip: initial_tip,
            })
        }

        /// Updates the OS tray tooltip text only when the rendered status string actually changed.
        pub fn update_status(
            &mut self,
            server_running: bool,
            active_viewers: usize,
            active_tabs: usize,
            locale: Locale,
        ) {
            let tip = if server_running {
                format!(
                    "RustVNC — {} ({active_viewers} {}) | {active_tabs} {}",
                    t(locale, "Sunucu çalışıyor", "Server running"),
                    t(locale, "izleyici", "viewer(s)"),
                    t(locale, "oturum", "session(s)"),
                )
            } else if active_tabs > 0 {
                format!(
                    "RustVNC — {active_tabs} {}",
                    t(locale, "aktif VNC oturumu", "active VNC session(s)")
                )
            } else {
                t(locale, "RustVNC", "RustVNC").to_owned()
            };
            if tip != self.last_tooltip {
                let _ = self.tray.set_tooltip(Some(&tip));
                self.last_tooltip = tip;
            }
        }

        /// Non-blocking poll for user interactions on the tray icon or context menu.
        #[must_use]
        pub fn poll_action(&self) -> Option<TrayAction> {
            while let Ok(ev) = MenuEvent::receiver().try_recv() {
                if ev.id == self.show_id {
                    return Some(TrayAction::ShowWindow);
                }
                if ev.id == self.toggle_server_id {
                    return Some(TrayAction::ToggleInboundServer);
                }
                if ev.id == self.quit_id {
                    return Some(TrayAction::Quit);
                }
            }
            while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } = ev
                {
                    return Some(TrayAction::ShowWindow);
                }
            }
            None
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod native {
    use super::TrayAction;
    use crate::i18n::Locale;

    /// Headless/Linux no-op tray handle when native GTK/AppIndicator deps are not enabled.
    #[derive(Debug)]
    pub struct AppTray;

    impl AppTray {
        /// Returns `None` on platforms without native pure-Rust tray bindings.
        #[must_use]
        pub fn try_new(_rgba: Vec<u8>, _width: u32, _height: u32, _locale: Locale) -> Option<Self> {
            None
        }

        /// No-op status update.
        #[allow(clippy::unused_self)]
        pub fn update_status(
            &mut self,
            _server_running: bool,
            _active_viewers: usize,
            _active_tabs: usize,
            _locale: Locale,
        ) {
        }

        /// Always returns `None`.
        #[must_use]
        #[allow(clippy::unused_self)]
        pub const fn poll_action(&self) -> Option<TrayAction> {
            None
        }
    }
}

pub use native::AppTray;
