//! Opening, placing and closing windows.

use std::sync::Arc;

use rfb_config::WindowPlacement;
use rfb_core::branding;
use winit::dpi::{LogicalSize, PhysicalPosition};
use winit::event_loop::ActiveEventLoop;
use winit::window::WindowId;

use super::surface::{WindowSurface, viewer_window_attributes};
use super::{MainTab, ViewerApp, WindowRole, session_for_window_role};
use crate::i18n::{Locale, t};
use crate::theme::apply_theme;

pub(super) fn settings_window_title(locale: Locale) -> String {
    format!(
        "{} — {}",
        t(locale, "Ayarlar", "Settings"),
        branding::APP_DISPLAY_NAME
    )
}

impl ViewerApp {
    pub(super) fn apply_theme_to_all_windows(&mut self) {
        let dark = self.is_dark();
        let win_theme = self.theme_pref.winit_theme();
        for surf in self.windows.values_mut() {
            surf.window.set_theme(win_theme);
            let _ = apply_theme(&surf.egui_ctx, dark);
            surf.window.request_redraw();
        }
    }

    pub(super) fn save_main_window_placement(&mut self) {
        let Some(main_id) = self.main_window_id else {
            return;
        };
        let Some(surf) = self.windows.get(&main_id) else {
            return;
        };
        let window = &surf.window;
        let maximized = window.is_maximized();
        let phys = window.inner_size();
        let hidden = window.is_minimized() == Some(true) || phys.width == 0 || phys.height == 0;
        if !maximized && !hidden && window.fullscreen().is_none() {
            let scale = window.scale_factor().max(0.5);
            let pos = window
                .outer_position()
                .unwrap_or(PhysicalPosition::new(100, 100));
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let placement = WindowPlacement {
                x: pos.x,
                y: pos.y,
                width: ((f64::from(phys.width) / scale).round() as u32).clamp(640, 4096),
                height: ((f64::from(phys.height) / scale).round() as u32).clamp(420, 2160),
                maximized,
            };
            self.normal_placement = Some(placement);
        }
        // A maximized window keeps its earlier size, so that "Restore" still has a size to go
        // back to after the next start.
        let Some(normal) = self.normal_placement else {
            return;
        };
        let placement = WindowPlacement {
            maximized,
            ..normal
        };
        self.store_worker.run(move |store| {
            let _ = store.save_window_placement("main", placement);
        });
    }

    pub(super) fn remove_window(&mut self, wid: WindowId) {
        self.system_keys.release_window(wid);
        self.windows.remove(&wid);
        if self.focused_window == Some(wid) {
            self.focused_window = None;
        }
    }

    pub(super) fn open_settings_window(
        &mut self,
        event_loop: &ActiveEventLoop,
    ) -> Result<(), String> {
        self.reload_known_servers();
        self.reload_history();
        self.load_association();
        if let Some(id) = self.settings_window_id
            && let Some(surf) = self.windows.get(&id)
        {
            surf.window.set_minimized(false);
            surf.window.focus_window();
            surf.window.request_redraw();
            return Ok(());
        }

        let attrs = viewer_window_attributes()
            .with_title(settings_window_title(self.locale))
            .with_inner_size(LogicalSize::new(760.0, 580.0))
            .with_theme(self.theme_pref.winit_theme());
        let window = event_loop.create_window(attrs).map_err(|e| e.to_string())?;
        let id = window.id();
        let dark = self.is_dark();
        let surf = WindowSurface::new(
            event_loop,
            &self.rt_handle,
            &mut self.gpu_shared,
            Arc::new(window),
            WindowRole::Settings,
            dark,
        )?;
        if surf.window.has_focus() {
            self.focused_window = Some(id);
        }
        self.windows.insert(id, surf);
        self.settings_window_id = Some(id);
        self.request_redraw_all();
        Ok(())
    }

    pub(super) fn close_settings_window(&mut self) {
        if let Some(id) = self.settings_window_id.take() {
            if let Some(surf) = self.windows.get(&id) {
                self.settings_dialog.passwords.clear_secrets(&surf.egui_ctx);
            }
            self.settings_dialog.passwords.pending_wipe_confirm = false;
            self.settings_dialog.passwords.pending_backend_switch = None;
            self.settings_dialog.passwords.form_error = None;
            self.remove_window(id);
            self.settings_dialog.pending_removal = None;
            // Keep any ongoing update accessible in the main window.
            self.update_in_settings = false;
            self.request_redraw_all();
        }
    }

    pub(super) fn process_pending_window_ops(&mut self, event_loop: &ActiveEventLoop) {
        // 1. Detach tabs into independent OS windows
        let detaches = std::mem::take(&mut self.pending_detach_requests);
        for sid in detaches {
            let Some(title) = self
                .sessions
                .iter()
                .find(|s| s.id == sid && s.detached_window.is_none())
                .map(|s| format!("{} — {}", s.display_title(), branding::APP_DISPLAY_NAME))
            else {
                continue;
            };
            let attrs = viewer_window_attributes()
                .with_title(title)
                .with_inner_size(LogicalSize::new(1120.0, 720.0))
                .with_theme(self.theme_pref.winit_theme());
            if let Ok(win) = event_loop.create_window(attrs) {
                let win = Arc::new(win);
                let wid = win.id();
                let dark = self.is_dark();
                if let Ok(surf) = WindowSurface::new(
                    event_loop,
                    &self.rt_handle,
                    &mut self.gpu_shared,
                    win,
                    WindowRole::DetachedSession { session_id: sid },
                    dark,
                ) {
                    if surf.window.has_focus() {
                        self.focused_window = Some(wid);
                    }
                    self.windows.insert(wid, surf);
                    if let Some(s) = self.sessions.iter_mut().find(|s| s.id == sid) {
                        s.detached_window = Some(wid);
                        s.cursor_texture = None;
                    }
                    if self.active_tab == MainTab::Session(sid) {
                        self.active_tab = self
                            .sessions
                            .iter()
                            .find(|s| s.detached_window.is_none())
                            .map_or(MainTab::AddressBook, |s| MainTab::Session(s.id));
                    }
                    self.sync_clipboard_for_focused_session();
                    self.request_redraw_all();
                }
            }
        }

        // 2. Re-attach detached windows back into main window tabs
        let reattaches = std::mem::take(&mut self.pending_reattach_requests);
        for (sid, wid) in reattaches {
            self.remove_window(wid);
            if let Some(s) = self.sessions.iter_mut().find(|s| s.id == sid) {
                s.detached_window = None;
                s.fullscreen = false;
                s.keyboard_grab = false;
                s.cursor_texture = None;
            }
            self.active_tab = MainTab::Session(sid);
            self.sync_clipboard_for_focused_session();
            self.request_redraw_all();
        }

        // 3. MultiSurface: spawn one OS window per remote monitor
        let multis = std::mem::take(&mut self.pending_multi_surface_requests);
        for sid in multis {
            let (title, count) = match self.sessions.iter().find(|s| s.id == sid) {
                Some(s) if s.screens.len() > 1 => (s.display_title().to_owned(), s.screens.len()),
                _ => continue,
            };
            for mon_idx in 0..count {
                let attrs = viewer_window_attributes()
                    .with_title(format!(
                        "{title} — {} {} — {}",
                        t(self.locale, "Monitör", "Monitor"),
                        mon_idx + 1,
                        branding::APP_DISPLAY_NAME
                    ))
                    .with_inner_size(LogicalSize::new(960.0, 600.0))
                    .with_decorations(true)
                    .with_theme(self.theme_pref.winit_theme());
                if let Ok(win) = event_loop.create_window(attrs) {
                    let win = Arc::new(win);
                    let wid = win.id();
                    let dark = self.is_dark();
                    if let Ok(surf) = WindowSurface::new(
                        event_loop,
                        &self.rt_handle,
                        &mut self.gpu_shared,
                        win,
                        WindowRole::MultiSurfaceMonitor {
                            session_id: sid,
                            monitor_index: mon_idx,
                        },
                        dark,
                    ) {
                        surf.window.request_redraw();
                        if surf.window.has_focus() {
                            self.focused_window = Some(wid);
                        }
                        self.windows.insert(wid, surf);
                    }
                }
            }
        }
    }

    /// Handles the close button of a window.
    pub(super) fn close_window(&mut self, event_loop: &ActiveEventLoop, window_id: WindowId) {
        match self.windows.get(&window_id).map(|s| s.role) {
            Some(WindowRole::Settings) => self.close_settings_window(),
            Some(WindowRole::Main) => {
                self.shutdown_all();
                event_loop.exit();
            }
            Some(WindowRole::DetachedSession { session_id }) => {
                // Closing a detached window cleanly re-attaches it or closes if already disconnected
                let disconnected = self
                    .sessions
                    .iter()
                    .find(|s| s.id == session_id)
                    .is_some_and(|s| s.closed_reason.is_some());
                if disconnected {
                    self.close_session(session_id);
                } else {
                    self.pending_reattach_requests.push((session_id, window_id));
                }
            }
            Some(WindowRole::MultiSurfaceMonitor { .. }) => {
                self.remove_window(window_id);
            }
            None => {}
        }
    }

    pub(super) fn session_id_for_window(
        &self,
        window_id: WindowId,
    ) -> Option<(u64, Option<usize>)> {
        let surf = self.windows.get(&window_id)?;
        session_for_window_role(surf.role, self.active_tab)
    }
}
