//! Keyboard, mouse and clipboard on the way to the remote computer.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rfb_client::SessionInput;
use rfb_core::pointer_buttons;
use rfb_platform::{GrabError, GrabbedKey, SystemKeyGrab};
use winit::event::{ElementState, WindowEvent};
use winit::event_loop::EventLoopProxy;
use winit::keyboard::{Key, NamedKey as WinitNamedKey};
use winit::window::{Window, WindowId};

use super::{MainTab, UserEvent, ViewerApp, WindowRole, send_apply};
use crate::clipboard::{ClipboardRecipientInfo, select_clipboard_recipient};
use crate::input::{extended_mouse_button_bit, mouse_button_bit};
use crate::session_state::{
    MonitorSelection, ScalingMode, SessionTab, ViewportLayout, apply_bump_scroll,
    layout_viewport_to_framebuffer,
};
use crate::session_ui::{SessionUiActions, paint_session_cursor};

/// Grab of system shortcuts for the window that has the keyboard focus.
pub(super) struct SystemKeys {
    grab: SystemKeyGrab,
    pub(super) window: Option<WindowId>,
    /// Set when the desktop cannot do it, so that it is not tried again and again.
    unsupported: bool,
    /// When to try again after a failure that may pass.
    retry_at: Option<Instant>,
}

impl SystemKeys {
    pub(super) fn new(proxy: &EventLoopProxy<UserEvent>) -> Self {
        let proxy = proxy.clone();
        Self {
            grab: SystemKeyGrab::new(move |key| {
                let _ = proxy.send_event(UserEvent::SystemKey(key));
            }),
            window: None,
            unsupported: false,
            retry_at: None,
        }
    }

    /// Moves the grab to `window`, or ends it.
    fn follow(&mut self, window: Option<(WindowId, &Arc<Window>)>) {
        if self.window == window.map(|(id, _)| id) || self.unsupported {
            return;
        }
        self.grab.release();
        self.window = None;
        let Some((id, window)) = window else {
            return;
        };
        if self.retry_at.is_some_and(|at| Instant::now() < at) {
            return;
        }
        match self.grab.grab(window) {
            Ok(()) => {
                self.window = Some(id);
                self.retry_at = None;
            }
            Err(err) => {
                if self.retry_at.is_none() {
                    tracing::warn!(target: "Viewer", %err, "Keyboard shortcuts stay with the local desktop");
                }
                // Other failures pass, e.g. while the window manager still uses the keyboard.
                self.unsupported = matches!(err, GrabError::Unsupported(_));
                self.retry_at = Some(Instant::now() + Duration::from_millis(500));
            }
        }
    }

    pub(super) fn release_window(&mut self, id: WindowId) {
        if self.window == Some(id) {
            self.follow(None);
        }
    }
}

pub(super) fn apply_session_cursor(ctx: &egui::Context, window: &Window, tab: &mut SessionTab) {
    let local_pos = ctx.pointer_hover_pos().filter(|&pos| {
        window.has_focus()
            && tab.last_layout.is_some_and(|layout| {
                is_pointer_on_remote_viewport(ctx, tab.viewport_layer_id, &layout, pos)
            })
    });
    if paint_session_cursor(ctx, tab, local_pos) {
        ctx.set_cursor_icon(egui::CursorIcon::None);
    }
}

/// Returns `true` iff `pos` lies directly over the remote desktop `CentralPanel` image area
/// without being covered by any top tab strip, docked/floating toolbar, popup menu, or modal.
fn is_pointer_on_remote_viewport(
    egui_ctx: &egui::Context,
    viewport_layer: Option<egui::LayerId>,
    layout: &ViewportLayout,
    pos: egui::Pos2,
) -> bool {
    if !layout.image_rect.contains(pos) || egui_ctx.egui_is_using_pointer() {
        return false;
    }
    match (viewport_layer, egui_ctx.layer_id_at(pos)) {
        (Some(vp), Some(top)) => top == vp,
        (Some(_), None) => true,
        _ => false,
    }
}

impl ViewerApp {
    fn focused_clipboard_session_id(&self) -> Option<u64> {
        let window_id = self.focused_window?;
        let (session_id, _) = self.session_id_for_window(window_id)?;
        let recipients: Vec<ClipboardRecipientInfo> = self
            .sessions
            .iter()
            .map(|s| ClipboardRecipientInfo {
                id: s.id,
                is_open: s.closed_reason.is_none(),
                view_only: s.view_only,
                send_clipboard: s.clipboard_config.send_clipboard,
            })
            .collect();
        select_clipboard_recipient(Some(session_id), &recipients)
    }

    pub(super) fn sync_clipboard_for_focused_session(&self) {
        let target = self.focused_clipboard_session_id();
        if target.is_none() {
            return;
        }
        let proxy = self.proxy.clone();
        self.clipboard_worker.run(move |clipboard| {
            if let Some((sid, text)) = clipboard.next_send_for_focused(target) {
                clipboard.mark_delivered(sid);
                send_apply(&proxy, move |app| app.deliver_clipboard(sid, text));
            }
        });
    }

    /// Sends local clipboard text to session `sid`, unless it lost the focus or the permission
    /// while the clipboard was read.
    fn deliver_clipboard(&self, sid: u64, text: String) {
        let delivered = self.focused_clipboard_session_id() == Some(sid)
            && self.sessions.iter().find(|s| s.id == sid).is_some_and(|s| {
                s.input_tx
                    .send(SessionInput::SetClipboardText(text))
                    .is_ok()
            });
        if !delivered {
            self.clipboard_worker
                .run(move |clipboard| clipboard.forget_session(sid));
        }
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn forward_pointer_event(&mut self, window_id: WindowId, event: &WindowEvent) {
        let Some((sid, multi_mon)) = self.session_id_for_window(window_id) else {
            return;
        };
        let (scale, egui_ctx) = match self.windows.get(&window_id) {
            Some(surf) => (surf.window.scale_factor(), surf.egui_ctx.clone()),
            None => return,
        };

        let Some(s) = self.sessions.iter_mut().find(|s| s.id == sid) else {
            return;
        };
        if s.closed_reason.is_some() {
            return;
        }
        let fb_w = s.info.width;
        let fb_h = s.info.height;

        // Compute effective layout (MultiSurface uses its own single-monitor Fit layout)
        let layout = if let Some(mon_idx) = multi_mon {
            let Some(surf) = self.windows.get_mut(&window_id) else {
                return;
            };
            let sz = surf.window.inner_size();
            #[allow(clippy::cast_possible_truncation)]
            let avail = egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(
                    (f64::from(sz.width) / scale) as f32,
                    (f64::from(sz.height) / scale) as f32,
                ),
            );
            crate::session_state::compute_viewport_layout(
                avail,
                fb_w,
                fb_h,
                &s.screens,
                MonitorSelection::Single(mon_idx),
                ScalingMode::Fit,
                &mut surf.multi_pan,
            )
        } else {
            let Some(l) = s.last_layout else {
                return;
            };
            l
        };

        let is_on_viewport = |pos: egui::Pos2| -> bool {
            if multi_mon.is_some() {
                layout.image_rect.contains(pos)
            } else {
                is_pointer_on_remote_viewport(&egui_ctx, s.viewport_layer_id, &layout, pos)
            }
        };

        match event {
            WindowEvent::CursorMoved { position, .. } => {
                #[allow(clippy::cast_possible_truncation)]
                let pos = egui::pos2((position.x / scale) as f32, (position.y / scale) as f32);
                s.last_cursor_logical = Some(pos);

                // Edge bump-scrolling when zoomed in
                if multi_mon.is_none()
                    && s.bump_scroll_speed > 0.0
                    && let Some(surf) = self.windows.get(&window_id)
                {
                    let sz = surf.window.inner_size();
                    #[allow(clippy::cast_possible_truncation)]
                    let avail = egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(
                            (f64::from(sz.width) / scale) as f32,
                            (f64::from(sz.height) / scale) as f32,
                        ),
                    );
                    let _ = apply_bump_scroll(pos, avail, &layout, &mut s.pan, s.bump_scroll_speed);
                }

                let dragging = s.button_mask != 0 || s.extended_button_mask != 0;
                if let Some((fx, fy)) = layout_viewport_to_framebuffer(pos, &layout, fb_w, fb_h) {
                    s.remote_cursor_pos = Some((fx, fy));
                    if s.annotation.is_active() {
                        s.annotation.extend_stroke(f32::from(fx), f32::from(fy));
                        return;
                    }
                    if !s.view_only && (is_on_viewport(pos) || dragging) {
                        s.last_input = Instant::now();
                        // The next move replaces this one.
                        s.input_tx.send_lossy(SessionInput::ExtendedPointerEvent {
                            button_mask: s.button_mask,
                            extended_buttons: s.extended_button_mask,
                            x: fx,
                            y: fy,
                        });
                    }
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let Some(pos) = s.last_cursor_logical else {
                    return;
                };
                if *state == ElementState::Pressed && !is_on_viewport(pos) {
                    return;
                }
                // A button pressed before drawing started must still be released.
                if s.annotation.is_active()
                    && *button == winit::event::MouseButton::Left
                    && s.button_mask & pointer_buttons::LEFT == 0
                {
                    if *state == ElementState::Pressed {
                        if let Some((fx, fy)) =
                            layout_viewport_to_framebuffer(pos, &layout, fb_w, fb_h)
                        {
                            s.annotation.begin_stroke(f32::from(fx), f32::from(fy));
                        }
                    } else {
                        s.annotation.end_stroke();
                    }
                    return;
                }
                if s.view_only {
                    return;
                }
                s.last_input = Instant::now();
                let had_buttons = s.button_mask != 0 || s.extended_button_mask != 0;
                if let Some(bit) = mouse_button_bit(*button) {
                    if *state == ElementState::Pressed {
                        s.button_mask |= bit;
                    } else {
                        s.button_mask &= !bit;
                    }
                } else if let Some(ext_bit) = extended_mouse_button_bit(*button) {
                    if *state == ElementState::Pressed {
                        s.extended_button_mask |= ext_bit;
                    } else {
                        s.extended_button_mask &= !ext_bit;
                    }
                } else {
                    return;
                }
                // On release, even if the cursor drifted outside the viewport during a drag,
                // send the release at the last valid framebuffer position so buttons never stick.
                let coords = layout_viewport_to_framebuffer(pos, &layout, fb_w, fb_h)
                    .or_else(|| had_buttons.then_some(s.remote_cursor_pos).flatten());
                if let Some((fx, fy)) = coords {
                    s.remote_cursor_pos = Some((fx, fy));
                    let _ = s.input_tx.send(SessionInput::ExtendedPointerEvent {
                        button_mask: s.button_mask,
                        extended_buttons: s.extended_button_mask,
                        x: fx,
                        y: fy,
                    });
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let Some(pos) = s.last_cursor_logical else {
                    return;
                };
                if s.view_only || !is_on_viewport(pos) || s.annotation.is_active() {
                    return;
                }
                if let Some((fx, fy)) = layout_viewport_to_framebuffer(pos, &layout, fb_w, fb_h) {
                    s.last_input = Instant::now();
                    for bit in s.scroll.push(*delta) {
                        let _ = s.input_tx.send(SessionInput::PointerEvent {
                            button_mask: s.button_mask | bit,
                            x: fx,
                            y: fy,
                        });
                        let _ = s.input_tx.send(SessionInput::PointerEvent {
                            button_mask: s.button_mask,
                            x: fx,
                            y: fy,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    /// Returns the session that receives keyboard input now, and its window.
    fn keyboard_target(&self) -> Option<(WindowId, u64)> {
        let window_id = self.focused_window?;
        let surf = self.windows.get(&window_id)?;
        if surf.egui_ctx.egui_wants_keyboard_input() {
            return None;
        }
        let (sid, _) = self.session_id_for_window(window_id)?;
        let session = self.sessions.iter().find(|s| s.id == sid)?;
        (!session.view_only && session.closed_reason.is_none()).then_some((window_id, sid))
    }

    /// Makes held keys and grabbed shortcuts follow the keyboard focus.
    ///
    /// Runs after every batch of events. Focus can move in many ways (another window or tab, a
    /// text field, a closed session), and the release events then no longer reach the session.
    pub(super) fn sync_keyboard_focus(&mut self) {
        let target = self.keyboard_target();
        let pointer_sid = self
            .focused_window
            .and_then(|wid| self.session_id_for_window(wid))
            .map(|(sid, _)| sid);
        for s in self.sessions.iter_mut().filter(|s| s.has_held_input()) {
            if Some(s.id) != pointer_sid {
                s.release_input();
            } else if target.is_none_or(|(_, sid)| sid != s.id) {
                // A text field took the keyboard; the mouse may still drag something.
                for tk in s.keyboard.release_all() {
                    s.send_key(tk);
                }
            }
        }

        let grab = target.filter(|(_, sid)| {
            self.sessions
                .iter()
                .any(|s| s.id == *sid && s.keyboard_grab)
        });
        let window = grab.and_then(|(wid, _)| Some((wid, &self.windows.get(&wid)?.window)));
        self.system_keys.follow(window);
    }

    /// Sends a grabbed system shortcut to the session that has the keyboard focus.
    pub(super) fn handle_system_key(&mut self, key: &GrabbedKey) {
        let Some((_, sid)) = self.keyboard_target() else {
            return;
        };
        if let Some(s) = self
            .sessions
            .iter_mut()
            .find(|s| s.id == sid && s.keyboard_grab)
        {
            for tk in s.keyboard.translate_grabbed(key) {
                s.send_key(tk);
            }
        }
    }

    /// Returns `true` when Tab belongs to the remote desktop or to `Ctrl+Tab`.
    ///
    /// egui always consumes Tab and moves the focus to one of its own widgets, which would
    /// then swallow the following keys too. Such a Tab must not reach egui at all.
    pub(super) fn tab_bypasses_egui(&self, window_id: WindowId) -> bool {
        let Some(surf) = self.windows.get(&window_id) else {
            return false;
        };
        let ctx = &surf.egui_ctx;
        if ctx.any_popup_open() || ctx.memory(|m| m.top_modal_layer().is_some()) {
            return false;
        }
        if surf.role == WindowRole::Main && surf.modifiers.state().control_key() {
            return true;
        }
        !ctx.egui_wants_keyboard_input()
            && self
                .session_id_for_window(window_id)
                .and_then(|(sid, _)| self.sessions.iter().find(|s| s.id == sid))
                .is_some_and(|s| !s.view_only && s.closed_reason.is_none())
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn handle_keyboard_event(
        &mut self,
        window_id: WindowId,
        key_event: &winit::event::KeyEvent,
    ) {
        let (modifiers, egui_wants_kb, role) = match self.windows.get(&window_id) {
            Some(surf) => (
                surf.modifiers.state(),
                surf.egui_ctx.egui_wants_keyboard_input(),
                surf.role,
            ),
            None => return,
        };

        if role == WindowRole::Settings {
            return;
        }

        if key_event.state == ElementState::Released {
            // Always finish what was started, no matter who has the keyboard focus now.
            if let Some((sid, _)) = self.session_id_for_window(window_id)
                && let Some(s) = self.sessions.iter_mut().find(|s| s.id == sid)
            {
                for tk in s.keyboard.translate(key_event, modifiers) {
                    s.send_key(tk);
                }
            }
            return;
        }
        let grabbed = self
            .session_id_for_window(window_id)
            .and_then(|(sid, _)| self.sessions.iter().find(|s| s.id == sid))
            .is_some_and(|s| s.keyboard_grab && !s.view_only && s.closed_reason.is_none());

        // Global shortcuts when not typing in an egui text field (unless keyboard grab is active)
        if !grabbed && !egui_wants_kb {
            // Ctrl+K -> Focus Direct Connection bar in Address Book
            if modifiers.control_key()
                && matches!(&key_event.logical_key, Key::Character(c) if c.eq_ignore_ascii_case("k"))
            {
                self.active_tab = MainTab::AddressBook;
                self.address_book.focus_search = true;
                self.request_redraw_all();
                return;
            }
            // Ctrl+W -> Close active docked session tab
            if modifiers.control_key()
                && matches!(&key_event.logical_key, Key::Character(c) if c.eq_ignore_ascii_case("w"))
                && let MainTab::Session(sid) = self.active_tab
                && role == WindowRole::Main
            {
                self.close_session(sid);
                return;
            }
        }

        // Ctrl+Tab -> Cycle docked tabs (unless keyboard grab is active)
        if !grabbed
            && modifiers.control_key()
            && key_event.logical_key == Key::Named(WinitNamedKey::Tab)
            && role == WindowRole::Main
        {
            let mut tabs = vec![MainTab::AddressBook];
            for s in &self.sessions {
                if s.detached_window.is_none() {
                    tabs.push(MainTab::Session(s.id));
                }
            }
            if let Some(pos) = tabs.iter().position(|t| *t == self.active_tab) {
                self.active_tab = tabs[(pos + 1) % tabs.len()];
                self.sync_clipboard_for_focused_session();
                self.request_redraw_all();
                return;
            }
        }

        let Some((sid, _)) = self.session_id_for_window(window_id) else {
            return;
        };

        // Session-level shortcuts: F8 (Session Menu), F11 (Fullscreen), Ctrl+Shift+G (Keyboard Grab)
        if !egui_wants_kb {
            if key_event.logical_key == Key::Named(WinitNamedKey::F8)
                && let Some(s) = self.sessions.iter_mut().find(|s| s.id == sid)
            {
                s.f8_menu_open = !s.f8_menu_open;
                self.request_redraw_all();
                return;
            }
            if key_event.logical_key == Key::Named(WinitNamedKey::F11) {
                let act = SessionUiActions {
                    toggle_fullscreen: true,
                    ..SessionUiActions::default()
                };
                self.apply_session_ui_actions(sid, window_id, act);
                self.request_redraw_all();
                return;
            }
            if modifiers.control_key()
                && modifiers.shift_key()
                && matches!(&key_event.logical_key, Key::Character(c) if c.eq_ignore_ascii_case("g"))
            {
                let act = SessionUiActions {
                    toggle_keyboard_grab: true,
                    ..SessionUiActions::default()
                };
                self.apply_session_ui_actions(sid, window_id, act);
                self.request_redraw_all();
                return;
            }
        }

        if egui_wants_kb {
            return;
        }

        if let Some(s) = self.sessions.iter_mut().find(|s| s.id == sid) {
            if s.view_only || s.closed_reason.is_some() {
                return;
            }
            for tk in s.keyboard.translate(key_event, modifiers) {
                s.send_key(tk);
            }
        }
    }
}
