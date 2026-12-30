//! Drawing one window.

use std::sync::Arc;
use std::time::Instant;

use winit::event_loop::ActiveEventLoop;
use winit::window::WindowId;
use zeroize::Zeroizing;

use super::connection::PendingConnect;
use super::input::apply_session_cursor;
use super::passwords::{CredentialStatus, PendingVaultAction, VaultOpKind};
use super::window_frame::FrameAction;
use super::{ANIMATION_FRAME_INTERVAL, MainTab, ViewerApp, WindowRole, window_frame};
use crate::address_book::{
    AddressBookActions, AddressBookView, SidebarFilter, render_address_book,
};
use crate::dialogs::{
    AuthDialogAction, ConnectingEntry, UpdateDialogAction, VaultUnlockDialogAction,
    render_auth_dialog, render_connecting_modal, render_security_prompt_modal,
    render_update_dialog, render_vault_unlock_dialog,
};
use crate::i18n::t;
use crate::inbound_ui::render_inbound_approval_modal;
use crate::session_state::{MonitorSelection, ScalingMode};
use crate::session_ui::{SessionUiActions, render_session_view};
use crate::settings_ui::{
    PasswordStorageView, SettingsActions, SettingsView, render_settings_page,
};

impl ViewerApp {
    #[allow(clippy::too_many_lines)]
    pub(super) fn render_window(&mut self, event_loop: &ActiveEventLoop, window_id: WindowId) {
        let _ = self.prune_expired_prompts();
        let Some(gpu) = self.gpu_shared.as_ref() else {
            return;
        };
        let Some(surf) = self.windows.get_mut(&window_id) else {
            return;
        };
        surf.repaint_at = None;
        // Apply only the latest size at redraw time. Configuring a wgpu surface can wait
        // for the GPU, so avoid doing it for every intermediate native resize event.
        let size = surf.window.inner_size();
        if size.width == 0 || size.height == 0 || surf.window.is_minimized() == Some(true) {
            return;
        }
        surf.resize_surface(&gpu.device, size.width, size.height);
        let (frame, suboptimal) = match surf.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(frame) => (frame, false),
            wgpu::CurrentSurfaceTexture::Suboptimal(frame) => (frame, true),
            wgpu::CurrentSurfaceTexture::Outdated => {
                surf.surface.configure(&gpu.device, &surf.surface_config);
                surf.repaint_at = Some(Instant::now() + ANIMATION_FRAME_INTERVAL);
                return;
            }
            wgpu::CurrentSurfaceTexture::Lost => {
                if let Ok(surface) = gpu.instance.create_surface(Arc::clone(&surf.window)) {
                    surface.configure(&gpu.device, &surf.surface_config);
                    surf.surface = surface;
                    surf.repaint_at = Some(Instant::now() + ANIMATION_FRAME_INTERVAL);
                }
                return;
            }
            wgpu::CurrentSurfaceTexture::Timeout => {
                surf.repaint_at = Some(Instant::now() + ANIMATION_FRAME_INTERVAL);
                return;
            }
            wgpu::CurrentSurfaceTexture::Occluded | wgpu::CurrentSurfaceTexture::Validation => {
                return;
            }
        };
        let role = surf.role;
        let palette = self.palette();
        let locale = self.locale;

        // Sync framebuffer texture(s) before starting the egui frame
        let active_fb_tex: Option<(egui::TextureId, u16, u16)> = match role {
            WindowRole::Settings => None,
            WindowRole::Main => match self.active_tab {
                MainTab::Session(sid) => {
                    let fb = self
                        .sessions
                        .iter()
                        .find(|s| s.id == sid)
                        .map(|s| Arc::clone(&s.framebuffer));
                    fb.and_then(|f| {
                        self.windows.get_mut(&window_id)?.sync_framebuffer_texture(
                            &gpu.device,
                            &gpu.queue,
                            sid,
                            &f,
                        )
                    })
                }
                MainTab::AddressBook => None,
            },
            WindowRole::DetachedSession { session_id }
            | WindowRole::MultiSurfaceMonitor { session_id, .. } => {
                let fb = self
                    .sessions
                    .iter()
                    .find(|s| s.id == session_id)
                    .map(|s| Arc::clone(&s.framebuffer));
                fb.and_then(|f| {
                    self.windows.get_mut(&window_id)?.sync_framebuffer_texture(
                        &gpu.device,
                        &gpu.queue,
                        session_id,
                        &f,
                    )
                })
            }
        };

        let Some(surf) = self.windows.get_mut(&window_id) else {
            return;
        };
        let raw_input = surf.egui_state.take_egui_input(&surf.window);
        let egui_ctx = surf.egui_ctx.clone();

        let mut ab_actions = AddressBookActions::default();
        let mut settings_actions = SettingsActions::default();
        let mut close_settings = false;
        let mut session_actions: Option<(u64, SessionUiActions)> = None;
        let mut cancel_connect_attempt: Option<u64> = None;
        let mut security_decision = None;
        let mut auth_action = AuthDialogAction::None;
        let mut vault_unlock_action = VaultUnlockDialogAction::None;
        let mut update_action = UpdateDialogAction::None;
        let mut close_tab_id = None;
        let mut frame_action = None;
        let maximized = surf.window.is_maximized();
        let resize_direction = surf.resize_direction();

        let CredentialStatus {
            backend: active_backend,
            remember_passwords_allowed,
            vault: vault_status,
            vault_timeout_secs,
            ..
        } = self.credential_status;

        let prev_active_tab = self.active_tab;
        let ctx = &egui_ctx;
        let mut full_output = egui_ctx.run_ui(raw_input, |root_ui| {
            match role {
                WindowRole::Main => {
                    (close_tab_id, frame_action) = window_frame::main_title_bar(
                        root_ui,
                        &self.sessions,
                        &mut self.active_tab,
                        surf.app_icon_tex.as_ref(),
                        locale,
                        &palette,
                    );

                    match self.active_tab {
                        MainTab::AddressBook => {
                            if self.address_book.filter == SidebarFilter::ThisDevice {
                                self.inbound_server.refresh_monitors();
                            }
                            let view = AddressBookView {
                                bookmarks: &self.bookmarks,
                                recents: &self.recents,
                                discovered: &self.discovered,
                                thumbnails: &surf.thumbnails,
                                mdns_scanning: self.mdns_scanning,
                                update_available_version: self
                                    .available_update
                                    .as_ref()
                                    .map(|u| u.latest_version.as_str()),
                                settings_open: self.settings_window_id.is_some(),
                                listening_addr: self.listening_addr.as_deref(),
                                last_error: self.last_error.as_deref(),
                                info_note: self.info_note.as_deref(),
                                password_save_backend: remember_passwords_allowed
                                    .then_some(active_backend),
                                locale,
                                palette: &palette,
                            };
                            ab_actions = render_address_book(
                                root_ui,
                                &mut self.address_book,
                                &mut self.inbound_server,
                                &mut self.quick_form,
                                &mut self.show_password,
                                &view,
                            );
                        }
                        MainTab::Session(sid) => {
                            if let Some(tab) = self.sessions.iter_mut().find(|s| s.id == sid) {
                                let act = render_session_view(
                                    root_ui,
                                    tab,
                                    active_fb_tex,
                                    false,
                                    locale,
                                    &palette,
                                );
                                session_actions = Some((sid, act));
                            }
                        }
                    }

                    // Modals rendered on top of Main Window
                    if !self.connecting.is_empty() && self.pending_prompts.is_empty() {
                        let entries: Vec<ConnectingEntry<'_>> = self
                            .connecting
                            .iter()
                            .map(|conn| ConnectingEntry {
                                attempt_id: conn.attempt_id,
                                target: conn.target.as_str(),
                                stage: &conn.stage,
                            })
                            .collect();
                        cancel_connect_attempt =
                            render_connecting_modal(ctx, &entries, locale, &palette);
                    }
                    if let Some(ref mut auth) = self.auth_dialog {
                        auth_action = render_auth_dialog(
                            ctx,
                            auth,
                            active_backend,
                            remember_passwords_allowed,
                            locale,
                            &palette,
                        );
                    }
                    if let Some(ref mut unlock_state) = self.vault_unlock_dialog {
                        vault_unlock_action =
                            render_vault_unlock_dialog(ctx, unlock_state, locale, &palette);
                    }
                    if let Some(pending) = self.pending_prompts.front() {
                        security_decision = render_security_prompt_modal(
                            ctx,
                            &pending.prompt,
                            self.pending_prompts.len(),
                            locale,
                            &palette,
                        );
                    }
                    if self.inbound_server.pending_approval_count() > 0 {
                        render_inbound_approval_modal(
                            ctx,
                            &mut self.inbound_server,
                            locale,
                            &palette,
                        );
                    }
                    if !self.update_in_settings
                        && let Some(ref upd_state) = self.update_dialog
                    {
                        update_action = render_update_dialog(ctx, upd_state, locale, &palette);
                    }
                    if let Some((sid, _)) = &session_actions
                        && close_tab_id != Some(*sid)
                        && let Some(tab) = self.sessions.iter_mut().find(|s| s.id == *sid)
                    {
                        apply_session_cursor(ctx, &surf.window, tab);
                    }
                }
                WindowRole::Settings => {
                    frame_action = window_frame::plain_title_bar(
                        root_ui,
                        &palette,
                        surf.app_icon_tex.as_ref(),
                        t(locale, "Ayarlar", "Settings"),
                    );
                    let view = SettingsView {
                        locale,
                        theme_pref: self.theme_pref,
                        palette: &palette,
                        startup_update_check: self.startup_update_check,
                        save_thumbnails: self.save_thumbnails,
                        keep_history: self.keep_history,
                        history: &self.history,
                        update_checking: self.update_checking,
                        association: self.association,
                        update_available_version: self
                            .available_update
                            .as_ref()
                            .map(|u| u.latest_version.as_str()),
                        known_identities: &self.known_servers.identities,
                        unencrypted_approvals: &self.known_servers.unencrypted_approvals,
                        encrypted_only_hosts: &self.known_servers.encrypted_only,
                        password_storage: PasswordStorageView {
                            active_backend,
                            remember_passwords_allowed,
                            vault_status,
                            vault_timeout_secs,
                            vault_busy: self.vault_op_in_flight.is_some(),
                            vault_error: self.vault_error.as_deref(),
                            vault_notice: self.vault_notice.as_deref(),
                        },
                    };
                    let update = self
                        .update_dialog
                        .as_ref()
                        .filter(|_| self.update_in_settings);
                    let can_escape = update.is_none()
                        && !egui::Popup::is_any_open(ctx)
                        && !ctx.egui_wants_keyboard_input();
                    settings_actions = render_settings_page(
                        root_ui,
                        &mut self.settings_dialog,
                        &mut self.quick_form,
                        surf.app_icon_tex.as_ref(),
                        &view,
                    );
                    if let Some(state) = update {
                        update_action = render_update_dialog(ctx, state, locale, &palette);
                    }
                    close_settings = ctx.input_mut(|i| {
                        i.consume_key(egui::Modifiers::COMMAND, egui::Key::W)
                            || (can_escape
                                && i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
                    });
                }
                WindowRole::DetachedSession { session_id } => {
                    if let Some(tab) = self.sessions.iter_mut().find(|s| s.id == session_id) {
                        if !tab.fullscreen {
                            frame_action = window_frame::plain_title_bar(
                                root_ui,
                                &palette,
                                surf.app_icon_tex.as_ref(),
                                tab.display_title(),
                            );
                        }
                        let act = render_session_view(
                            root_ui,
                            tab,
                            active_fb_tex,
                            true,
                            locale,
                            &palette,
                        );
                        session_actions = Some((session_id, act));
                        apply_session_cursor(ctx, &surf.window, tab);
                    }
                }
                WindowRole::MultiSurfaceMonitor {
                    session_id,
                    monitor_index,
                } => {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::NONE.fill(egui::Color32::BLACK))
                        .show(root_ui, |ui| {
                            if let Some((tex_id, fb_w, fb_h)) = active_fb_tex
                                && let Some(tab) = self.sessions.iter().find(|s| s.id == session_id)
                            {
                                let avail = ui.available_rect_before_wrap();
                                let layout = crate::session_state::compute_viewport_layout(
                                    avail,
                                    fb_w,
                                    fb_h,
                                    &tab.screens,
                                    MonitorSelection::Single(monitor_index),
                                    ScalingMode::Fit,
                                    &mut surf.multi_pan,
                                );
                                ui.painter().image(
                                    tex_id,
                                    layout.image_rect,
                                    layout.uv_rect,
                                    egui::Color32::WHITE,
                                );
                            }
                        });
                }
            }
            if window_frame::has_custom_frame(role) && surf.window.fullscreen().is_none() {
                let button = window_frame::window_buttons(ctx, &palette, maximized, locale);
                frame_action = button.or(frame_action);
            }
            if let Some(direction) = resize_direction {
                ctx.set_cursor_icon(window_frame::resize_cursor(direction));
            }
        });

        // Schedule egui's own animations and tooltip delays without feeding redraw events
        // back into egui-winit (which would request another frame unconditionally).
        surf.repaint_at = full_output
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .and_then(|output| {
                Instant::now().checked_add(output.repaint_delay.max(ANIMATION_FRAME_INTERVAL))
            });
        surf.egui_state
            .handle_platform_output(&surf.window, full_output.platform_output);

        // Render egui pass to wgpu surface
        let tris = surf
            .egui_ctx
            .tessellate(full_output.shapes, full_output.pixels_per_point);
        for (id, deltas) in full_output.textures_delta.set.drain() {
            for delta in deltas {
                surf.egui_renderer
                    .update_texture(&gpu.device, &gpu.queue, id, &delta);
            }
        }

        let screen_desc = egui_wgpu::ScreenDescriptor {
            size_in_pixels: [surf.surface_config.width, surf.surface_config.height],
            pixels_per_point: full_output.pixels_per_point,
        };
        let mut encoder = gpu
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("rfb_egui_encoder"),
            });
        surf.egui_renderer.update_buffers(
            &gpu.device,
            &gpu.queue,
            &mut encoder,
            &tris,
            &screen_desc,
        );

        let view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());
        {
            let rpass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("rfb_egui_pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    depth_slice: None,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                        store: wgpu::StoreOp::Store,
                    },
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            let mut rpass = rpass.forget_lifetime();
            surf.egui_renderer.render(&mut rpass, &tris, &screen_desc);
        }
        gpu.queue.submit(Some(encoder.finish()));
        surf.window.pre_present_notify();
        gpu.queue.present(frame);
        if suboptimal {
            surf.surface.configure(&gpu.device, &surf.surface_config);
            surf.repaint_at = Some(Instant::now() + ANIMATION_FRAME_INTERVAL);
        }

        for id in full_output.textures_delta.free.drain() {
            surf.egui_renderer.free_texture(&id);
        }

        if let Some(action) = frame_action {
            window_frame::apply(&surf.window, action);
        }

        // Dispatch post-frame UI actions cleanly
        if let Some(attempt_id) = cancel_connect_attempt {
            self.cancel_connect_attempt(attempt_id);
        }
        if let Some(decision) = security_decision
            && let Some(pending) = self.pending_prompts.pop_front()
        {
            let _ = pending.reply.send(decision);
        }
        match auth_action {
            AuthDialogAction::Submit => {
                let replace_id = self
                    .auth_dialog_replace_session_id
                    .take()
                    .filter(|sid| self.sessions.iter().any(|s| s.id == *sid));
                if let (Some(auth), Some(mut opts)) =
                    (self.auth_dialog.take(), self.auth_dialog_opts.take())
                {
                    opts.username = auth.username;
                    opts.password = auth.password;
                    opts.remember_password = auth.remember_password;
                    opts.redirect_prefill_username = None;
                    opts.legacy_key_to_migrate = None;
                    opts.skip_credential_lookup = true;
                    self.start_connect(opts, replace_id, false);
                }
            }
            AuthDialogAction::Cancel => {
                self.auth_dialog = None;
                self.auth_dialog_opts = None;
                if let Some(sid) = self.auth_dialog_replace_session_id.take()
                    && let Some(tab) = self.sessions.iter_mut().find(|s| s.id == sid)
                    && tab.closed_reason.is_some()
                {
                    tab.status_note = Some(
                        t(
                            self.locale,
                            "Kimlik doğrulama iptal edildi.",
                            "Authentication cancelled.",
                        )
                        .to_owned(),
                    );
                }
            }
            AuthDialogAction::None => {}
        }
        match vault_unlock_action {
            VaultUnlockDialogAction::Unlock => {
                if self.vault_op_in_flight.is_none()
                    && let Some(ref mut dlg) = self.vault_unlock_dialog
                {
                    let pw =
                        std::mem::replace(&mut dlg.master_password, Zeroizing::new(String::new()));
                    dlg.error = None;
                    dlg.busy = true;
                    self.spawn_vault_unlock(pw, VaultOpKind::UnlockForModal);
                }
            }
            VaultUnlockDialogAction::ContinueWithout => {
                self.abandon_modal_unlock();
                self.vault_unlock_dialog = None;
                if let Some(pending) = self.pending_vault_action.take() {
                    match pending {
                        PendingVaultAction::Connect(PendingConnect {
                            mut opts,
                            replace_session_id,
                            is_redirect,
                        }) => {
                            opts.skip_credential_lookup = true;
                            self.start_connect(opts, replace_session_id, is_redirect);
                        }
                        PendingVaultAction::Save(save) => {
                            self.info_note = Some(format!(
                                "{} ({})",
                                t(
                                    self.locale,
                                    "Kasa kilitli kaldı; parola kaydedilmedi",
                                    "Vault stayed locked; password was not saved",
                                ),
                                save.target_display
                            ));
                        }
                    }
                }
                self.drain_next_vault_unlock_action();
            }
            VaultUnlockDialogAction::Cancel => {
                self.abandon_modal_unlock();
                self.vault_unlock_dialog = None;
                if let Some(pending) = self.pending_vault_action.take() {
                    match pending {
                        PendingVaultAction::Connect(PendingConnect {
                            opts,
                            replace_session_id,
                            ..
                        }) => {
                            self.address_book.query.clone_from(&opts.target);
                            let msg = format!(
                                "{}: {}",
                                t(
                                    self.locale,
                                    "Kasa kilidi açılmadığı için bağlantı iptal edildi",
                                    "Connection cancelled because the vault remained locked",
                                ),
                                opts.target
                            );
                            self.info_note = Some(msg.clone());
                            if let Some(sid) = replace_session_id
                                && let Some(tab) = self.sessions.iter_mut().find(|s| s.id == sid)
                            {
                                tab.status_note = Some(msg);
                            }
                        }
                        PendingVaultAction::Save(save) => {
                            self.info_note = Some(format!(
                                "{} ({})",
                                t(
                                    self.locale,
                                    "Kasa kilitli kaldı; parola kaydedilmedi",
                                    "Vault remained locked; password was not saved",
                                ),
                                save.target_display
                            ));
                        }
                    }
                }
                self.drain_next_vault_unlock_action();
            }
            VaultUnlockDialogAction::None => {}
        }
        self.handle_update_dialog_action(update_action);
        if let Some(sid) = close_tab_id {
            self.close_session(sid);
        }
        if ab_actions.open_settings
            && let Err(err) = self.open_settings_window(event_loop)
        {
            self.last_error = Some(format!(
                "{}: {err}",
                t(locale, "Ayarlar açılamadı", "Could not open settings")
            ));
            self.request_redraw_all();
        }
        if settings_actions.check_updates {
            self.update_in_settings = role == WindowRole::Settings;
            self.start_update_check(false);
        }
        self.apply_address_book_actions(ab_actions);
        self.apply_settings_actions(settings_actions);
        if close_settings {
            self.close_settings_window();
        }
        if let Some((sid, act)) = session_actions {
            self.apply_session_ui_actions(sid, window_id, act);
        }
        if self.active_tab != prev_active_tab {
            self.sync_clipboard_for_focused_session();
        }
        if frame_action == Some(FrameAction::Close) {
            self.close_window(event_loop, window_id);
        }
    }
}
