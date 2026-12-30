//! Events of the window system and of background tasks, and the work that is due from time to time.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rfb_client::{SessionEvent, SessionInput};
use rfb_config::decode_rgba_png;
use rfb_core::{CloseReason, TextChatPayload, branding};
use rfb_crypto::TrustDecision;
use rfb_transport::parse_target;
use winit::application::ApplicationHandler;
use winit::dpi::{LogicalSize, PhysicalPosition};
use winit::event::{ElementState, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow};
use winit::keyboard::{Key, NamedKey as WinitNamedKey};
use winit::window::WindowId;
use zeroize::Zeroizing;

use super::connection::PendingSecurityPrompt;
use super::storage::{load_thumbnails, save_thumbnail};
use super::surface::{APP_ICON_PNG, WindowSurface, viewer_window_attributes};
use super::{ANIMATION_FRAME_INTERVAL, MainTab, UserEvent, ViewerApp, WindowRole};
use crate::dialogs::{AuthDialogState, UpdateDialogState};
use crate::i18n::t;
use crate::launch::LaunchOptions;
use crate::session_state::{ChatMessage, PendingRedirect, ReconnectState, current_hms_string};
use crate::tray::{AppTray, TrayAction};
use crate::updater::UpdateCheckResult;

impl ApplicationHandler<UserEvent> for ViewerApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.main_window_id.is_some() {
            return;
        }

        let mut attrs = viewer_window_attributes()
            .with_title(format!(
                "{} v{}",
                branding::APP_DISPLAY_NAME,
                branding::APP_VERSION
            ))
            .with_inner_size(LogicalSize::new(1180.0, 740.0));
        // Restore saved window placement from SQLite
        if let Ok(Some(pl)) = self.store.load_window_placement("main") {
            attrs = attrs
                .with_inner_size(LogicalSize::new(f64::from(pl.width), f64::from(pl.height)))
                .with_position(PhysicalPosition::new(pl.x, pl.y))
                .with_maximized(pl.maximized);
            self.normal_placement = Some(pl);
        }

        match event_loop.create_window(attrs) {
            Ok(win) => {
                let win = Arc::new(win);
                self.system_theme = win.theme();
                win.set_theme(self.theme_pref.winit_theme());
                let wid = win.id();
                let dark = self.is_dark();
                match WindowSurface::new(
                    event_loop,
                    &self.rt_handle,
                    &mut self.gpu_shared,
                    win,
                    WindowRole::Main,
                    dark,
                ) {
                    Ok(surf) => {
                        surf.window.request_redraw();
                        if surf.window.has_focus() {
                            self.focused_window = Some(wid);
                        }
                        self.windows.insert(wid, surf);
                        self.main_window_id = Some(wid);
                        self.store_job(load_thumbnails, Self::show_thumbnails);
                    }
                    Err(err) => {
                        tracing::error!(target: "Viewer", %err, "Failed to initialize GPU surface");
                        event_loop.exit();
                        return;
                    }
                }
            }
            Err(err) => {
                tracing::error!(target: "Viewer", %err, "Failed to create main window");
                event_loop.exit();
                return;
            }
        }

        if self.tray.is_none()
            && let Ok((w, h, rgba)) = decode_rgba_png(APP_ICON_PNG)
        {
            self.tray = AppTray::try_new(rgba, w, h, self.locale);
        }

        if self.auto_connect_pending {
            self.auto_connect_pending = false;
            let mut opts = self.quick_form.clone();
            opts.clear_quick_form_password_on_success = true;
            self.start_connect(opts, None, false);
        } else if self.auto_listen_pending {
            self.auto_listen_pending = false;
            self.toggle_reverse_listen();
        }

        if !self.startup_update_check_done {
            self.startup_update_check_done = true;
            if self.startup_update_check {
                self.start_update_check(true);
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn user_event(&mut self, _event_loop: &ActiveEventLoop, event: UserEvent) {
        match event {
            UserEvent::Apply(apply) => apply(self),
            UserEvent::ConnectStageChanged { attempt_id, stage } => {
                if let Some(conn) = self
                    .connecting
                    .iter_mut()
                    .find(|c| c.attempt_id == attempt_id)
                {
                    conn.stage = stage;
                }
            }
            UserEvent::ConnectSucceeded {
                attempt_id,
                session_id,
                opts,
                handle,
                replace_session_id,
            } => {
                self.dismiss_prompts_for_attempt(attempt_id);
                if !self.take_active_attempt(attempt_id) {
                    // Late success from a cancelled attempt: close cleanly without touching
                    // any newer active connection.
                    handle.cancel.cancel();
                    let _ = handle.input_tx.send(SessionInput::Disconnect);
                    handle.task.abort();
                    return;
                }
                self.attach_session(session_id, opts, handle, replace_session_id);
            }
            UserEvent::ConnectFailed {
                attempt_id,
                opts,
                reason,
                detail,
                replace_session_id,
            } => {
                self.dismiss_prompts_for_attempt(attempt_id);
                if !self.take_active_attempt(attempt_id) {
                    // Late failure from a cancelled attempt: ignore completely so newer
                    // attempts and their modals are never disturbed.
                    return;
                }
                if reason == CloseReason::AuthFailed {
                    if let Some(sid) = replace_session_id
                        && let Some(tab) = self.sessions.iter_mut().find(|s| s.id == sid)
                    {
                        tab.reconnect = None;
                    }
                    let prefill_user = if opts.username.is_empty() {
                        opts.redirect_prefill_username.clone().unwrap_or_default()
                    } else {
                        opts.username.clone()
                    };
                    // Open interactive Credentials modal so user can enter/correct credentials
                    self.auth_dialog = Some(AuthDialogState {
                        target: opts.target.clone(),
                        username: prefill_user,
                        password: Zeroizing::new(String::new()),
                        show_password: false,
                        remember_password: opts.remember_password
                            && self.credential_status.remember_passwords_allowed,
                        hint: Some(detail),
                    });
                    self.auth_dialog_opts = Some(opts);
                    self.auth_dialog_replace_session_id = replace_session_id;
                } else if let Some(sid) = replace_session_id {
                    if let Some(tab) = self
                        .sessions
                        .iter_mut()
                        .find(|s| s.id == sid && s.closed_reason.is_some())
                    {
                        tab.status_note = Some(format!("{reason}: {detail}"));
                    }
                } else if reason != CloseReason::Cancelled {
                    self.last_error = Some(format!("{reason}: {detail}"));
                }
            }
            UserEvent::SecurityPrompt {
                attempt_id,
                prompt,
                reply,
                deadline,
            } => {
                if self.is_attempt_active(attempt_id) && Instant::now() < deadline {
                    self.pending_prompts.push_back(PendingSecurityPrompt {
                        attempt_id,
                        prompt,
                        reply,
                        deadline,
                    });
                } else {
                    let _ = reply.send(TrustDecision::Reject);
                }
            }
            UserEvent::VaultOpFinished {
                generation,
                kind,
                result,
            } => {
                if generation != self.vault_op_generation {
                    // Stale result from a cancelled dialog, wiped vault, or switched backend: drop.
                    return;
                }
                self.commit_vault_op(generation, kind, result);
            }
            UserEvent::ReverseListening(addr) => {
                self.listening_addr = Some(addr);
            }
            UserEvent::ReverseAccepted {
                listen_port,
                inbound,
            } => {
                self.handle_reverse_accepted(listen_port, inbound);
            }
            UserEvent::ReverseStopped {
                attempt_id,
                accepted,
                error,
            } => {
                self.listening_addr = None;
                self.listening_cancel = None;
                if !accepted && self.reverse_connect_attempt_id == Some(attempt_id) {
                    self.reverse_connect_attempt_id = None;
                    self.dismiss_prompts_for_attempt(attempt_id);
                }
                if let Some(e) = error {
                    self.last_error = Some(e);
                }
            }
            UserEvent::MdnsFinished(res) => {
                self.mdns_scanning = false;
                match res {
                    Ok(servers) => {
                        self.discovered = servers;
                    }
                    Err(e) => {
                        self.last_error = Some(e);
                    }
                }
            }
            UserEvent::UpdateCheckFinished { silent, result } => {
                self.update_checking = false;
                match result {
                    Ok(UpdateCheckResult::UpdateAvailable(update)) => {
                        self.available_update = Some((*update).clone());
                        if !silent
                            || matches!(self.update_dialog, Some(UpdateDialogState::Checking))
                        {
                            self.update_dialog = Some(UpdateDialogState::Available(update));
                        }
                    }
                    Ok(UpdateCheckResult::UpToDate {
                        current_version,
                        latest_version,
                        release_url,
                    }) => {
                        self.available_update = None;
                        if !silent
                            || matches!(self.update_dialog, Some(UpdateDialogState::Checking))
                        {
                            self.update_dialog = Some(UpdateDialogState::UpToDate {
                                current_version,
                                latest_version,
                                release_url,
                            });
                        }
                    }
                    Err(err) => {
                        tracing::debug!(target: "Updater", %err, "Update check failed");
                        if !silent
                            || matches!(self.update_dialog, Some(UpdateDialogState::Checking))
                        {
                            self.update_dialog = Some(UpdateDialogState::Error {
                                message: err,
                                release_url: branding::GITHUB_RELEASES_URL.to_owned(),
                            });
                        }
                    }
                }
            }
            UserEvent::UpdateDownloadProgress { downloaded, total } => {
                if let Some(UpdateDialogState::Downloading {
                    downloaded: cur,
                    total: tot,
                    ..
                }) = self.update_dialog.as_mut()
                {
                    *cur = downloaded;
                    if total.is_some() {
                        *tot = total;
                    }
                }
            }
            UserEvent::UpdateDownloadFinished(res) => match res {
                Ok(staged) => {
                    self.staged_update = Some(staged.clone());
                    // Do not reopen the update modal if the user dismissed it while downloading.
                    if self.update_dialog.is_some() {
                        self.update_dialog = self
                            .available_update
                            .is_some()
                            .then_some(UpdateDialogState::ReadyToInstall { staged });
                    } else {
                        self.info_note = Some(
                            t(
                                self.locale,
                                "Güncelleme indirildi ve doğrulandı; kurmak için güncelleme düğmesine tıklayın.",
                                "Update downloaded and verified; click Update when ready to install.",
                            )
                            .to_owned(),
                        );
                    }
                }
                Err(err) => {
                    if self.update_dialog.is_some() {
                        self.update_dialog = Some(UpdateDialogState::Error {
                            message: err,
                            release_url: self.available_update.as_ref().map_or_else(
                                || branding::GITHUB_RELEASES_URL.to_owned(),
                                |u| u.html_url.clone(),
                            ),
                        });
                    } else {
                        self.last_error = Some(err);
                    }
                }
            },
            UserEvent::SystemKey(key) => {
                self.handle_system_key(&key);
                return;
            }
            UserEvent::ExternalTarget(target) => {
                if let Some(main_id) = self.main_window_id
                    && let Some(main) = self.windows.get(&main_id)
                {
                    main.window.focus_window();
                }
                self.handle_external_target(&target);
            }
            UserEvent::Session {
                session_id,
                connection_gen,
                event: SessionEvent::FrameUpdated { .. },
            } => {
                if !self
                    .sessions
                    .iter()
                    .any(|s| s.id == session_id && s.connection_gen == connection_gen)
                {
                    return;
                }
                for surf in self.windows.values() {
                    let shows_session = match surf.role {
                        WindowRole::Settings => false,
                        WindowRole::Main => self.active_tab == MainTab::Session(session_id),
                        WindowRole::DetachedSession { session_id: id }
                        | WindowRole::MultiSurfaceMonitor { session_id: id, .. } => {
                            id == session_id
                        }
                    };
                    if shows_session {
                        surf.window.request_redraw();
                    }
                }
                return;
            }
            UserEvent::Session {
                session_id,
                connection_gen,
                event,
            } => {
                if let Some(s) = self
                    .sessions
                    .iter_mut()
                    .find(|s| s.id == session_id && s.connection_gen == connection_gen)
                {
                    match event {
                        SessionEvent::CursorShapeUpdated(shape) => {
                            // A hidden cursor can have dimensions but no visible pixels.
                            s.remote_cursor_shape = (!shape.is_empty()
                                && shape
                                    .rgba_premultiplied
                                    .as_chunks::<4>()
                                    .0
                                    .iter()
                                    .any(|pixel| pixel[3] != 0))
                            .then_some(shape);
                            s.cursor_texture = None;
                        }
                        SessionEvent::CursorPositionUpdated { x, y } => {
                            s.server_cursor_pos = Some((x, y));
                        }
                        SessionEvent::DesktopNameChanged(new_name) => {
                            s.info.desktop_name = new_name;
                            if let Some(wid) = s.detached_window
                                && let Some(surf) = self.windows.get(&wid)
                            {
                                surf.window.set_title(&format!(
                                    "{} — {}",
                                    s.display_title(),
                                    branding::APP_DISPLAY_NAME
                                ));
                            }
                        }
                        SessionEvent::DesktopResized { width, height } => {
                            s.info.width = width;
                            s.info.height = height;
                        }
                        SessionEvent::ExtendedDesktopResized {
                            width,
                            height,
                            reason,
                            status,
                            screens,
                        } => {
                            s.extended_desktop_supported = true;
                            if width > 0 && height > 0 {
                                s.info.width = width;
                                s.info.height = height;
                            }
                            if !screens.is_empty() {
                                s.screens = screens;
                            }
                            if reason == 1 && status != 0 {
                                let detail = match status {
                                    1 => t(
                                        self.locale,
                                        "Çözünürlük değişikliği sunucu tarafından yasaklandı.",
                                        "Resolution change was prohibited by the server.",
                                    ),
                                    2 => t(
                                        self.locale,
                                        "Sunucu çözünürlük değişikliği için yeterli kaynağa sahip değil.",
                                        "Server is out of resources to change desktop size.",
                                    ),
                                    3 => t(
                                        self.locale,
                                        "Sunucu istenen ekran düzenini geçersiz saydı.",
                                        "Server rejected the requested screen layout as invalid.",
                                    ),
                                    _ => t(
                                        self.locale,
                                        "Sunucu çözünürlük değişikliğini reddetti.",
                                        "Server rejected the desktop resize request.",
                                    ),
                                };
                                s.status_note = Some(format!("{detail} (status {status})"));
                            }
                        }
                        SessionEvent::LedStateChanged(bits) => {
                            s.led_state = bits;
                        }
                        SessionEvent::StatsUpdated(stats) => {
                            s.extended_desktop_supported |= stats.extended_desktop_size;
                            if stats.file_transfer_supported {
                                s.file_manager.remote_supported = true;
                            }
                            s.led_state = stats.led_state;
                            s.stats = Some(stats);
                        }
                        SessionEvent::Bell => {
                            s.bell_until = Some(Instant::now() + Duration::from_secs(3));
                        }
                        SessionEvent::ClipboardText(text) => {
                            self.clipboard_worker
                                .run(move |clipboard| clipboard.apply_remote_text(&text));
                        }
                        SessionEvent::XvpStatus(code) => {
                            s.status_note = Some(format!(
                                "{}: {code:?}",
                                t(self.locale, "XVP durumu", "XVP status")
                            ));
                        }
                        SessionEvent::AudioState { active } => {
                            s.audio.enabled = active;
                        }
                        SessionEvent::AudioData {
                            sample_format,
                            channels,
                            frequency,
                            pcm,
                        } => {
                            s.audio.push_pcm(sample_format, channels, frequency, &pcm);
                        }
                        SessionEvent::ChatReceived(payload) => {
                            if let TextChatPayload::Text(text) = payload {
                                s.chat_messages.push(ChatMessage {
                                    from_local: false,
                                    text,
                                    timestamp: current_hms_string(),
                                });
                                if !s.chat_open {
                                    if s.auto_launch_chat {
                                        s.chat_open = true;
                                    } else {
                                        s.chat_unread += 1;
                                    }
                                }
                            }
                        }
                        SessionEvent::FileTransferReceived {
                            op,
                            param,
                            size,
                            payload,
                        } => {
                            if op != rfb_core::FileTransferOp::FileTransferAccess {
                                s.file_manager.remote_supported = true;
                            }
                            s.file_manager.on_server_packet(op, param, size, &payload);
                            if let Some(refresh) = s.file_manager.take_pending_refresh() {
                                let _ = s.input_tx.send(refresh);
                            }
                        }
                        SessionEvent::Closed { reason, detail } => {
                            s.closed_reason = Some(reason);
                            s.status_note = detail;
                            s.file_manager.fail_unfinished(t(
                                self.locale,
                                "Bağlantı kapandı",
                                "The connection was closed",
                            ));
                            // Restore immediately even if the next GPU frame is skipped.
                            for surf in self.windows.values_mut() {
                                let shows_session = match surf.role {
                                    WindowRole::Main => {
                                        self.active_tab == MainTab::Session(session_id)
                                    }
                                    WindowRole::DetachedSession { session_id: id } => {
                                        id == session_id
                                    }
                                    WindowRole::Settings
                                    | WindowRole::MultiSurfaceMonitor { .. } => false,
                                };
                                if shows_session {
                                    surf.egui_state.handle_platform_output(
                                        &surf.window,
                                        egui::PlatformOutput::default(),
                                    );
                                }
                            }
                            if matches!(
                                reason,
                                CloseReason::NetworkError | CloseReason::RemoteDisconnect
                            ) {
                                let delay = ReconnectState::backoff_secs(1);
                                s.reconnect = Some(ReconnectState {
                                    attempt: 1,
                                    next_attempt_at: Instant::now() + Duration::from_secs(delay),
                                    delay_secs: delay,
                                    options: LaunchOptions::from_session(s),
                                });
                            }
                        }
                        SessionEvent::ServerRedirect {
                            host,
                            port,
                            x509_subject,
                        } => {
                            s.pending_redirect = Some(PendingRedirect {
                                host,
                                port,
                                x509_subject,
                            });
                        }
                        SessionEvent::FrameUpdated { .. }
                        | SessionEvent::Connected(_)
                        | SessionEvent::ServerCutText(_) => {}
                    }
                }
            }
        }
        self.request_redraw_all();
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if self.pending_exit_for_update {
            self.shutdown_all();
            event_loop.exit();
            return;
        }
        self.poll_periodic_tasks();
        if self.inbound_server.poll() {
            self.request_redraw_all();
        }
        if let Some(ref mut tray) = self.tray {
            tray.update_status(
                self.inbound_server.is_running(),
                self.inbound_server.active_viewer_count(),
                self.sessions.len(),
                self.locale,
            );
            if let Some(action) = tray.poll_action() {
                match action {
                    TrayAction::ShowWindow => {
                        if let Some(main_id) = self.main_window_id
                            && let Some(surf) = self.windows.get(&main_id)
                        {
                            surf.window.set_minimized(false);
                            surf.window.focus_window();
                            surf.window.request_redraw();
                        }
                    }
                    TrayAction::ToggleInboundServer => {
                        if self.inbound_server.is_running() || self.inbound_server.is_starting() {
                            self.inbound_server.stop(&self.rt_handle);
                        } else {
                            self.inbound_server.start(&self.rt_handle);
                        }
                        self.request_redraw_all();
                    }
                    TrayAction::Quit => {
                        self.shutdown_all();
                        event_loop.exit();
                        return;
                    }
                }
            }
        }
        self.process_pending_window_ops(event_loop);
        self.sync_keyboard_focus();

        let animating = !self.connecting.is_empty()
            || self.mdns_scanning
            || self.update_checking
            || self.vault_op_in_flight.is_some()
            || matches!(
                self.update_dialog,
                Some(UpdateDialogState::Checking | UpdateDialogState::Downloading { .. })
            )
            || self.inbound_server.pending_approval_count() > 0
            || self.sessions.iter().any(|s| {
                s.reconnect.is_some()
                    || s.recorder.is_some()
                    || s.bell_flash_active()
                    || s.annotation.is_active()
                    || s.file_manager.has_active_uploads()
                    || s.file_manager.is_waiting_for_disk()
                    || (s.fullscreen && s.toolbar_revealed_until.is_some())
            });
        let now = Instant::now();
        let mut wake_at = (!self.sessions.is_empty()
            || self.inbound_server.is_running()
            || self.inbound_server.is_starting()
            || self.tray.is_some()
            || self.placement_dirty_at.is_some())
        .then(|| now + Duration::from_millis(200));
        if let Some(deadline) = self.credential_status.auto_lock_deadline {
            wake_at = Some(wake_at.map_or(deadline, |other| other.min(deadline)));
        }
        if let Some(deadline) = self.pending_prompts.iter().map(|p| p.deadline).min() {
            wake_at = Some(wake_at.map_or(deadline, |other| other.min(deadline)));
        }
        if animating {
            if now >= self.next_animation_frame_at {
                self.next_animation_frame_at = now + ANIMATION_FRAME_INTERVAL;
                self.request_redraw_all();
            }
            wake_at = Some(self.next_animation_frame_at);
        }
        for surf in self.windows.values_mut() {
            if let Some(deadline) = surf.repaint_at {
                if now >= deadline {
                    surf.repaint_at = None;
                    surf.window.request_redraw();
                } else {
                    wake_at = Some(wake_at.map_or(deadline, |other| other.min(deadline)));
                }
            }
        }
        event_loop.set_control_flow(wake_at.map_or(ControlFlow::Wait, ControlFlow::WaitUntil));
    }

    #[allow(clippy::too_many_lines)]
    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        window_id: WindowId,
        event: WindowEvent,
    ) {
        // Moving a native window leaves its content intact. Passing either event to
        // egui-winit would turn every move (and every redraw) into another redraw request.
        match event {
            WindowEvent::Moved(_) => {
                if Some(window_id) == self.main_window_id {
                    self.placement_dirty_at = Some(Instant::now());
                }
                return;
            }
            WindowEvent::RedrawRequested => {
                self.render_window(event_loop, window_id);
                return;
            }
            WindowEvent::Occluded(false) => {
                if let Some(surf) = self.windows.get(&window_id) {
                    surf.window.request_redraw();
                }
            }
            _ => {}
        }

        // Track OS theme changes dynamically
        if let WindowEvent::ThemeChanged(theme) = event {
            self.system_theme = Some(theme);
            self.apply_theme_to_all_windows();
            return;
        }

        // Handle OS Drag-and-Drop files directly into File Manager
        if let WindowEvent::DroppedFile(path) = &event {
            if let Some((sid, _)) = self.session_id_for_window(window_id) {
                if let Some(s) = self.sessions.iter_mut().find(|s| s.id == sid) {
                    if s.file_manager.remote_supported {
                        s.file_manager.open = true;
                        s.file_manager.refresh_local();
                        if let Err(err) = s.file_manager.enqueue_upload(path) {
                            s.file_manager.status_message = Some(err);
                        }
                    } else {
                        s.status_note = Some(
                            t(
                                self.locale,
                                "Bağlı VNC sunucusu dosya transferini desteklemiyor.",
                                "Connected VNC server does not support file transfer.",
                            )
                            .to_owned(),
                        );
                    }
                }
            } else if Some(window_id) == self.main_window_id
                && path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("vnc"))
            {
                self.handle_external_target(&path.display().to_string());
            }
            self.request_redraw_all();
            return;
        }

        if let WindowEvent::KeyboardInput {
            event: key_event,
            is_synthetic,
            ..
        } = &event
            && key_event.logical_key == Key::Named(WinitNamedKey::Tab)
        {
            // Winit repeats keys held while the window gains focus, e.g. Tab after Alt+Tab.
            if *is_synthetic && key_event.state == ElementState::Pressed {
                return;
            }
            if self.tab_bypasses_egui(window_id) {
                self.handle_keyboard_event(window_id, key_event);
                return;
            }
        }

        if let Some(surf) = self.windows.get_mut(&window_id) {
            match &event {
                WindowEvent::CursorMoved { position, .. } => {
                    let pos = position.to_logical::<f32>(surf.window.scale_factor());
                    surf.pointer = Some(egui::pos2(pos.x, pos.y));
                }
                WindowEvent::CursorLeft { .. } => surf.pointer = None,
                WindowEvent::MouseInput {
                    state: ElementState::Pressed,
                    button: winit::event::MouseButton::Left,
                    ..
                } => {
                    if let Some(direction) = surf.resize_direction() {
                        let _ = surf.window.drag_resize_window(direction);
                        return;
                    }
                }
                _ => {}
            }
        }

        // Feed event to window's `egui_winit::State`
        let egui_consumed = if let Some(surf) = self.windows.get_mut(&window_id) {
            if let WindowEvent::ModifiersChanged(m) = event {
                surf.modifiers = m;
            }
            let resp = surf.egui_state.on_window_event(&surf.window, &event);
            if resp.repaint {
                surf.window.request_redraw();
            }
            resp.consumed
        } else {
            return;
        };

        match event {
            WindowEvent::CloseRequested => self.close_window(event_loop, window_id),
            WindowEvent::Resized(phys) => {
                if Some(window_id) == self.main_window_id {
                    self.placement_dirty_at = Some(Instant::now());
                }
                if let Some((sid, None)) = self.session_id_for_window(window_id)
                    && let Some(s) = self.sessions.iter_mut().find(|s| s.id == sid)
                    && s.auto_resize
                    && s.extended_desktop_supported
                {
                    let scale = self
                        .windows
                        .get(&window_id)
                        .map_or(1.0, |surf| surf.window.scale_factor());
                    let (w, h) = s.viewport_pixels(phys, scale);
                    s.pending_resize = Some((w, h, Instant::now() + Duration::from_millis(250)));
                }
            }
            WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                // Per-Monitor HiDPI handling
                if let Some(surf) = self.windows.get_mut(&window_id) {
                    #[allow(clippy::cast_possible_truncation)]
                    surf.egui_ctx.set_pixels_per_point(scale_factor as f32);
                    surf.window.request_redraw();
                }
            }
            WindowEvent::CursorLeft { .. } => {
                if let Some(surf) = self.windows.get_mut(&window_id) {
                    // Restore the OS cursor before it enters another window. Processing
                    // platform output also clears egui-winit's cursor cache on leave.
                    surf.egui_state
                        .handle_platform_output(&surf.window, egui::PlatformOutput::default());
                    surf.window.set_cursor_visible(true);
                }
            }
            WindowEvent::Focused(false) => {
                if self.focused_window == Some(window_id) {
                    self.focused_window = None;
                }
                if let Some(surf) = self.windows.get_mut(&window_id) {
                    surf.egui_state
                        .handle_platform_output(&surf.window, egui::PlatformOutput::default());
                }
            }
            WindowEvent::Focused(true) => {
                self.focused_window = Some(window_id);
                self.sync_clipboard_for_focused_session();
            }
            WindowEvent::CursorMoved { .. }
            | WindowEvent::MouseInput { .. }
            | WindowEvent::MouseWheel { .. } => {
                self.forward_pointer_event(window_id, &event);
                if let Some(surf) = self.windows.get(&window_id) {
                    surf.window.request_redraw();
                }
            }
            WindowEvent::KeyboardInput {
                event: key_event, ..
            } if !egui_consumed => {
                self.handle_keyboard_event(window_id, &key_event);
            }
            _ => {}
        }
    }
}

impl ViewerApp {
    #[allow(clippy::too_many_lines)]
    fn poll_periodic_tasks(&mut self) {
        let now = Instant::now();

        // 0. Debounced window placement persistence (prevents synchronous SQLite disk writes
        //    on every WM_MOVE / WM_SIZE tick during title-bar dragging or resizing)
        if let Some(dirty_at) = self.placement_dirty_at
            && now.saturating_duration_since(dirty_at) >= Duration::from_millis(500)
        {
            self.placement_dirty_at = None;
            self.save_main_window_placement();
        }

        // 0. Idle auto-lock for Master Password vault (wipes key & entries while idle)
        if self
            .credential_status
            .auto_lock_deadline
            .is_some_and(|at| now >= at)
        {
            self.credential_status.auto_lock_deadline = None;
            self.password_job(
                |credentials, _| credentials.tick_auto_lock(),
                |app, locked| {
                    if locked {
                        app.vault_notice = Some(
                            t(
                                app.locale,
                                "Ana Parola Kasası boşta kalma süresi dolduğu için otomatik kilitlendi.",
                                "Master Password Vault auto-locked due to inactivity.",
                            )
                            .to_owned(),
                        );
                    }
                },
            );
        }

        if self.prune_expired_prompts() {
            self.request_redraw_all();
        }

        // 1. OS Clipboard sync for the single currently focused session
        if now.saturating_duration_since(self.last_clipboard_poll) >= Duration::from_millis(400) {
            self.last_clipboard_poll = now;
            if !self.clipboard_poll_running.swap(true, Ordering::Relaxed) {
                self.sync_clipboard_for_focused_session();
                let running = Arc::clone(&self.clipboard_poll_running);
                self.clipboard_worker
                    .run(move |_| running.store(false, Ordering::Relaxed));
            }
        }

        // 2. Debounced auto-resize + auto-thumbnail capture + auto-reconnect countdown
        let mut trigger_reconnects: Vec<(u64, LaunchOptions)> = Vec::new();
        let mut thumbnail_sources = Vec::new();
        let mut local_files_changed = false;

        for s in &mut self.sessions {
            // Debounced SetDesktopSize
            if let Some((w, h, due)) = s.pending_resize
                && now >= due
            {
                s.pending_resize = None;
                if s.extended_desktop_supported && s.auto_resize {
                    let _ = s.input_tx.send(SessionInput::RequestDesktopSize {
                        width: w,
                        height: h,
                    });
                }
            }

            // Capture desktop thumbnail into SQLite ~1.5s after connecting (if enabled)
            if self.save_thumbnails
                && !s.thumbnail_saved
                && s.closed_reason.is_none()
                && s.connected_at.elapsed() >= Duration::from_millis(1500)
                && let (1.., 1.., _) = s.framebuffer.dimensions_and_generation()
            {
                s.thumbnail_saved = true;
                if let Ok(address) = parse_target(&s.target, branding::DEFAULT_RFB_PORT) {
                    thumbnail_sources.push((Arc::clone(&s.framebuffer), address));
                }
            }

            // Detect early recording stop (I/O error or 3.8 GiB RIFF/AVI cap) and inform user.
            if let Some(reason) = s
                .recorder
                .as_ref()
                .and_then(crate::recorder::ScreenRecorder::poll_finished_reason)
            {
                if let Some(rec) = s.recorder.take() {
                    let _ = rec.stop();
                }
                s.status_note = Some(reason);
            }

            local_files_changed |= s.file_manager.poll_disk();
            s.file_manager.pump_uploads(&s.input_tx);

            // Check auto-reconnect backoff deadline
            if let Some(ref mut recon) = s.reconnect
                && now >= recon.next_attempt_at
                && !self
                    .connecting
                    .iter()
                    .any(|c| c.replace_session_id == Some(s.id))
            {
                let opts = LaunchOptions {
                    scaling: s.scaling,
                    ..recon.options.clone()
                };
                recon.attempt = recon.attempt.saturating_add(1);
                recon.delay_secs = ReconnectState::backoff_secs(recon.attempt);
                recon.next_attempt_at = now + Duration::from_secs(recon.delay_secs);
                trigger_reconnects.push((s.id, opts));
            }
        }

        for (screen, (host, port)) in thumbnail_sources {
            self.store_job(
                move |store| {
                    save_thumbnail(store, &screen, &host, port);
                    load_thumbnails(store)
                },
                Self::show_thumbnails,
            );
        }
        if local_files_changed {
            self.request_redraw_all();
        }

        for (sid, opts) in trigger_reconnects {
            self.start_connect(opts, Some(sid), false);
        }
    }
}
