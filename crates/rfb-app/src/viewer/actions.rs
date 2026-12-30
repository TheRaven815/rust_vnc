//! What the user asked for on a page, in a session or in the settings.

use std::time::Instant;

use rfb_client::SessionInput;
use rfb_config::AppStore;
use rfb_core::{CloseReason, branding};
use winit::window::{Fullscreen, WindowId};
use zeroize::{Zeroize, Zeroizing};

use super::passwords::{PasswordToSave, format_vault_error};
use super::storage::{export_vnc_profile, load_thumbnails};
use super::windows::settings_window_title;
use super::{ViewerApp, send_apply};
use crate::address_book::AddressBookActions;
use crate::dialogs::{UpdateDialogState, clear_password_edit_state};
use crate::i18n::t;
use crate::inbound_ui::PASSWORD_EDIT_ID;
use crate::launch::LaunchOptions;
use crate::session_state::PendingRedirect;
use crate::session_ui::SessionUiActions;
use crate::settings_ui::{KnownServerRemoval, SettingsActions};
use crate::updater::open_release_url;

impl ViewerApp {
    #[allow(clippy::too_many_lines)]
    pub(super) fn apply_session_ui_actions(
        &mut self,
        session_id: u64,
        window_id: WindowId,
        actions: SessionUiActions,
    ) {
        if actions.disconnect {
            self.close_session(session_id);
            return;
        }
        if actions.toggle_detach {
            let is_detached = self
                .sessions
                .iter()
                .find(|s| s.id == session_id)
                .is_some_and(|s| s.detached_window.is_some());
            if is_detached {
                self.pending_reattach_requests.push((session_id, window_id));
            } else {
                self.pending_detach_requests.push(session_id);
            }
        }
        if actions.open_multi_surface {
            self.pending_multi_surface_requests.push(session_id);
        }

        let mut clipboard_policy_changed = false;
        let mut reconnect_opts: Option<(LaunchOptions, bool)> = None;
        let mut ended = None;
        if let Some(s) = self.sessions.iter_mut().find(|s| s.id == session_id) {
            if actions.reconnect_now
                && let Some(ref recon) = s.reconnect
            {
                reconnect_opts = Some((
                    LaunchOptions {
                        scaling: s.scaling,
                        ..recon.options.clone()
                    },
                    false,
                ));
            }
            if actions.cancel_reconnect {
                s.reconnect = None;
            }
            if actions.toggle_fullscreen {
                s.fullscreen = !s.fullscreen;
                // Auto-grab keyboard shortcuts in fullscreen, release in windowed mode
                s.keyboard_grab = s.fullscreen;
                if let Some(surf) = self.windows.get(&window_id) {
                    let fs = s.fullscreen.then_some(Fullscreen::Borderless(None));
                    surf.window.set_fullscreen(fs);
                }
            }
            if actions.toggle_keyboard_grab {
                s.keyboard_grab = !s.keyboard_grab;
            }
            if actions.refresh {
                let _ = s.input_tx.send(SessionInput::RequestFullRefresh);
            }
            if let Some(q) = actions.quality_mode_changed {
                let _ = s.input_tx.send(SessionInput::SetQualityMode(q));
            }
            if let Some(vo) = actions.view_only_changed {
                // The session ignores releases once it is view-only.
                s.release_input();
                let _ = s.input_tx.send(SessionInput::SetViewOnly(vo));
                clipboard_policy_changed = true;
            }
            if let Some(cfg) = actions.clipboard_config_changed {
                let _ = s.input_tx.send(SessionInput::SetClipboardConfig(cfg));
                clipboard_policy_changed = true;
            }
            if actions.type_clipboard {
                let proxy = self.proxy.clone();
                let connection_gen = s.connection_gen;
                self.clipboard_worker.run(move |clipboard| {
                    let Some(text) = clipboard.read_text().map(Zeroizing::new) else {
                        return;
                    };
                    send_apply(&proxy, move |app| {
                        // Not into another server that took over the tab meanwhile.
                        if let Some(s) = app
                            .sessions
                            .iter()
                            .find(|s| s.id == session_id && s.connection_gen == connection_gen)
                        {
                            let _ = s.input_tx.send(SessionInput::TypeText(text));
                        }
                    });
                });
            }
            if actions.type_password
                && let Some(pw) = s.session_password.clone()
            {
                let _ = s.input_tx.send(SessionInput::TypeText(pw));
            }
            if actions.fit_remote_resolution
                && let Some(surf) = self.windows.get(&window_id)
            {
                let (w, h) =
                    s.viewport_pixels(surf.window.inner_size(), surf.window.scale_factor());
                let _ = s.input_tx.send(SessionInput::RequestDesktopSize {
                    width: w,
                    height: h,
                });
            }
            if let Some(combo) = actions.send_special_keys {
                s.last_input = Instant::now();
                for (down, keysym) in combo.key_sequence() {
                    let _ = s.input_tx.send(SessionInput::KeyEvent { down, keysym });
                }
            }
            if self
                .connecting
                .iter()
                .any(|c| c.replace_session_id == Some(session_id))
                && let Some((host, port)) = actions.accept_redirect.clone()
            {
                // This session already has a replacement connection in flight.
                s.pending_redirect = Some(PendingRedirect {
                    host,
                    port,
                    x509_subject: String::new(),
                });
            } else if let Some((host, port)) = actions.accept_redirect {
                let redirect_opts = LaunchOptions::for_redirect(s, &host, port);
                // Immediately close the old session and wipe its password/reconnect state so it
                // cannot stay running behind the tab, trigger auto-reconnect to the old host, or
                // let "Type password keystrokes" type the old password into the new server.
                let _ = s.input_tx.send(SessionInput::Disconnect);
                s.cancel.cancel();
                if let Some(old_task) = s.task.take() {
                    old_task.abort();
                }
                s.connection_gen = s.connection_gen.wrapping_add(1);
                s.session_password = None;
                s.reconnect = None;
                s.pending_redirect = None;
                s.closed_reason = Some(CloseReason::UserDisconnect);
                ended = s.take_history();
                s.status_note = Some(format!(
                    "{}: {}",
                    t(self.locale, "Yönlendiriliyor", "Redirecting to"),
                    redirect_opts.target
                ));
                reconnect_opts = Some((redirect_opts, true));
            }
            if let Some(code) = actions.send_xvp {
                let _ = s.input_tx.send(SessionInput::SendXvp(code));
            }
            if let Some(enabled) = actions.set_audio_enabled {
                let _ = s.input_tx.send(SessionInput::SetAudio {
                    enabled,
                    channels: s.audio.channels,
                    frequency: s.audio.frequency,
                });
            }
            for extra in actions.extra_inputs {
                let _ = s.input_tx.send(extra);
            }
        }

        self.add_history(ended);
        if clipboard_policy_changed {
            self.sync_clipboard_for_focused_session();
        }
        if let Some((opts, is_redirect)) = reconnect_opts {
            self.start_connect(opts, Some(session_id), is_redirect);
        }
    }

    fn save_inbound_settings(&self) {
        self.store_job(self.inbound_server.save_settings(), |app, saved| {
            if let Err(err) = saved {
                app.inbound_server.last_error = Some(err);
            }
        });
    }

    pub(super) fn start_inbound_server(&mut self) {
        self.inbound_server.start(&self.rt_handle, self.locale);
        // Starting may have replaced the entered password by its hash.
        self.save_inbound_settings();
        if self.inbound_server.password.is_empty() {
            for surf in self.windows.values() {
                clear_password_edit_state(&surf.egui_ctx, egui::Id::unique(PASSWORD_EDIT_ID));
            }
        }
    }

    pub(super) fn stop_inbound_server(&mut self) {
        self.inbound_server.stop(&self.rt_handle);
        let ended = self.inbound_server.take_finished();
        self.add_history(ended);
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn apply_address_book_actions(&mut self, actions: AddressBookActions) {
        if actions.dismiss_error {
            self.last_error = None;
        }
        if actions.dismiss_note {
            self.info_note = None;
        }
        if actions.scan_mdns {
            self.start_mdns_scan();
        }
        if actions.toggle_listen {
            self.toggle_reverse_listen();
        }
        if actions.open_update_modal {
            self.update_in_settings = false;
            if let (Some(_), Some(staged)) = (&self.available_update, self.staged_update.clone()) {
                self.update_dialog = Some(UpdateDialogState::ReadyToInstall { staged });
            } else if let Some(update) = self.available_update.clone() {
                self.update_dialog = Some(UpdateDialogState::Available(Box::new(update)));
            } else {
                self.start_update_check(false);
            }
        }
        if actions.inbound.save_settings {
            self.save_inbound_settings();
        }
        if actions.inbound.start_server {
            self.start_inbound_server();
        }
        if actions.inbound.stop_server {
            self.stop_inbound_server();
        }
        if actions.inbound.connect_to_viewer {
            self.inbound_server.connect_to_viewer();
        }
        if actions.inbound.apply_privacy {
            self.inbound_server.apply_live_privacy();
        }
        if let Some((bm, maybe_pw)) = actions.save_bookmark {
            self.store_job(
                move |store| {
                    let saved = store.upsert_bookmark(&bm);
                    (bm, saved)
                },
                |app, (bm, saved)| {
                    if let Err(err) = saved {
                        app.last_error = Some(err.to_string());
                        return;
                    }
                    app.reload_store_lists();
                    if let Some(password) = maybe_pw {
                        app.save_password(PasswordToSave {
                            target_display: bm.target_string(),
                            host: bm.host,
                            port: bm.port,
                            username: bm.username,
                            password,
                            legacy_key_to_migrate: None,
                            announce: false,
                        });
                    }
                },
            );
        }
        if let Some(id) = actions.toggle_favorite
            && let Some(mut bm) = self.bookmarks.iter().find(|b| b.id == id).cloned()
        {
            bm.favorite = !bm.favorite;
            self.store_worker.run(move |store| {
                let _ = store.upsert_bookmark(&bm);
            });
            self.reload_store_lists();
        }
        if let Some((id, forget_pw)) = actions.delete_bookmark {
            if forget_pw && let Some(bm) = self.bookmarks.iter().find(|b| b.id == id).cloned() {
                let bookmarks = self.bookmarks.clone();
                self.password_job(
                    move |credentials, store| {
                        credentials.delete_for_bookmark(&bm, &bookmarks, store)
                    },
                    |app, forgotten| match forgotten {
                        Ok(()) => app.delete_bookmark(id),
                        // Keep the bookmark: without it the user could not reach the password
                        // any more.
                        Err(err) => {
                            app.last_error = Some(format!(
                                "{}: {}",
                                t(
                                    app.locale,
                                    "Kayıtlı parola silinemedi, kayıt yerinde bırakıldı",
                                    "Could not delete the saved password, so the entry was kept"
                                ),
                                format_vault_error(app.locale, &err)
                            ));
                        }
                    },
                );
            } else {
                self.delete_bookmark(id);
            }
        }
        if let Some(bm) = actions.export_vnc_file {
            let locale = self.locale;
            self.export_in_background(move || export_vnc_profile(&bm, locale));
        }
        if let Some(bm) = actions.connect_bookmark {
            self.connect_from_bookmark(&bm);
        } else if let Some((target, user)) = actions.connect_target {
            let mut opts = self.quick_form.clone();
            opts.target = target;
            opts.username = user.unwrap_or_default();
            opts.password.zeroize();
            opts.remember_password = false;
            opts.clear_quick_form_password_on_success = false;
            self.start_connect(opts, None, false);
        } else if actions.connect_direct {
            let mut opts = self.quick_form.clone();
            opts.clear_quick_form_password_on_success = true;
            self.start_connect(opts, None, false);
        }
    }

    pub(super) fn apply_settings_actions(&mut self, actions: SettingsActions) {
        if let Some(new_loc) = actions.set_locale {
            self.locale = new_loc;
            self.persist_setting("locale", new_loc.code());
            if let Some(id) = self.settings_window_id
                && let Some(surf) = self.windows.get(&id)
            {
                surf.window.set_title(&settings_window_title(new_loc));
            }
            self.request_redraw_all();
        }
        if let Some(new_theme) = actions.set_theme {
            self.theme_pref = new_theme;
            let theme_val = self.theme_pref.as_storage_str();
            self.persist_setting("theme", theme_val);
            self.apply_theme_to_all_windows();
        }
        if let Some(enabled) = actions.set_startup_update_check {
            self.startup_update_check = enabled;
            self.persist_setting(
                "startup_update_check",
                if enabled { "true" } else { "false" },
            );
        }
        if let Some(enabled) = actions.set_save_thumbnails {
            self.save_thumbnails = enabled;
            self.persist_setting("save_thumbnails", if enabled { "true" } else { "false" });
        }
        if let Some(enabled) = actions.set_keep_history {
            self.keep_history = enabled;
            self.persist_setting("keep_history", if enabled { "true" } else { "false" });
        }
        if actions.clear_history {
            self.store_job(AppStore::clear_history, |app, cleared| {
                if let Err(err) = cleared {
                    app.last_error = Some(err.to_string());
                }
            });
            self.reload_history();
        }
        if actions.connection_defaults_changed {
            self.persist_connection_defaults();
            self.request_redraw_all();
        }
        if let Some(enabled) = actions.set_association {
            self.set_association(enabled);
        }
        if actions.export_diagnostics_zip {
            self.export_diagnostics_bundle();
        }
        if actions.clear_thumbnails {
            self.store_job(
                |store| (store.clear_all_thumbnails(), load_thumbnails(store)),
                |app, (cleared, thumbnails)| {
                    app.show_thumbnails(thumbnails);
                    match cleared {
                        Ok(()) => {
                            app.info_note = Some(
                                t(
                                    app.locale,
                                    "Kayıtlı önizlemeler silindi.",
                                    "Saved previews deleted.",
                                )
                                .to_owned(),
                            );
                        }
                        Err(err) => app.last_error = Some(err.to_string()),
                    }
                },
            );
        }
        if let Some(removal) = actions.remove_known_server {
            self.store_worker.run(move |store| {
                let _ = match removal {
                    KnownServerRemoval::Identity { host_port, kind } => {
                        store.delete_tofu_identity(&host_port, &kind)
                    }
                    KnownServerRemoval::UnencryptedApproval { host_port } => {
                        store.delete_unencrypted_approval(&host_port)
                    }
                    KnownServerRemoval::EncryptedHistory { host_port } => {
                        store.delete_encrypted_host(&host_port)
                    }
                };
            });
            self.reload_known_servers();
            self.request_redraw_all();
        }
        if let Some(vault_action) = actions.vault_action {
            self.apply_vault_settings_action(vault_action);
        }
        if actions.open_github
            && let Err(err) =
                open_release_url(&format!("https://github.com/{}", branding::GITHUB_REPO))
        {
            self.last_error = Some(err);
        }
    }
}
