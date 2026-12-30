//! Opening and closing sessions: outgoing, reverse, redirected and repeated connections.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rfb_client::{
    ClipboardConfig, ConnectStage, QueueSender, SessionConfig, SessionHandle, SessionInput,
    SharedFramebuffer, SqliteTrustStore,
};
use rfb_config::{BookmarkEntry, VncConnectionFile, canonical_host_port, parse_vnc_file};
use rfb_core::{CloseReason, branding};
use rfb_crypto::{
    SecVerifier, SecurityPolicy, TrustDecision, VerificationCallback, VerificationPrompt,
};
use rfb_framebuffer::OutputPixelOrder;
use rfb_ipc::{parse_file_uri, parse_vnc_uri};
use rfb_transport::{ProxyConfig, ReverseListener, ReverseListenerConfig, parse_target};
use tokio::runtime::Handle as RuntimeHandle;
use tokio_util::sync::CancellationToken;
use winit::event_loop::EventLoopProxy;
use winit::window::WindowId;
use zeroize::{Zeroize, Zeroizing};

use super::passwords::{
    CredentialPrefillOutcome, PasswordToSave, PendingVaultAction,
    apply_credential_lookup_to_launch_options,
};
use super::storage::ALL_RECENTS;
use super::{CursorMode, MainTab, UserEvent, ViewerApp, WindowRole};
use crate::address_book::QUICK_PASSWORD_EDIT_ID;
use crate::annotation::AnnotationState;
use crate::audio::AudioEngine;
use crate::dialogs::clear_password_edit_state;
use crate::file_manager::FileManagerState;
use crate::i18n::t;
use crate::input::{KeyboardState, ScrollAccumulator};
use crate::launch::{ExternalOptions, LaunchOptions};
use crate::recorder::RecorderConfig;
use crate::session_state::{MonitorSelection, SessionTab, unix_now};

/// New connection handles transferred into an existing [`SessionTab`] upon reconnect/redirect.
pub(super) struct SessionReplacement {
    pub(super) info: rfb_client::SessionInfo,
    pub(super) framebuffer: Arc<SharedFramebuffer>,
    pub(super) input_tx: QueueSender<SessionInput>,
    pub(super) cancel: CancellationToken,
    pub(super) task: tokio::task::JoinHandle<CloseReason>,
    pub(super) session_pw: Option<Zeroizing<String>>,
}

/// Replaces all live connection fields on an existing [`SessionTab`] after a redirect or reconnect,
/// ensuring the prior connection is cancelled and stale metadata/passwords never survive.
pub(super) fn apply_replaced_session_fields(
    tab: &mut SessionTab,
    opts: &LaunchOptions,
    replacement: SessionReplacement,
) -> u64 {
    // Defensively cancel & abort any previous connection still bound to this tab.
    tab.cancel.cancel();
    if let Some(old_task) = tab.task.take() {
        old_task.abort();
    }
    tab.connection_gen = tab.connection_gen.wrapping_add(1);
    tab.target.clone_from(&opts.target);
    tab.username.clone_from(&opts.username);
    tab.encryption = opts.encryption;
    tab.proxy_setting.clone_from(&opts.proxy_setting);
    tab.shared = opts.shared;
    tab.view_only = opts.view_only;
    tab.encoding = opts.encoding;
    tab.quality_mode = opts.quality_mode;
    tab.scaling = opts.scaling;
    tab.info = replacement.info;
    tab.framebuffer = replacement.framebuffer;
    tab.input_tx = replacement.input_tx;
    tab.cancel = replacement.cancel;
    tab.task = Some(replacement.task);
    tab.screens.clear();
    tab.extended_desktop_supported = false;
    tab.monitor_selection = MonitorSelection::All;
    tab.button_mask = 0;
    tab.extended_button_mask = 0;
    tab.scroll.reset();
    let _ = tab.keyboard.release_all();
    tab.led_state = 0;
    tab.stats = None;
    tab.audio.reset();
    if let Some(rec) = tab.recorder.take() {
        let _ = rec.stop();
    }
    tab.closed_reason = None;
    tab.reconnect = None;
    tab.pending_redirect = None;
    tab.status_note = None;
    tab.session_password = replacement.session_pw;
    tab.connected_at = Instant::now();
    tab.started_unix = Some(unix_now());
    tab.last_input = Instant::now();
    tab.thumbnail_saved = false;
    tab.remote_cursor_pos = None;
    tab.server_cursor_pos = None;
    tab.remote_cursor_shape = None;
    tab.cursor_texture = None;
    tab.file_manager.reset_remote_session();
    tab.connection_gen
}

/// Maximum time a background handshake waits for the user to answer a security prompt.
const SECURITY_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Pending interactive TOFU / MITM / Unencrypted security dialog awaiting user choice.
pub(super) struct PendingSecurityPrompt {
    pub(super) attempt_id: u64,
    pub(super) prompt: VerificationPrompt,
    pub(super) reply: tokio::sync::oneshot::Sender<TrustDecision>,
    pub(super) deadline: Instant,
}

/// In-flight connection task metadata.
pub(super) struct ConnectingTask {
    pub(super) attempt_id: u64,
    pub(super) replace_session_id: Option<u64>,
    pub(super) target: String,
    pub(super) stage: ConnectStage,
    pub(super) cancel: CancellationToken,
}

/// Arguments of a connection that waits for the password store.
pub(super) struct PendingConnect {
    pub(super) opts: LaunchOptions,
    pub(super) replace_session_id: Option<u64>,
    pub(super) is_redirect: bool,
}

/// Bridges `rfb-crypto`'s synchronous [`VerificationCallback`] to the `egui` modal queue
/// with cancellation and timeout so worker threads never stay blocked indefinitely.
#[derive(Debug)]
pub(super) struct GuiVerificationCallback {
    pub(super) proxy: EventLoopProxy<UserEvent>,
    pub(super) rt_handle: RuntimeHandle,
    pub(super) attempt_id: u64,
    pub(super) cancel: CancellationToken,
    pub(super) timeout: Duration,
}

pub(super) fn wait_for_security_decision(
    rt_handle: &RuntimeHandle,
    rx: tokio::sync::oneshot::Receiver<TrustDecision>,
    cancel: CancellationToken,
    timeout: Duration,
) -> TrustDecision {
    let fut = async move {
        tokio::select! {
            biased;
            () = cancel.cancelled() => TrustDecision::Reject,
            res = rx => res.unwrap_or(TrustDecision::Reject),
            () = tokio::time::sleep(timeout) => TrustDecision::Reject,
        }
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::block_in_place(|| rt_handle.block_on(fut))
    } else {
        rt_handle.block_on(fut)
    }
}

impl VerificationCallback for GuiVerificationCallback {
    fn verify(&self, prompt: &VerificationPrompt) -> TrustDecision {
        if self.cancel.is_cancelled() {
            return TrustDecision::Reject;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let deadline = Instant::now() + self.timeout;
        if self
            .proxy
            .send_event(UserEvent::SecurityPrompt {
                attempt_id: self.attempt_id,
                prompt: prompt.clone(),
                reply: tx,
                deadline,
            })
            .is_err()
        {
            return TrustDecision::Reject;
        }
        wait_for_security_decision(&self.rt_handle, rx, self.cancel.clone(), self.timeout)
    }
}

impl ViewerApp {
    pub(super) fn connect_from_bookmark(&mut self, bm: &BookmarkEntry) {
        let opts = LaunchOptions::from_bookmark(bm, self.quick_form.proxy_setting.clone());
        self.start_connect(opts, None, false);
    }

    /// Takes over the options of a `vnc://` address or a `.vnc` file, and warns if it asked for no
    /// encryption.
    fn apply_external(
        &mut self,
        opts: &mut LaunchOptions,
        source: impl Into<ExternalOptions>,
        source_label: &str,
    ) {
        if opts.apply_external(source) {
            self.info_note = Some(format!(
                "{} ({source_label})",
                t(
                    self.locale,
                    "Uyarı: Harici profil/bağlantı şifrelemeyi kapatmak istedi (AlwaysOff); onaylı şifresiz geçişe (PreferOff) düşürüldü.",
                    "Warning: External profile/URI requested unencrypted mode (AlwaysOff); downgraded to PreferOff so confirmation is required.",
                )
            ));
        }
    }

    pub(super) fn handle_external_target(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        // 1. Check `rustvnc://` or `vnc://` URI
        if let Some(uri) = parse_vnc_uri(trimmed) {
            let mut opts = LaunchOptions::default();
            self.apply_external(&mut opts, uri, "URI");
            self.start_connect(opts, None, false);
            return;
        }
        // 2. Check `file://` URI (passed by Linux file managers via `%u`) or `.vnc` profile path
        let path = parse_file_uri(trimmed).unwrap_or_else(|| PathBuf::from(trimmed));
        let target = trimmed.to_owned();
        self.background_job(
            move || parse_vnc_file(&std::fs::read_to_string(path).ok()?).ok(),
            move |app, profile| app.connect_external_profile(target, profile),
        );
    }

    /// Connects to a `.vnc` profile, or to `target` as `host:port` if it is not a profile.
    fn connect_external_profile(&mut self, target: String, profile: Option<VncConnectionFile>) {
        let mut opts = LaunchOptions::default();
        if let Some(vnc) = profile {
            self.apply_external(&mut opts, vnc, ".vnc");
        } else {
            opts.target = target;
        }
        self.start_connect(opts, None, false);
    }

    fn alloc_connect_attempt_id(&mut self) -> u64 {
        let id = self.next_connect_attempt_id;
        self.next_connect_attempt_id = self.next_connect_attempt_id.wrapping_add(1).max(1);
        id
    }

    pub(super) fn is_attempt_active(&self, attempt_id: u64) -> bool {
        self.connecting.iter().any(|c| c.attempt_id == attempt_id)
            || self.reverse_connect_attempt_id == Some(attempt_id)
    }

    pub(super) fn take_active_attempt(&mut self, attempt_id: u64) -> bool {
        if let Some(pos) = self
            .connecting
            .iter()
            .position(|c| c.attempt_id == attempt_id)
        {
            self.connecting.remove(pos);
            return true;
        }
        if self.reverse_connect_attempt_id == Some(attempt_id) {
            self.reverse_connect_attempt_id = None;
            return true;
        }
        false
    }

    pub(super) fn dismiss_prompts_for_attempt(&mut self, attempt_id: u64) {
        let mut kept = VecDeque::with_capacity(self.pending_prompts.len());
        while let Some(pending) = self.pending_prompts.pop_front() {
            if pending.attempt_id == attempt_id {
                let _ = pending.reply.send(TrustDecision::Reject);
            } else {
                kept.push_back(pending);
            }
        }
        self.pending_prompts = kept;
    }

    pub(super) fn prune_expired_prompts(&mut self) -> bool {
        let now = Instant::now();
        let before = self.pending_prompts.len();
        let mut kept = VecDeque::with_capacity(before);
        while let Some(pending) = self.pending_prompts.pop_front() {
            if pending.reply.is_closed() || now >= pending.deadline {
                let _ = pending.reply.send(TrustDecision::Reject);
            } else {
                kept.push_back(pending);
            }
        }
        self.pending_prompts = kept;
        self.pending_prompts.len() != before
    }

    pub(super) fn cancel_connect_attempt(&mut self, attempt_id: u64) {
        if let Some(pos) = self
            .connecting
            .iter()
            .position(|c| c.attempt_id == attempt_id)
        {
            let conn = self.connecting.remove(pos);
            conn.cancel.cancel();
        }
        self.dismiss_prompts_for_attempt(attempt_id);
    }

    pub(super) fn start_connect(
        &mut self,
        mut opts: LaunchOptions,
        replace_session_id: Option<u64>,
        is_redirect: bool,
    ) {
        // Avoid launching two simultaneous reconnects for the exact same tab, while allowing
        // independent connections to proceed concurrently.
        if let Some(sid) = replace_session_id
            && self
                .connecting
                .iter()
                .any(|c| c.replace_session_id == Some(sid))
        {
            return;
        }
        // If user entered a `rustvnc://` URI directly into the Direct Connection bar, parse it.
        if let Some(uri) = parse_vnc_uri(&opts.target) {
            opts.target.clear();
            self.apply_external(&mut opts, uri, "URI");
        }

        let target = opts.target.trim().to_owned();
        if target.is_empty() {
            self.last_error = Some(
                t(
                    self.locale,
                    "Lütfen bir VNC sunucu adresi girin.",
                    "Please enter a VNC server address.",
                )
                .to_owned(),
            );
            return;
        }
        opts.target.clone_from(&target);

        let proxy_cfg = match ProxyConfig::parse_setting(&opts.proxy_setting) {
            Ok(p) => p,
            Err(err) => {
                self.last_error = Some(format!(
                    "{}: {err}",
                    t(self.locale, "Proxy hatası", "Proxy error")
                ));
                return;
            }
        };

        self.last_error = None;
        self.info_note = None;
        let attempt_id = self.alloc_connect_attempt_id();
        self.connecting.push(ConnectingTask {
            attempt_id,
            replace_session_id,
            target,
            stage: ConnectStage::ConnectingTcp,
            cancel: CancellationToken::new(),
        });
        self.request_redraw_all();

        if opts.password.is_empty()
            && !opts.skip_credential_lookup
            && let Ok(address) = parse_target(&opts.target, branding::DEFAULT_RFB_PORT)
        {
            let retry = PendingConnect {
                opts,
                replace_session_id,
                is_redirect,
            };
            self.dial_with_saved_password(attempt_id, address, proxy_cfg, retry);
        } else {
            self.dial(attempt_id, opts, proxy_cfg, replace_session_id);
        }
    }

    /// Looks up the saved password of `address` and dials. The password store may be slow or
    /// wait for the user, so this is a job.
    fn dial_with_saved_password(
        &self,
        attempt_id: u64,
        (host, port): (String, u16),
        proxy_cfg: ProxyConfig,
        mut request: PendingConnect,
    ) {
        let user = if request.is_redirect {
            request.opts.redirect_prefill_username.clone()
        } else {
            Some(request.opts.username.trim().to_owned()).filter(|u| !u.is_empty())
        };
        let bookmarks = self.bookmarks.clone();
        let shown_recents = self.recents.clone();
        self.password_job(
            move |credentials, store| {
                // Every known server; the address book shows only the latest ones.
                let recents = store.list_recents(ALL_RECENTS).unwrap_or(shown_recents);
                credentials.resolve_for_connect(
                    &host,
                    port,
                    user.as_deref(),
                    &bookmarks,
                    &recents,
                    store,
                )
            },
            move |app, lookup| {
                if !app.is_attempt_active(attempt_id) {
                    // Cancelled meanwhile.
                    return;
                }
                match apply_credential_lookup_to_launch_options(
                    &mut request.opts,
                    lookup,
                    request.is_redirect,
                    app.locale,
                ) {
                    CredentialPrefillOutcome::Proceed => {}
                    CredentialPrefillOutcome::ProceedWithWarning(warning) => {
                        app.last_error = Some(warning);
                    }
                    CredentialPrefillOutcome::NeedsVaultUnlock => {
                        app.take_active_attempt(attempt_id);
                        app.enqueue_vault_unlock_action(PendingVaultAction::Connect(request));
                        return;
                    }
                }
                app.dial(
                    attempt_id,
                    request.opts,
                    proxy_cfg,
                    request.replace_session_id,
                );
            },
        );
    }

    /// Shows the steps of the connection `attempt_id` in the connecting window.
    fn stage_reporter(&self, attempt_id: u64) -> Arc<dyn Fn(ConnectStage) + Send + Sync> {
        let proxy = self.proxy.clone();
        Arc::new(move |stage| {
            let _ = proxy.send_event(UserEvent::ConnectStageChanged { attempt_id, stage });
        })
    }

    /// Opens the connection of `attempt_id`, whose credentials are known.
    fn dial(
        &mut self,
        attempt_id: u64,
        opts: LaunchOptions,
        proxy_cfg: ProxyConfig,
        replace_session_id: Option<u64>,
    ) {
        let Some(cancel) = self
            .connecting
            .iter()
            .find(|c| c.attempt_id == attempt_id)
            .map(|c| c.cancel.clone())
        else {
            return;
        };
        let session_id = replace_session_id.unwrap_or_else(|| {
            let id = self.next_session_id;
            self.next_session_id += 1;
            id
        });
        let target = opts.target.clone();
        let cancel_bg = cancel.clone();

        let mut cfg = SessionConfig::new(target.clone());
        cfg.username = (!opts.username.trim().is_empty()).then(|| opts.username.trim().to_owned());
        cfg.password = (!opts.password.is_empty()).then(|| opts.password.clone());
        cfg.security_policy = SecurityPolicy::new(opts.encryption);
        cfg.verifier = SecVerifier::new(
            Arc::new(SqliteTrustStore::new(Arc::clone(&self.store))),
            Arc::new(GuiVerificationCallback {
                proxy: self.proxy.clone(),
                rt_handle: self.rt_handle.clone(),
                attempt_id,
                cancel,
                timeout: SECURITY_PROMPT_TIMEOUT,
            }),
        );
        cfg.proxy = proxy_cfg;
        cfg.shared = opts.shared;
        cfg.view_only = opts.view_only;
        cfg.encodings = opts.encoding.to_encoding_list();
        cfg.video_decoder = opts.encoding.video_decoder();
        cfg.quality_mode = opts.quality_mode;
        cfg.output_order = OutputPixelOrder::Rgba8;

        cfg.on_stage = Some(self.stage_reporter(attempt_id));

        let proxy = self.proxy.clone();
        let cancel_msg = t(
            self.locale,
            "Bağlantı kullanıcı tarafından iptal edildi",
            "Connection cancelled by user",
        )
        .to_owned();
        self.rt_handle.spawn(async move {
            let result = tokio::select! {
                () = cancel_bg.cancelled() => {
                    let _ = proxy.send_event(UserEvent::ConnectFailed {
                        attempt_id,
                        opts,
                        reason: CloseReason::Cancelled,
                        detail: cancel_msg,
                        replace_session_id,
                    });
                    return;
                }
                res = rfb_client::connect(cfg) => res,
            };

            match result {
                Ok(handle) => {
                    let _ = proxy.send_event(UserEvent::ConnectSucceeded {
                        attempt_id,
                        session_id,
                        opts,
                        handle,
                        replace_session_id,
                    });
                }
                Err(err) => {
                    let reason = err.close_reason();
                    let _ = proxy.send_event(UserEvent::ConnectFailed {
                        attempt_id,
                        opts,
                        reason,
                        detail: err.to_string(),
                        replace_session_id,
                    });
                }
            }
        });

        self.request_redraw_all();
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn toggle_reverse_listen(&mut self) {
        if let Some(cancel) = self.listening_cancel.take() {
            cancel.cancel();
            self.listening_addr = None;
            if let Some(attempt_id) = self.reverse_connect_attempt_id.take() {
                self.dismiss_prompts_for_attempt(attempt_id);
            }
            return;
        }
        let bind_addr = self.quick_form.listen_bind.trim().to_owned();
        if bind_addr.is_empty() {
            self.last_error = Some(
                t(
                    self.locale,
                    "Reverse VNC dinleme adresi boş olamaz",
                    "Reverse VNC bind address cannot be empty",
                )
                .to_owned(),
            );
            return;
        }

        let listener_attempt_id = self.alloc_connect_attempt_id();
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        self.listening_cancel = Some(cancel);
        self.reverse_connect_attempt_id = Some(listener_attempt_id);

        let proxy = self.proxy.clone();
        let bind_err_prefix = t(
            self.locale,
            "Reverse VNC dinleme başlatılamadı",
            "Reverse VNC bind failed",
        );
        let accept_err_prefix = t(
            self.locale,
            "Reverse VNC bağlantısı kabul edilemedi",
            "Reverse VNC accept failed",
        );

        self.rt_handle.spawn(async move {
            let listener = match ReverseListener::bind(ReverseListenerConfig {
                bind_addr: bind_addr.clone(),
                ..ReverseListenerConfig::default()
            })
            .await
            {
                Ok(l) => l,
                Err(err) => {
                    let _ = proxy.send_event(UserEvent::ReverseStopped {
                        attempt_id: listener_attempt_id,
                        accepted: false,
                        error: Some(format!("{bind_err_prefix} ({bind_addr}): {err}")),
                    });
                    return;
                }
            };
            let local_addr = listener.local_addr();
            let _ = proxy.send_event(UserEvent::ReverseListening(local_addr.to_string()));

            // Stay listening and accept multiple inbound Reverse VNC connections until stopped.
            loop {
                match listener.accept(&cancel_bg).await {
                    Ok(inbound) => {
                        if proxy
                            .send_event(UserEvent::ReverseAccepted {
                                listen_port: local_addr.port(),
                                inbound,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        if cancel_bg.is_cancelled() {
                            let _ = proxy.send_event(UserEvent::ReverseStopped {
                                attempt_id: listener_attempt_id,
                                accepted: false,
                                error: None,
                            });
                            break;
                        }
                        tracing::warn!(target: "ReverseVnc", %err, "{accept_err_prefix}; retrying");
                        tokio::select! {
                            () = cancel_bg.cancelled() => break,
                            () = tokio::time::sleep(Duration::from_millis(100)) => {}
                        }
                    }
                }
            }
        });
    }

    pub(super) fn handle_reverse_accepted(
        &mut self,
        listen_port: u16,
        inbound: rfb_transport::InboundConnection,
    ) {
        let attempt_id = self.alloc_connect_attempt_id();
        let session_id = self.next_session_id;
        self.next_session_id += 1;

        // Key TOFU identity by stable peer IP + listener port instead of the ephemeral client
        // source port so subsequent reverse connections from the same host do not look new.
        let stable_target = canonical_host_port(&inbound.peer_addr.ip().to_string(), listen_port);

        let mut opts = self.quick_form.clone();
        opts.target.clone_from(&stable_target);
        let cancel = CancellationToken::new();
        self.connecting.push(ConnectingTask {
            attempt_id,
            target: stable_target.clone(),
            stage: ConnectStage::HandshakeVersion,
            cancel: cancel.clone(),
            replace_session_id: None,
        });

        let mut cfg = SessionConfig::new(stable_target);
        cfg.username = (!opts.username.trim().is_empty()).then(|| opts.username.trim().to_owned());
        cfg.password = (!opts.password.is_empty()).then(|| opts.password.clone());
        cfg.security_policy = SecurityPolicy::new(opts.encryption);
        cfg.verifier = SecVerifier::new(
            Arc::new(SqliteTrustStore::new(Arc::clone(&self.store))),
            Arc::new(GuiVerificationCallback {
                proxy: self.proxy.clone(),
                rt_handle: self.rt_handle.clone(),
                attempt_id,
                cancel: cancel.clone(),
                timeout: SECURITY_PROMPT_TIMEOUT,
            }),
        );
        cfg.shared = opts.shared;
        cfg.view_only = opts.view_only;
        cfg.encodings = opts.encoding.to_encoding_list();
        cfg.video_decoder = opts.encoding.video_decoder();
        cfg.output_order = OutputPixelOrder::Rgba8;
        cfg.on_stage = Some(self.stage_reporter(attempt_id));

        let proxy = self.proxy.clone();
        self.rt_handle.spawn(async move {
            let res = tokio::select! {
                () = cancel.cancelled() => Err(rfb_core::RfbError::SecurityRejected {
                    reason: "Connection cancelled".to_owned(),
                }),
                r = rfb_client::connect_with_stream(inbound.stream, cfg) => r,
            };
            match res {
                Ok(handle) => {
                    let _ = proxy.send_event(UserEvent::ConnectSucceeded {
                        attempt_id,
                        session_id,
                        opts,
                        handle,
                        replace_session_id: None,
                    });
                }
                Err(err) => {
                    let _ = proxy.send_event(UserEvent::ConnectFailed {
                        attempt_id,
                        opts,
                        reason: err.close_reason(),
                        detail: err.to_string(),
                        replace_session_id: None,
                    });
                }
            }
        });
    }

    pub(super) fn start_mdns_scan(&mut self) {
        if self.mdns_scanning {
            return;
        }
        self.mdns_scanning = true;
        let proxy = self.proxy.clone();
        self.rt_handle.spawn(async move {
            let res = rfb_transport::discover_vnc_servers(Duration::from_secs(3))
                .await
                .map_err(|e| e.to_string());
            let _ = proxy.send_event(UserEvent::MdnsFinished(res));
        });
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn attach_session(
        &mut self,
        session_id: u64,
        opts: LaunchOptions,
        handle: SessionHandle,
        replace_session_id: Option<u64>,
    ) {
        let SessionHandle {
            info,
            framebuffer,
            input_tx,
            mut event_rx,
            cancel,
            task,
        } = handle;

        // Record recent connection & touch bookmark + optional credential save (ONLY after success).
        let canonical = parse_target(&opts.target, branding::DEFAULT_RFB_PORT)
            .map_or_else(|_| opts.target.clone(), |(h, p)| canonical_host_port(&h, p));
        let user_opt = (!opts.username.trim().is_empty()).then(|| opts.username.trim().to_owned());
        let address = parse_target(&opts.target, branding::DEFAULT_RFB_PORT).ok();
        let recent = (canonical.clone(), user_opt.clone(), address.clone());
        self.store_worker.run(move |store| {
            let (canonical, user, address) = recent;
            let _ = store.record_recent(&canonical, user.as_deref());
            if let Some((host, port)) = address {
                let _ = store.touch_bookmark_connected(&host, port);
            }
        });
        if let Some((host, port)) = address
            && opts.remember_password
            && !opts.password.is_empty()
            && self.credential_status.remember_passwords_allowed
        {
            self.save_password(PasswordToSave {
                host,
                port,
                username: user_opt,
                password: opts.password.clone(),
                legacy_key_to_migrate: opts.legacy_key_to_migrate.clone(),
                target_display: canonical,
                announce: false,
            });
        }
        // The search has done its job; the list is complete again on the next visit.
        self.address_book.query.clear();
        if opts.clear_quick_form_password_on_success {
            self.quick_form.password.zeroize();
            self.show_password = false;
            for surf in self.windows.values() {
                clear_password_edit_state(&surf.egui_ctx, egui::Id::unique(QUICK_PASSWORD_EDIT_ID));
            }
        }
        self.reload_store_lists();

        let session_pw = (!opts.password.is_empty()).then(|| opts.password.clone());

        // A reconnected/redirected server has not seen the current clipboard text yet.
        self.clipboard_worker
            .run(move |clipboard| clipboard.forget_session(session_id));
        let connection_gen = if let Some(existing_id) = replace_session_id
            && let Some(tab) = self.sessions.iter().find(|s| s.id == existing_id)
        {
            tab.connection_gen.wrapping_add(1)
        } else {
            1
        };

        // Forward the events of the session to the event loop.
        let proxy = self.proxy.clone();
        self.rt_handle.spawn(async move {
            while let Some(event) = event_rx.recv().await {
                if proxy
                    .send_event(UserEvent::Session {
                        session_id,
                        connection_gen,
                        event,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });

        if let Some(existing_id) = replace_session_id
            && let Some(tab) = self.sessions.iter_mut().find(|s| s.id == existing_id)
        {
            let ended = tab.take_history();
            let _ = apply_replaced_session_fields(
                tab,
                &opts,
                SessionReplacement {
                    info,
                    framebuffer,
                    input_tx,
                    cancel,
                    task,
                    session_pw,
                },
            );
            // Force every window displaying this session to upload the new framebuffer from scratch.
            for surf in self.windows.values_mut() {
                if let Some(fb_tex) = surf.fb_textures.get_mut(&existing_id) {
                    fb_tex.generation = 0;
                }
            }
            self.add_history(ended);
            self.sync_clipboard_for_focused_session();
            self.request_redraw_all();
            return;
        }

        let tab = SessionTab {
            id: session_id,
            connection_gen,
            target: opts.target,
            username: opts.username,
            encryption: opts.encryption,
            proxy_setting: opts.proxy_setting,
            shared: opts.shared,
            encoding: opts.encoding,
            info,
            framebuffer,
            input_tx,
            cancel,
            task: Some(task),
            screens: Vec::new(),
            monitor_selection: MonitorSelection::All,
            scaling: opts.scaling,
            pan: egui::Vec2::ZERO,
            bump_scroll_speed: 14.0,
            last_layout: None,
            chrome: egui::Vec2::ZERO,
            viewport_layer_id: None,
            toolbar_pinned: true,
            toolbar_revealed_until: Some(Instant::now() + Duration::from_secs(3)),
            f8_menu_open: false,
            keyboard_grab: false,
            fullscreen: false,
            info_panel_open: false,
            view_only: opts.view_only,
            button_mask: 0,
            extended_button_mask: 0,
            last_cursor_logical: None,
            cursor_mode: CursorMode::Remote,
            remote_cursor_pos: None,
            server_cursor_pos: None,
            remote_cursor_shape: None,
            cursor_texture: None,
            quality_mode: opts.quality_mode,
            clipboard_config: ClipboardConfig::default(),
            session_password: session_pw,
            extended_desktop_supported: false,
            auto_resize: false,
            pending_resize: None,
            led_state: 0,
            stats: None,
            bell_until: None,
            keyboard: KeyboardState::new(),
            scroll: ScrollAccumulator::default(),
            status_note: None,
            closed_reason: None,
            reconnect: None,
            chat_open: false,
            auto_launch_chat: true,
            chat_messages: Vec::new(),
            chat_draft: String::new(),
            chat_unread: 0,
            audio: AudioEngine::default(),
            file_manager: FileManagerState::default(),
            annotation: AnnotationState::default(),
            recorder: None,
            recorder_config: RecorderConfig::default(),
            pending_xvp_confirm: None,
            pending_redirect: None,
            thumbnail_saved: false,
            connected_at: Instant::now(),
            started_unix: Some(unix_now()),
            last_input: Instant::now(),
            detached_window: None,
        };

        self.sessions.push(tab);
        self.active_tab = MainTab::Session(session_id);
        self.sync_clipboard_for_focused_session();
        self.request_redraw_all();
    }

    pub(super) fn close_session(&mut self, session_id: u64) {
        self.clipboard_worker
            .run(move |clipboard| clipboard.forget_session(session_id));
        let cancel_attempts: Vec<u64> = self
            .connecting
            .iter()
            .filter(|c| c.replace_session_id == Some(session_id))
            .map(|c| c.attempt_id)
            .collect();
        for attempt_id in cancel_attempts {
            self.cancel_connect_attempt(attempt_id);
        }
        if let Some(idx) = self.sessions.iter().position(|s| s.id == session_id) {
            let mut s = self.sessions.remove(idx);
            if let Some(rec) = s.recorder.take() {
                let _ = rec.stop();
            }
            s.release_input();
            let _ = s.input_tx.send(SessionInput::Disconnect);
            s.cancel.cancel();
            self.add_history(s.take_history());

            // Close any detached or MultiSurface OS windows owned by this session
            let to_remove: Vec<WindowId> = self
                .windows
                .iter()
                .filter_map(|(&wid, surf)| match surf.role {
                    WindowRole::DetachedSession { session_id: sid }
                    | WindowRole::MultiSurfaceMonitor {
                        session_id: sid, ..
                    } if sid == session_id => Some(wid),
                    _ => None,
                })
                .collect();
            for wid in to_remove {
                self.remove_window(wid);
            }
            // Free framebuffer texture in main window
            if let Some(main_id) = self.main_window_id
                && let Some(main) = self.windows.get_mut(&main_id)
                && let Some(old) = main.fb_textures.remove(&session_id)
            {
                main.egui_renderer.free_texture(&old.id);
            }
        }
        if self.active_tab == MainTab::Session(session_id) {
            self.active_tab = self
                .sessions
                .iter()
                .find(|s| s.detached_window.is_none())
                .map_or(MainTab::AddressBook, |s| MainTab::Session(s.id));
            self.sync_clipboard_for_focused_session();
        }
        self.request_redraw_all();
    }
}
