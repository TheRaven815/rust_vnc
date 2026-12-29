//! Integrated Inbound VNC Server ("Bu Cihaz / This Device") management panel,
//! interactive `AllowConnection` approval modal, Privacy Mode controls (including custom
//! `.jpg`/`.jpeg` curtain path) (`rfb-app` <-> `rfb-server`).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rfb_config::AppStore;
use rfb_server::{
    ApprovalDecision, AuthConfig, ChannelApprover, ConnectionApprover, PendingApproval,
    PrivacyConfig, RfbServer, Role, ServerConfig, ServerError, ServerEvent, ServerHandle,
    StaticApprover,
};
use serde::{Deserialize, Serialize};
use tokio::runtime::Handle as RuntimeHandle;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::dialogs::{paint_hairline, show_compact_modal};
use crate::i18n::{Locale, t};
use crate::theme::{
    AppPalette, badge_pill, danger_button, paint_status_dot, pill_toggle, primary_button,
    secondary_button,
};

/// Active viewer metadata displayed in the "This Device" status panel.
#[derive(Debug, Clone)]
pub struct ConnectedViewerEntry {
    /// Server-assigned connection ID.
    pub connection_id: u64,
    /// Remote peer IP/port.
    pub peer: String,
    /// Authenticated username (if any).
    pub username: Option<String>,
    /// Assigned RBAC role.
    pub role: Role,
    /// Negotiated security mechanism.
    pub security_detail: String,
}

struct Startup {
    result: oneshot::Receiver<Result<ServerHandle, ServerError>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Startup {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Interactive state for the in-process Inbound VNC Server embedded in `rfb-app`.
#[allow(clippy::struct_excessive_bools)]
pub struct InboundServerState {
    /// Bind address (e.g. `"0.0.0.0:5900"` or `"127.0.0.1:5900"`).
    pub bind_addr: String,
    /// Advertised remote desktop name.
    pub desktop_name: String,
    /// Maximum concurrent viewers (`ConcurrentSessions` cap).
    pub max_viewers: usize,
    /// Shared VNC / RA256 / `VeNCrypt` password (zeroized on drop; redacted in `Debug`).
    pub password: Zeroizing<String>,
    /// Toggle password visibility in the settings form.
    pub show_password: bool,
    /// Enable `VeNCrypt (19)` TLS 1.3 transport.
    pub enable_vencrypt_tls: bool,
    /// Enable `RA256 (129)` RSA-2048 + AES-256-EAX transport.
    pub enable_ra256: bool,
    /// Allow legacy unencrypted `VncAuth (2)` fallback.
    pub allow_vnc_auth: bool,
    /// Prompt the local user (`AllowConnection` modal) for every incoming viewer.
    pub require_approval: bool,
    /// Default RBAC role assigned to viewers.
    pub default_role: Role,
    /// Blank physical monitors while a viewer is connected (`Privacy Mode`).
    pub blank_screen: bool,
    /// Lock local keyboard/mouse while a viewer is connected (`Ctrl+Alt+Del` always unlocks).
    pub lock_local_input: bool,
    /// Optional path to a custom `.jpg` / `.jpeg` privacy curtain image.
    pub curtain_jpeg_path: String,
    /// Running server handle, if active.
    handle: Option<ServerHandle>,
    startup: Option<Startup>,
    /// Approval prompt receiver when `require_approval` is enabled.
    approval_rx: Option<mpsc::Receiver<PendingApproval>>,
    /// Queue of pending interactive `AllowConnection` requests.
    pub pending_approvals: VecDeque<PendingApproval>,
    /// Currently connected remote viewers.
    pub connected_viewers: Vec<ConnectedViewerEntry>,
    /// Recent lifecycle log lines (newest first).
    pub event_log: VecDeque<String>,
    /// Last startup or configuration error.
    pub last_error: Option<String>,
}

impl std::fmt::Debug for InboundServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundServerState")
            .field("bind_addr", &self.bind_addr)
            .field("running", &self.handle.is_some())
            .field("connected_viewers", &self.connected_viewers.len())
            .field("pending_approvals", &self.pending_approvals.len())
            .finish_non_exhaustive()
    }
}

impl Default for InboundServerState {
    fn default() -> Self {
        let host = rfb_ipc::logging::current_hostname();
        Self {
            bind_addr: "0.0.0.0:5900".to_owned(),
            desktop_name: format!("{host} (RustVNC)"),
            max_viewers: 4,
            password: Zeroizing::new(String::new()),
            show_password: false,
            enable_vencrypt_tls: true,
            enable_ra256: true,
            allow_vnc_auth: false,
            require_approval: true,
            default_role: Role::Admin,
            blank_screen: false,
            lock_local_input: false,
            curtain_jpeg_path: String::new(),
            handle: None,
            startup: None,
            approval_rx: None,
            pending_approvals: VecDeque::new(),
            connected_viewers: Vec::new(),
            event_log: VecDeque::with_capacity(32),
            last_error: None,
        }
    }
}

/// Key in SQLite `app_settings` storing non-secret inbound VNC server preferences.
const INBOUND_SETTINGS_KEY: &str = "inbound_server_config";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
struct PersistedInboundConfig {
    bind_addr: String,
    desktop_name: String,
    max_viewers: usize,
    enable_vencrypt_tls: bool,
    enable_ra256: bool,
    allow_vnc_auth: bool,
    require_approval: bool,
    default_role: Role,
    blank_screen: bool,
    lock_local_input: bool,
    curtain_jpeg_path: String,
}

impl InboundServerState {
    /// Restores persisted non-secret inbound server settings from `store`, falling back to
    /// defaults if none have been saved yet.
    #[must_use]
    pub fn load_from_store(store: &AppStore) -> Self {
        let mut state = Self::default();
        let Ok(Some(raw)) = store.get_setting(INBOUND_SETTINGS_KEY) else {
            return state;
        };
        if let Ok(cfg) = serde_json::from_str::<PersistedInboundConfig>(&raw) {
            state.bind_addr = cfg.bind_addr;
            state.desktop_name = cfg.desktop_name;
            state.max_viewers = cfg.max_viewers.clamp(1, 32);
            state.enable_vencrypt_tls = cfg.enable_vencrypt_tls;
            state.enable_ra256 = cfg.enable_ra256;
            state.allow_vnc_auth = cfg.allow_vnc_auth;
            state.require_approval = cfg.require_approval;
            state.default_role = cfg.default_role;
            state.blank_screen = cfg.blank_screen;
            state.lock_local_input = cfg.lock_local_input;
            state.curtain_jpeg_path = cfg.curtain_jpeg_path;
        }
        state
    }

    /// Returns a job that saves the current non-secret inbound server settings (passwords are
    /// never persisted in plaintext).
    pub fn save_settings(&self) -> impl FnOnce(&AppStore) -> Result<(), String> + Send + use<> {
        let cfg = PersistedInboundConfig {
            bind_addr: self.bind_addr.clone(),
            desktop_name: self.desktop_name.clone(),
            max_viewers: self.max_viewers.clamp(1, 32),
            enable_vencrypt_tls: self.enable_vencrypt_tls,
            enable_ra256: self.enable_ra256,
            allow_vnc_auth: self.allow_vnc_auth,
            require_approval: self.require_approval,
            default_role: self.default_role,
            blank_screen: self.blank_screen,
            lock_local_input: self.lock_local_input,
            curtain_jpeg_path: self.curtain_jpeg_path.clone(),
        };
        move |store| {
            let json = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
            store
                .set_setting(INBOUND_SETTINGS_KEY, &json)
                .map_err(|e| e.to_string())
        }
    }

    /// Removes any pending `AllowConnection` approval requests whose 45-second channel has
    /// timed out and closed on the server side.
    pub fn prune_expired_approvals(&mut self) -> bool {
        let mut removed = Vec::new();
        self.pending_approvals.retain(|p| {
            if p.respond.is_closed() {
                removed.push(p.request.peer_display.clone());
                false
            } else {
                true
            }
        });
        let changed = !removed.is_empty();
        for peer in removed {
            self.push_log(format!("Approval request from {peer} timed out"));
        }
        changed
    }

    /// Returns `true` when the embedded inbound VNC server is actively listening.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.handle.is_some()
    }

    pub const fn is_starting(&self) -> bool {
        self.startup.is_some()
    }

    /// Returns the number of currently connected remote viewers.
    #[must_use]
    pub fn active_viewer_count(&self) -> usize {
        self.handle
            .as_ref()
            .map_or(0, |h| h.active_viewers.load(Ordering::Relaxed))
    }

    /// Returns the number of incoming connections awaiting local user approval.
    #[must_use]
    pub fn pending_approval_count(&self) -> usize {
        self.pending_approvals.len()
    }

    /// Returns the bound local TCP address string when running.
    #[must_use]
    pub fn bound_address(&self) -> Option<String> {
        self.handle.as_ref().map(|h| h.local_addr.to_string())
    }

    /// Returns the server's TLS certificate SHA-256 fingerprint when running.
    #[must_use]
    pub fn tls_fingerprint(&self) -> Option<&str> {
        self.handle.as_ref().map(|h| h.tls_cert_sha256.as_str())
    }

    /// Starts the embedded `rfb-server` instance on `rt_handle`.
    pub fn start(&mut self, rt_handle: &RuntimeHandle) {
        if self.is_running() || self.is_starting() {
            return;
        }
        self.last_error = None;

        // Preserve leading/trailing whitespace in passwords verbatim; only an empty password
        // selects unauthenticated local testing mode.
        let allow_none = self.password.is_empty();

        let curtain_jpeg = {
            let p = self.curtain_jpeg_path.trim();
            if p.is_empty() {
                None
            } else {
                let path = PathBuf::from(p);
                if let Err(err) = rfb_server::privacy::load_privacy_jpeg_file_rgba(&path) {
                    self.last_error = Some(err);
                    return;
                }
                Some(path)
            }
        };

        let cfg = ServerConfig {
            bind_addr: self.bind_addr.trim().to_owned(),
            desktop_name: self.desktop_name.trim().to_owned(),
            max_viewers: self.max_viewers.clamp(1, 32),
            disconnect_others_on_non_shared: true,
            capture_interval: Duration::from_millis(25),
            auth: AuthConfig {
                enable_vencrypt_tls: self.enable_vencrypt_tls,
                enable_ra256: self.enable_ra256 && !allow_none,
                enable_ra2: false,
                allow_x509_vnc: !allow_none,
                allow_unencrypted_vnc_auth: self.allow_vnc_auth && !allow_none,
                allow_none,
                vnc_password: (!allow_none).then(|| self.password.clone()),
                default_role: self.default_role,
                users: Vec::new(),
                tls_subject_alt_names: vec![
                    "localhost".to_owned(),
                    "127.0.0.1".to_owned(),
                    rfb_ipc::logging::current_hostname(),
                ],
            },
            privacy: PrivacyConfig {
                blank_screen: self.blank_screen,
                lock_local_input: self.lock_local_input,
                curtain_jpeg_path: curtain_jpeg,
                apply_os_hooks: true,
                ..PrivacyConfig::default()
            },
            rsa_bits: 2048,
            identity_path: rfb_server::default_identity_path(),
            ..ServerConfig::default()
        };

        if cfg.auth.has_des_truncated_password() {
            self.push_log(
                "Warning: password exceeds 8 bytes; X509Vnc/VncAuth only use the first 8 bytes"
                    .to_owned(),
            );
        }

        let (approver, approval_rx): (
            Arc<dyn ConnectionApprover>,
            Option<mpsc::Receiver<PendingApproval>>,
        ) = if self.require_approval {
            let (ch, rx) = ChannelApprover::new(Duration::from_secs(45), ApprovalDecision::Deny);
            (ch, Some(rx))
        } else {
            (Arc::new(StaticApprover::allow()), None)
        };

        // A portal grant can take minutes. Keep the UI and its Cancel button responsive.
        let (tx, result) = oneshot::channel();
        let task = rt_handle.spawn(async move {
            let _ = tx.send(RfbServer::start_with_approver(cfg, approver).await);
        });
        self.approval_rx = approval_rx;
        self.startup = Some(Startup { result, task });
    }

    fn poll_startup(&mut self) -> bool {
        let Some(startup) = self.startup.as_mut() else {
            return false;
        };
        let result = match startup.result.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => return false,
            Err(oneshot::error::TryRecvError::Closed) => {
                Err(ServerError::Capture("startup cancelled".into()))
            }
            Ok(value) => value,
        };
        self.startup = None;
        match result {
            Ok(handle) => {
                let addr = handle.local_addr;
                self.push_log(format!("Inbound VNC server started on {addr}"));
                self.handle = Some(handle);
                self.connected_viewers.clear();
                self.pending_approvals.clear();
            }
            Err(err) => {
                self.approval_rx = None;
                self.last_error = Some(format!("Failed to start inbound server: {err}"));
            }
        }
        true
    }

    /// Stops the embedded `rfb-server` instance cleanly and releases Privacy Mode.
    pub fn stop(&mut self, rt_handle: &RuntimeHandle) {
        self.startup = None;
        self.approval_rx = None;
        while let Some(pending) = self.pending_approvals.pop_front() {
            let _ = pending.respond.send(ApprovalDecision::Deny);
        }
        if let Some(handle) = self.handle.take() {
            rt_handle.block_on(handle.shutdown());
            self.push_log("Inbound VNC server stopped".to_owned());
        }
        self.connected_viewers.clear();
    }

    /// Polls incoming `ServerEvent`s and interactive `ApprovalRequest`s without blocking the UI.
    ///
    /// Returns `true` if any state changed (so the caller can request a redraw).
    pub fn poll(&mut self) -> bool {
        let mut changed = self.poll_startup();
        changed |= self.prune_expired_approvals();
        if self
            .handle
            .as_ref()
            .is_some_and(|handle| handle.cancel.is_cancelled())
        {
            self.handle = None;
            self.approval_rx = None;
            self.pending_approvals.clear();
            self.connected_viewers.clear();
            self.push_log("Screen sharing ended; server stopped".into());
            return true;
        }

        let mut new_approvals = Vec::new();
        if let Some(ref mut rx) = self.approval_rx {
            while let Ok(req) = rx.try_recv() {
                new_approvals.push(req);
            }
        }
        for req in new_approvals {
            self.push_log(format!(
                "Approval requested by {} ({:?})",
                req.request.peer_display, req.request.role
            ));
            self.pending_approvals.push_back(req);
            changed = true;
        }

        let mut drained_events = Vec::new();
        if let Some(ref mut handle) = self.handle {
            while let Ok(ev) = handle.events_rx.try_recv() {
                drained_events.push(ev);
            }
        }

        for ev in drained_events {
            changed = true;
            match ev {
                ServerEvent::ViewerConnected {
                    connection_id,
                    peer,
                    username,
                    role,
                    security_detail,
                } => {
                    self.push_log(format!(
                        "Viewer #{connection_id} connected from {peer} [{security_detail}]"
                    ));
                    self.connected_viewers.push(ConnectedViewerEntry {
                        connection_id,
                        peer,
                        username: (!username.is_empty()).then_some(username),
                        role,
                        security_detail,
                    });
                }
                ServerEvent::ViewerDisconnected {
                    connection_id,
                    reason,
                } => {
                    self.connected_viewers
                        .retain(|v| v.connection_id != connection_id);
                    self.push_log(format!("Viewer #{connection_id} disconnected ({reason})"));
                }
                ServerEvent::ViewerRejected { peer, reason } => {
                    self.push_log(format!("Rejected connection from {peer}: {reason}"));
                }
                ServerEvent::PrivacyIncomplete { reason } => {
                    let message = format!("Privacy Mode is incomplete: {reason}");
                    self.push_log(message.clone());
                    self.last_error = Some(message);
                }
            }
        }

        changed
    }

    /// Passes the Privacy Mode settings to the running server, which engages them only while a
    /// permitted viewer is connected.
    pub fn apply_live_privacy(&mut self) {
        if let Some(ref handle) = self.handle {
            let mut cfg = handle.privacy.config();
            cfg.blank_screen = self.blank_screen;
            cfg.lock_local_input = self.lock_local_input;
            let trimmed = self.curtain_jpeg_path.trim();
            cfg.curtain_jpeg_path = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
            let _ = handle.privacy.update_config(cfg);
            let shortfall = handle.privacy.shortfall();
            self.last_error =
                shortfall.map(|reason| format!("Privacy Mode is incomplete: {reason}"));
        }
    }

    fn push_log(&mut self, line: String) {
        if self.event_log.len() >= 30 {
            let _ = self.event_log.pop_back();
        }
        self.event_log.push_front(line);
    }
}

/// Actions emitted by rendering the "This Device / Inbound Server" workspace panel.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct InboundPanelActions {
    /// Start the embedded inbound server.
    pub start_server: bool,
    /// Stop the embedded inbound server.
    pub stop_server: bool,
    /// Apply live Privacy Mode toggles to the running server.
    pub apply_privacy: bool,
    /// Persist edited inbound server settings to storage.
    pub save_settings: bool,
}

/// Renders the "This Device / Inbound Server" workspace inside the Address Book central pane.
#[allow(clippy::too_many_lines)]
pub fn render_inbound_panel(
    ui: &mut egui::Ui,
    state: &mut InboundServerState,
    locale: Locale,
    pal: &AppPalette,
) -> InboundPanelActions {
    let mut actions = InboundPanelActions::default();

    egui::ScrollArea::vertical()
        .id_salt("local_server")
        .show(ui, |ui| {
            // Header row with Start / Stop CTA
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(t(locale, "VNC sunucusu", "VNC server"))
                        .size(19.0)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if state.is_starting() {
                        if ui
                            .add(secondary_button(pal, t(locale, "İptal", "Cancel")))
                            .clicked()
                        {
                            actions.stop_server = true;
                        }
                        ui.label(t(locale, "Başlatılıyor…", "Starting…"));
                    } else if state.is_running() {
                        if ui
                            .add(
                                danger_button(pal, t(locale, "Sunucuyu Durdur", "Stop Server"))
                                    .min_size(egui::vec2(124.0, 28.0)),
                            )
                            .clicked()
                        {
                            actions.stop_server = true;
                        }
                        ui.add_space(8.0);
                        badge_pill(
                            ui,
                            pal.success_soft,
                            pal.success,
                            t(locale, "Açık", "Running"),
                        );
                    } else {
                        if ui
                            .add(
                                primary_button(pal, t(locale, "Sunucuyu Başlat", "Start Server"))
                                    .min_size(egui::vec2(124.0, 28.0)),
                            )
                            .clicked()
                        {
                            actions.start_server = true;
                        }
                        ui.add_space(8.0);
                        badge_pill(
                            ui,
                            pal.card_bg,
                            pal.text_muted,
                            t(locale, "Kapalı", "Stopped"),
                        );
                    }
                });
            });

            ui.label(
                egui::RichText::new(t(
                    locale,
                    "Bu bilgisayara kimlerin bağlanabileceğini ve erişim düzeyini yönetin.",
                    "Manage who can connect to this computer and what they can do.",
                ))
                .color(pal.text_secondary),
            );
            ui.add_space(12.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(12.0);

            if let Some(ref err) = state.last_error {
                egui::Frame::NONE
                    .fill(pal.danger_soft)
                    .stroke(egui::Stroke::new(1.0_f32, pal.danger))
                    .corner_radius(egui::CornerRadius::same(5))
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.label(egui::RichText::new(err).color(pal.danger).strong());
                    });
                ui.add_space(10.0);
            }

            // Live status card when running
            if let Some(addr) = state.bound_address() {
                egui::Frame::NONE
                    .fill(pal.card_bg)
                    .stroke(egui::Stroke::new(1.0_f32, pal.success))
                    .corner_radius(egui::CornerRadius::same(6))
                    .inner_margin(egui::Margin::same(14))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            paint_status_dot(ui, pal.success, t(locale, "Dinleniyor", "Listening"));
                            ui.label(
                                egui::RichText::new(format!(
                                    "{} {addr}",
                                    t(locale, "Dinlenen Adres:", "Listening on:")
                                ))
                                .monospace()
                                .strong()
                                .color(pal.text_primary),
                            );
                            ui.add_space(12.0);
                            badge_pill(
                                ui,
                                pal.accent_soft,
                                pal.accent,
                                &format!(
                                    "{}: {}",
                                    t(locale, "İzleyici", "Viewers"),
                                    state.active_viewer_count()
                                ),
                            );
                        });
                        if let Some(fp) = state.tls_fingerprint() {
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new("TLS SHA-256:")
                                        .size(12.0)
                                        .color(pal.text_muted),
                                );
                                ui.label(
                                    egui::RichText::new(fp)
                                        .monospace()
                                        .size(11.5)
                                        .color(pal.text_secondary),
                                );
                            });
                        }
                    });
                ui.add_space(12.0);
            }

            // Configuration is locked during a session; privacy controls stay live.
            let editable = !state.is_running() && !state.is_starting();
            egui::Frame::NONE.show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new(t(locale, "Erişim ve güvenlik", "Access and security"))
                        .size(14.0)
                        .strong()
                        .color(pal.text_primary),
                );
                ui.add_space(8.0);

                let mut cfg_changed = false;
                ui.add_enabled_ui(editable, |ui| {
                    let field_width = (ui.available_width() - 148.0).clamp(140.0, 320.0);
                    egui::Grid::new("inbound_settings_grid")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(t(locale, "Dinleme Adresi:", "Bind Address:"));
                            cfg_changed |= ui
                                .add_sized(
                                    [field_width, 30.0],
                                    egui::TextEdit::singleline(&mut state.bind_addr)
                                        .font(egui::TextStyle::Monospace),
                                )
                                .changed();
                            ui.end_row();

                            ui.label(t(locale, "Masaüstü Adı:", "Desktop Name:"));
                            cfg_changed |= ui
                                .add_sized(
                                    [field_width, 30.0],
                                    egui::TextEdit::singleline(&mut state.desktop_name),
                                )
                                .changed();
                            ui.end_row();

                            ui.label(t(locale, "Erişim Parolası:", "Access Password:"));
                            ui.horizontal(|ui| {
                                ui.add_sized(
                                    [field_width - 72.0, 30.0],
                                    egui::TextEdit::singleline(&mut *state.password)
                                        .password(!state.show_password)
                                        .hint_text(t(
                                            locale,
                                            "boş = parolasız (sadece test)",
                                            "empty = no password (local test)",
                                        )),
                                );
                                let lbl = if state.show_password {
                                    t(locale, "Gizle", "Hide")
                                } else {
                                    t(locale, "Göster", "Show")
                                };
                                if ui.button(lbl).clicked() {
                                    state.show_password = !state.show_password;
                                }
                            });
                            ui.end_row();
                        });
                    ui.add_space(8.0);
                    ui.label(t(locale, "Varsayılan rol (RBAC)", "Default role (RBAC)"));
                    ui.horizontal_wrapped(|ui| {
                        for (role, lbl) in [
                            (Role::Admin, t(locale, "Yönetici", "Admin")),
                            (Role::Standard, t(locale, "Standart", "Standard")),
                            (Role::ViewOnly, t(locale, "Sadece İzle", "ViewOnly")),
                            (Role::InputOnly, t(locale, "Sadece Girdi", "InputOnly")),
                        ] {
                            if ui
                                .add(pill_toggle(pal, state.default_role == role, lbl))
                                .clicked()
                            {
                                state.default_role = role;
                                cfg_changed = true;
                            }
                        }
                    });
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        cfg_changed |= ui
                            .checkbox(&mut state.enable_vencrypt_tls, "VeNCrypt TLS 1.3")
                            .changed();
                        cfg_changed |= ui
                            .checkbox(&mut state.enable_ra256, "RA256 (RSA + AES-256-EAX)")
                            .changed();
                        cfg_changed |= ui
                            .checkbox(
                                &mut state.allow_vnc_auth,
                                t(locale, "Legacy VncAuth", "Legacy VncAuth"),
                            )
                            .changed();
                        cfg_changed |= ui
                            .checkbox(
                                &mut state.require_approval,
                                t(
                                    locale,
                                    "Her bağlantıda onay iste (AllowConnection)",
                                    "Prompt before allowing each connection",
                                ),
                            )
                            .changed();
                    });
                });

                ui.add_space(10.0);
                paint_hairline(ui, pal.border_subtle);
                ui.add_space(8.0);

                ui.label(
                    egui::RichText::new(t(locale, "Gizlilik modu", "Privacy Mode"))
                        .size(13.5)
                        .strong()
                        .color(pal.text_primary),
                );
                ui.add_space(4.0);
                let mut priv_changed = false;
                if !cfg!(windows) {
                    ui.label(
                        egui::RichText::new(t(
                            locale,
                            "Yalnızca Windows'ta kullanılabilir.",
                            "Only available on Windows.",
                        ))
                        .size(12.5)
                        .color(pal.text_muted),
                    );
                }
                ui.add_enabled_ui(cfg!(windows), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        priv_changed |= ui
                            .checkbox(
                                &mut state.blank_screen,
                                t(
                                    locale,
                                    "Uzak bağlantı varken fiziksel ekranı karart",
                                    "Blank physical screen while viewer connected",
                                ),
                            )
                            .changed();
                        priv_changed |= ui
                            .checkbox(
                                &mut state.lock_local_input,
                                t(
                                    locale,
                                    "Yerel klavye/fareyi kilitle (Ctrl+Alt+Del açar)",
                                    "Lock local input (Ctrl+Alt+Del unlocks)",
                                ),
                            )
                            .changed();
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(t(
                            locale,
                            "Özel Karartma Görseli (.jpg/.jpeg):",
                            "Custom Blank Screen Image (.jpg/.jpeg):",
                        ));
                        cfg_changed |= ui
                            .add_sized(
                                [280.0, 26.0],
                                egui::TextEdit::singleline(&mut state.curtain_jpeg_path)
                                    .hint_text("C:\\path\\to\\privacy.jpg"),
                            )
                            .changed();
                    });
                });
                if priv_changed {
                    cfg_changed = true;
                    if state.is_running() {
                        actions.apply_privacy = true;
                    }
                }
                if cfg_changed {
                    actions.save_settings = true;
                }
            });

            ui.add_space(12.0);

            // Connected viewers + recent server event log
            egui::Frame::NONE
                .fill(pal.input_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
                .corner_radius(egui::CornerRadius::same(6))
                .inner_margin(egui::Margin::same(14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        egui::RichText::new(t(
                            locale,
                            "İzleyiciler ve olay günlüğü",
                            "Viewers and event log",
                        ))
                        .size(14.0)
                        .strong()
                        .color(pal.text_primary),
                    );
                    ui.add_space(6.0);
                    if state.connected_viewers.is_empty() {
                        ui.label(
                            egui::RichText::new(t(
                                locale,
                                "Şu an bağlı uzak izleyici yok.",
                                "No remote viewers currently connected.",
                            ))
                            .size(12.5)
                            .color(pal.text_muted),
                        );
                    } else {
                        for v in &state.connected_viewers {
                            ui.horizontal(|ui| {
                                paint_status_dot(ui, pal.success, t(locale, "Bağlı", "Connected"));
                                let user_suffix = v
                                    .username
                                    .as_deref()
                                    .map(|u| format!(" [{u}]"))
                                    .unwrap_or_default();
                                ui.label(
                                    egui::RichText::new(format!(
                                        "#{} {}{user_suffix} ({:?}) — {}",
                                        v.connection_id, v.peer, v.role, v.security_detail
                                    ))
                                    .size(12.5)
                                    .color(pal.text_primary),
                                );
                            });
                        }
                    }
                    if !state.event_log.is_empty() {
                        ui.add_space(8.0);
                        paint_hairline(ui, pal.border_subtle);
                        ui.add_space(6.0);
                        for line in state.event_log.iter().take(8) {
                            ui.label(
                                egui::RichText::new(line)
                                    .monospace()
                                    .size(11.5)
                                    .color(pal.text_secondary),
                            );
                        }
                    }
                });
        });

    actions
}

/// Renders the interactive `AllowConnection` approval modal whenever a remote viewer requests
/// access to the embedded inbound server.
pub fn render_inbound_approval_modal(
    ctx: &egui::Context,
    state: &mut InboundServerState,
    locale: Locale,
    pal: &AppPalette,
) {
    state.prune_expired_approvals();
    let Some(front) = state.pending_approvals.front() else {
        return;
    };
    let req = front.request.clone();
    let mut chosen: Option<ApprovalDecision> = None;

    let ((), escape) = show_compact_modal(
        ctx,
        "inbound_allow_connection_modal",
        460.0,
        egui::Stroke::new(1.5_f32, pal.accent),
        pal,
        |ui| {
            ui.label(
                egui::RichText::new(t(
                    locale,
                    "Gelen Bağlantı İsteği (AllowConnection)",
                    "Incoming Connection Request",
                ))
                .size(16.0)
                .strong()
                .color(pal.text_primary),
            );
            ui.add_space(6.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(10.0);

            ui.label(
                egui::RichText::new(format!(
                    "{} {}",
                    t(locale, "İstemci:", "Peer:"),
                    req.peer_display
                ))
                .strong()
                .color(pal.text_primary),
            );
            if !req.username.is_empty() {
                ui.label(format!(
                    "{} {}",
                    t(locale, "Kullanıcı:", "Username:"),
                    req.username
                ));
            }
            ui.label(
                egui::RichText::new(format!(
                    "{} {}  |  {:?}",
                    t(locale, "Güvenlik:", "Security:"),
                    req.security_detail,
                    req.role
                ))
                .size(12.5)
                .color(pal.text_secondary),
            );

            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        primary_button(pal, t(locale, "İzin Ver", "Allow"))
                            .min_size(egui::vec2(92.0, 28.0)),
                    )
                    .clicked()
                {
                    chosen = Some(ApprovalDecision::Allow);
                }
                if ui
                    .add(
                        secondary_button(pal, t(locale, "Sadece İzle", "View Only"))
                            .min_size(egui::vec2(92.0, 28.0)),
                    )
                    .clicked()
                {
                    chosen = Some(ApprovalDecision::AllowViewOnly);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            danger_button(pal, t(locale, "Reddet", "Deny"))
                                .min_size(egui::vec2(80.0, 28.0)),
                        )
                        .clicked()
                    {
                        chosen = Some(ApprovalDecision::Deny);
                    }
                });
            });
        },
    );
    if escape && chosen.is_none() {
        chosen = Some(ApprovalDecision::Deny);
    }

    if let Some(decision) = chosen
        && let Some(pending) = state.pending_approvals.pop_front()
    {
        state.push_log(format!(
            "Connection from {} -> {:?}",
            pending.request.peer_display, decision
        ));
        let _ = pending.respond.send(decision);
    }
}
