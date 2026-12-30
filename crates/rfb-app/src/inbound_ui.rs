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

use crate::dialogs::{modal_buttons, modal_title, password_field, render_signature, show_modal};
use crate::i18n::{Locale, t};
use crate::theme::{
    AppPalette, Notice, block_row, caption, card, drop_down, form_group, hint, notice,
    paint_status_dot, primary_button, secondary_button, setting_row, switch_row, text_field, title,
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
    /// Lets programs that search the local network find this computer.
    pub announce: bool,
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
            announce: false,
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
    #[serde(default)]
    announce: bool,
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
            state.announce = cfg.announce;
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
            announce: self.announce,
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
            announce: self.announce,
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

const fn role_label(role: Role, locale: Locale) -> &'static str {
    match role {
        Role::Admin => t(locale, "Tam denetim", "Full control"),
        Role::Standard => t(locale, "Standart kullanım", "Standard use"),
        Role::ViewOnly => t(locale, "Yalnızca izleme", "View only"),
        Role::InputOnly => t(locale, "Yalnızca klavye ve fare", "Keyboard and mouse only"),
    }
}

/// Renders the "This device" page: the built-in server, its settings and its viewers.
pub fn render_inbound_panel(
    ui: &mut egui::Ui,
    state: &mut InboundServerState,
    locale: Locale,
    pal: &AppPalette,
) -> InboundPanelActions {
    let mut actions = InboundPanelActions::default();
    egui::ScrollArea::vertical()
        .id_salt("local_server")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_max_width(ui.available_width().min(680.0));
            render_server_status(ui, state, locale, pal, &mut actions);
            // The server reads these settings when it starts. Privacy settings stay live.
            let editable = !state.is_running() && !state.is_starting();
            form_group(ui, t(locale, "Erişim", "Access"));
            actions.save_settings |= ui
                .add_enabled_ui(editable, |ui| {
                    card(ui, pal, |ui| render_access_form(ui, state, locale, pal))
                })
                .inner;
            render_privacy_form(ui, state, locale, pal, &mut actions);
            if !state.event_log.is_empty() {
                form_group(ui, t(locale, "Son olaylar", "Recent events"));
                card(ui, pal, |ui| {
                    block_row(ui, pal, |ui| {
                        for line in state.event_log.iter().take(8) {
                            ui.add(egui::Label::new(caption(pal, line)).wrap());
                        }
                    });
                });
            }
            ui.add_space(20.0);
        });
    actions
}

fn render_server_status(
    ui: &mut egui::Ui,
    state: &InboundServerState,
    locale: Locale,
    pal: &AppPalette,
    actions: &mut InboundPanelActions,
) {
    ui.horizontal(|ui| {
        ui.label(title(t(locale, "Bu cihaz", "This device")));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let button = if state.is_starting() {
                secondary_button(pal, t(locale, "İptal", "Cancel"))
            } else if state.is_running() {
                secondary_button(pal, t(locale, "Sunucuyu durdur", "Stop server"))
            } else {
                primary_button(pal, t(locale, "Sunucuyu başlat", "Start server"))
            };
            if ui.add(button).clicked() {
                if state.is_starting() || state.is_running() {
                    actions.stop_server = true;
                } else {
                    actions.start_server = true;
                }
            }
        });
    });
    if let Some(error) = &state.last_error {
        notice(ui, pal, Notice::Error, error, |_| {});
    }
    let Some(address) = state.bound_address() else {
        let text = if state.is_starting() {
            t(locale, "Sunucu başlatılıyor…", "Starting the server…")
        } else {
            t(
                locale,
                "Bu bilgisayara uzaktan bağlanmak için sunucuyu başlatın.",
                "Start the server to connect to this computer remotely.",
            )
        };
        hint(ui, pal, text);
        return;
    };

    ui.horizontal(|ui| {
        paint_status_dot(ui, pal.success, "");
        ui.label(match locale {
            Locale::Tr => format!("{address} adresinde açık"),
            Locale::En => format!("Running on {address}"),
        });
    });
    if let Some(fingerprint) = state.tls_fingerprint() {
        ui.add_space(4.0);
        render_signature(
            ui,
            t(locale, "TLS imzası", "TLS signature"),
            None,
            fingerprint,
            locale,
            pal,
        );
    }
    form_group(ui, t(locale, "Bağlı olanlar", "Connected"));
    card(ui, pal, |ui| {
        if state.connected_viewers.is_empty() {
            block_row(ui, pal, |ui| {
                hint(
                    ui,
                    pal,
                    t(locale, "Kimse bağlı değil.", "Nobody is connected."),
                );
            });
        }
        for viewer in &state.connected_viewers {
            let name = match &viewer.username {
                Some(user) => format!("{user} · {}", viewer.peer),
                None => viewer.peer.clone(),
            };
            let detail = format!(
                "{} · {}",
                role_label(viewer.role, locale),
                viewer.security_detail
            );
            block_row(ui, pal, |ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.add(egui::Label::new(name).truncate());
                ui.add(egui::Label::new(caption(pal, detail)).truncate());
            });
        }
    });
}

/// Returns whether a stored setting changed.
fn render_access_form(
    ui: &mut egui::Ui,
    state: &mut InboundServerState,
    locale: Locale,
    pal: &AppPalette,
) -> bool {
    let mut changed = false;
    let label = t(locale, "Ad", "Name");
    changed |= setting_row(ui, pal, label, None, |ui, width| {
        text_field(
            ui,
            width,
            egui::TextEdit::singleline(&mut state.desktop_name),
        )
    })
    .changed();
    let label = t(locale, "Dinleme adresi", "Listen address");
    changed |= setting_row(ui, pal, label, None, |ui, width| {
        text_field(ui, width, egui::TextEdit::singleline(&mut state.bind_addr))
    })
    .changed();
    let label = t(locale, "Parola", "Password");
    let description = t(
        locale,
        "Boş bırakılırsa parola sorulmaz.",
        "Leave empty to connect without a password.",
    );
    // The password is never stored, so editing it does not count as a changed setting.
    setting_row(ui, pal, label, Some(description), |ui, width| {
        password_field(
            ui,
            width,
            egui::Id::unique("inbound_server_password"),
            &mut state.password,
            &mut state.show_password,
            "",
            locale,
            pal,
        )
    });
    let label = t(locale, "Bağlananların yetkisi", "What viewers can do");
    changed |= setting_row(ui, pal, label, None, |ui, width| {
        drop_down(
            ui,
            pal,
            "inbound_role",
            width,
            &mut state.default_role,
            &[Role::Admin, Role::Standard, Role::ViewOnly, Role::InputOnly],
            |role| role_label(role, locale),
        )
    })
    .changed();
    for (value, label, description) in [
        (
            &mut state.require_approval,
            t(
                locale,
                "Her bağlantıda bana sor",
                "Ask me before each connection",
            ),
            None,
        ),
        (
            &mut state.announce,
            t(locale, "Yerel ağda görünsün", "Show on the local network"),
            Some(t(
                locale,
                "Ağı tarayanlar bu bilgisayarı adıyla görür.",
                "Anyone who scans the network sees this computer by name.",
            )),
        ),
        (
            &mut state.enable_vencrypt_tls,
            t(locale, "TLS 1.3 şifreleme", "TLS 1.3 encryption"),
            Some("VeNCrypt"),
        ),
        (
            &mut state.enable_ra256,
            t(
                locale,
                "RSA ve AES-256 şifreleme",
                "RSA and AES-256 encryption",
            ),
            Some("RA256"),
        ),
        (
            &mut state.allow_vnc_auth,
            t(
                locale,
                "Eski istemcilere şifresiz izin ver",
                "Allow old viewers without encryption",
            ),
            Some("VncAuth"),
        ),
    ] {
        changed |= switch_row(ui, pal, value, label, description).changed();
    }
    changed
}

fn render_privacy_form(
    ui: &mut egui::Ui,
    state: &mut InboundServerState,
    locale: Locale,
    pal: &AppPalette,
    actions: &mut InboundPanelActions,
) {
    form_group(ui, t(locale, "Gizlilik", "Privacy"));
    if !cfg!(windows) {
        hint(
            ui,
            pal,
            t(
                locale,
                "Yalnızca Windows'ta kullanılabilir.",
                "Only available on Windows.",
            ),
        );
    }
    ui.add_enabled_ui(cfg!(windows), |ui| {
        card(ui, pal, |ui| {
            let label = t(
                locale,
                "Biri bağlıyken bu ekranı karart",
                "Blank this screen while someone is connected",
            );
            let blank = switch_row(ui, pal, &mut state.blank_screen, label, None);
            let label = t(
                locale,
                "Biri bağlıyken bu klavye ve fareyi kilitle",
                "Lock this keyboard and mouse while someone is connected",
            );
            let description = t(locale, "Ctrl+Alt+Del açar.", "Ctrl+Alt+Del unlocks them.");
            let lock = switch_row(
                ui,
                pal,
                &mut state.lock_local_input,
                label,
                Some(description),
            );
            if blank.changed() || lock.changed() {
                actions.save_settings = true;
                actions.apply_privacy = state.is_running();
            }
            let label = t(locale, "Karartma görseli", "Blank screen picture");
            let description = t(locale, "İsteğe bağlı JPEG dosyası", "Optional JPEG file");
            actions.save_settings |= setting_row(ui, pal, label, Some(description), |ui, width| {
                text_field(
                    ui,
                    width,
                    egui::TextEdit::singleline(&mut state.curtain_jpeg_path)
                        .hint_text("C:\\...\\privacy.jpg"),
                )
            })
            .changed();
        });
    });
}

/// Asks whether the first waiting viewer may connect.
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
    let request = front.request.clone();
    let (mut chosen, escape) =
        show_modal(ctx, "inbound_allow_connection_modal", 420.0, pal, |ui| {
            let mut chosen = None;
            modal_title(
                ui,
                pal,
                t(
                    locale,
                    "Bu bilgisayara bağlanılsın mı?",
                    "Allow this connection?",
                ),
                Some(&request.peer_display),
            );
            for (label, value) in [
                (t(locale, "Kullanıcı", "User"), request.username.as_str()),
                (
                    t(locale, "Yetki", "Permission"),
                    role_label(request.role, locale),
                ),
                (
                    t(locale, "Güvenlik", "Security"),
                    request.security_detail.as_str(),
                ),
            ] {
                if !value.is_empty() {
                    hint(ui, pal, &format!("{label}: {value}"));
                }
            }
            modal_buttons(ui, |ui| {
                if ui
                    .add(primary_button(pal, t(locale, "İzin ver", "Allow")))
                    .clicked()
                {
                    chosen = Some(ApprovalDecision::Allow);
                }
                if ui
                    .add(secondary_button(
                        pal,
                        t(locale, "Yalnızca izlesin", "View only"),
                    ))
                    .clicked()
                {
                    chosen = Some(ApprovalDecision::AllowViewOnly);
                }
                if ui
                    .add(secondary_button(pal, t(locale, "Reddet", "Deny")))
                    .clicked()
                {
                    chosen = Some(ApprovalDecision::Deny);
                }
            });
            chosen
        });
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
