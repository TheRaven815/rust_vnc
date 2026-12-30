//! The windows of the viewer: the main window with its tabs, settings, sessions in their own
//! window and one window per monitor. They share one GPU device.

mod actions;
mod connection;
mod draw;
mod events;
mod input;
mod passwords;
mod storage;
mod surface;
mod updates;
mod window_frame;
mod windows;

#[cfg(test)]
mod gallery;

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::text_rect;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use connection::{ConnectingTask, PendingSecurityPrompt};
use input::SystemKeys;
use passwords::{CredentialStatus, PasswordStore, PendingVaultAction, VaultOpKind, VaultOpResult};
use rfb_client::{ConnectStage, SessionEvent, SessionHandle, SessionInput};
use rfb_config::{
    AppPaths, AppStore, BookmarkEntry, ConfigPriority, ConfigRegistry, CredentialManager,
    HistoryEntry, OsKeyringStore, RecentEntry, WindowPlacement,
};
use rfb_core::CloseReason;
use rfb_crypto::{EncryptionLevel, TrustDecision, VerificationPrompt};
use rfb_hardening::HardeningReport;
use rfb_ipc::logging::MemoryLogBuffer;
use rfb_ipc::{SingleInstanceGuard, start_primary_instance};
use rfb_platform::{AssociationStatus, GrabbedKey};
use rfb_transport::DiscoveredServer;
pub(crate) use storage::MAX_EXPORTED_LOG_BYTES;
use storage::{KnownServers, open_persistent_store};
use surface::{GpuShared, WindowSurface};
use tokio::runtime::Handle as RuntimeHandle;
use tokio_util::sync::CancellationToken;
use winit::event_loop::{ControlFlow, EventLoop, EventLoopProxy};
use winit::window::{Theme as WinitTheme, WindowId};

use crate::address_book::AddressBookState;
use crate::background::Worker;
use crate::clipboard::LocalClipboard;
use crate::dialogs::{AuthDialogState, UpdateDialogState, VaultUnlockDialogState};
use crate::i18n::{Locale, t};
use crate::inbound_ui::InboundServerState;
use crate::launch::{EncodingPreset, LaunchOptions, quality_from_name};
use crate::session_state::{ScalingMode, SessionTab};
use crate::settings_ui::SettingsDialogState;
use crate::theme::{AppPalette, ThemePreference};
use crate::tray::AppTray;
use crate::updater::{
    AvailableUpdate, StagedUpdate, UpdateCheckResult, startup_update_check_enabled,
};

const ANIMATION_FRAME_INTERVAL: Duration = Duration::from_millis(16);

/// Remote cursor rendering preference in the active session viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorMode {
    /// Draw the remote cursor shape at the local pointer, with the OS arrow as fallback.
    Remote,
    /// Draw a RealVNC-style local dot cursor plus the server-confirmed remote cursor.
    Dot,
    /// Keep the standard local OS arrow visible and also render remote cursor overlays.
    Local,
}

impl CursorMode {
    /// Short localized label shown in the cursor menu.
    #[must_use]
    pub const fn label(self, locale: Locale) -> &'static str {
        match self {
            Self::Remote => t(locale, "Uzak imleç", "Remote pointer"),
            Self::Dot => t(locale, "Uzak imleç ve nokta", "Remote pointer and dot"),
            Self::Local => t(locale, "Bu bilgisayarın imleci", "This computer's pointer"),
        }
    }
}

/// Active tab inside the Main Window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum MainTab {
    #[default]
    AddressBook,
    Session(u64),
}

/// Role of each live OS window managed by `ViewerApp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowRole {
    /// Primary tabbed window hosting the Address Book + docked sessions.
    Main,
    /// Application preferences, independent of the current session tab.
    Settings,
    /// Independent detached session OS window.
    DetachedSession { session_id: u64 },
    /// Per-monitor window spawned via `MultiSurface`.
    MultiSurfaceMonitor {
        session_id: u64,
        monitor_index: usize,
    },
}

fn session_for_window_role(role: WindowRole, active_tab: MainTab) -> Option<(u64, Option<usize>)> {
    match role {
        WindowRole::Settings => None,
        WindowRole::Main => match active_tab {
            MainTab::Session(sid) => Some((sid, None)),
            MainTab::AddressBook => None,
        },
        WindowRole::DetachedSession { session_id } => Some((session_id, None)),
        WindowRole::MultiSurfaceMonitor {
            session_id,
            monitor_index,
        } => Some((session_id, Some(monitor_index))),
    }
}

/// Custom events pushed from background async tasks to the `winit` event loop.
enum UserEvent {
    ConnectStageChanged {
        attempt_id: u64,
        stage: ConnectStage,
    },
    ConnectSucceeded {
        attempt_id: u64,
        session_id: u64,
        opts: LaunchOptions,
        handle: SessionHandle,
        replace_session_id: Option<u64>,
    },
    ConnectFailed {
        attempt_id: u64,
        opts: LaunchOptions,
        reason: CloseReason,
        detail: String,
        replace_session_id: Option<u64>,
    },
    SecurityPrompt {
        attempt_id: u64,
        prompt: VerificationPrompt,
        reply: tokio::sync::oneshot::Sender<TrustDecision>,
        deadline: Instant,
    },
    VaultOpFinished {
        generation: u64,
        kind: VaultOpKind,
        result: VaultOpResult,
    },
    ReverseListening(String),
    ReverseAccepted {
        listen_port: u16,
        inbound: rfb_transport::InboundConnection,
    },
    ReverseStopped {
        attempt_id: u64,
        accepted: bool,
        error: Option<String>,
    },
    MdnsFinished(Result<Vec<DiscoveredServer>, String>),
    UpdateCheckFinished {
        silent: bool,
        result: Result<UpdateCheckResult, String>,
    },
    UpdateDownloadProgress {
        downloaded: u64,
        total: Option<u64>,
    },
    UpdateDownloadFinished(Result<StagedUpdate, String>),
    Session {
        session_id: u64,
        connection_gen: u64,
        event: SessionEvent,
    },
    ExternalTarget(String),
    /// System shortcut that was kept away from the local desktop.
    SystemKey(GrabbedKey),
    /// Applies the result of a background job.
    Apply(Box<dyn FnOnce(&mut ViewerApp) + Send>),
}

/// Runs `apply` on the window thread.
fn send_apply(
    proxy: &EventLoopProxy<UserEvent>,
    apply: impl FnOnce(&mut ViewerApp) + Send + 'static,
) {
    let _ = proxy.send_event(UserEvent::Apply(Box::new(apply)));
}

/// Opens the desktop application window (Address Book + Hybrid Multi-Session GPU Viewer).
#[allow(clippy::too_many_lines)]
pub fn run_app_window(
    rt_handle: &RuntimeHandle,
    options: LaunchOptions,
    log_buf: MemoryLogBuffer,
    hardening_report: HardeningReport,
) -> Result<(), String> {
    let event_loop = EventLoop::<UserEvent>::with_user_event()
        .build()
        .map_err(|e| format!("failed to create winit event loop: {e}"))?;
    event_loop.set_control_flow(ControlFlow::Wait);

    let proxy = event_loop.create_proxy();
    let auto_connect = options.auto_connect;
    let auto_listen = options.auto_listen;

    let (store, store_fallback_warning) = open_persistent_store();
    let bookmarks = store.list_bookmarks().unwrap_or_default();
    let recents = store.list_recents(25).unwrap_or_default();

    // Start single-instance local IPC listener
    let instance_guard = start_single_instance_listener(rt_handle, &proxy);

    let system_keys = SystemKeys::new(&proxy);

    let mut ab = AddressBookState::default();
    if !options.target.is_empty() {
        ab.query.clone_from(&options.target);
    }

    // Load `config.toml` defaults first so SQLite user preferences override them cleanly.
    let mut config_reg = ConfigRegistry::with_standard_defaults();
    let vault_path = if let Ok(paths) = AppPaths::resolve_default() {
        if let Ok(raw_toml) = std::fs::read_to_string(paths.config_toml_path()) {
            let _ = config_reg.load_toml_str(&raw_toml, ConfigPriority::UserSetting, "config.toml");
        }
        paths.vault_path()
    } else {
        std::env::temp_dir().join("rustvnc-vault.json")
    };

    // Load persisted user preferences (language, theme, update check, thumbnails, default connection options)
    let saved_locale = store
        .get_setting("locale")
        .ok()
        .flatten()
        .and_then(|s| Locale::from_code(&s))
        .unwrap_or_else(Locale::detect);
    let saved_theme = store
        .get_setting("theme")
        .ok()
        .flatten()
        .map_or(ThemePreference::System, |s| {
            ThemePreference::from_storage_str(&s)
        });
    let saved_startup_update = store
        .get_setting("startup_update_check")
        .ok()
        .flatten()
        .map_or_else(startup_update_check_enabled, |s| {
            s == "1" || s.eq_ignore_ascii_case("true")
        });
    let saved_save_thumbnails = store
        .get_setting("save_thumbnails")
        .ok()
        .flatten()
        .is_none_or(|s| s != "0" && !s.eq_ignore_ascii_case("false"));

    let keep_history = store
        .get_setting("keep_history")
        .ok()
        .flatten()
        .is_none_or(|s| s != "false");

    let mut quick_form = options;
    if !auto_connect && !auto_listen {
        // 1. Apply `config.toml` enterprise/user defaults.
        if let Some(enc) = config_reg
            .get_str("Encryption")
            .and_then(EncryptionLevel::parse)
        {
            quick_form.encryption = enc;
        }
        if let Some(enc) = config_reg.get_str("Encoding") {
            quick_form.encoding = EncodingPreset::from_storage_str(enc);
        }
        if let Some(proxy_str) = config_reg.get_str("ProxyServer")
            && !proxy_str.trim().is_empty()
        {
            proxy_str.clone_into(&mut quick_form.proxy_setting);
        }
        if let Some(sh) = config_reg.get_bool("Shared") {
            quick_form.shared = sh;
        }
        if let Some(vo) = config_reg.get_bool("ViewOnly") {
            quick_form.view_only = vo;
        }
        if let Some(port) = config_reg.get_i64("ListenPort")
            && let Ok(p) = u16::try_from(port)
            && p > 0
        {
            quick_form.listen_bind = format!("127.0.0.1:{p}");
        }

        // 2. Apply SQLite UI overrides when saved by the user.
        if let Ok(Some(enc)) = store.get_setting("default_encryption")
            && let Some(parsed) = EncryptionLevel::parse(&enc)
        {
            quick_form.encryption = parsed;
        }
        if let Ok(Some(preset)) = store.get_setting("default_encoding") {
            quick_form.encoding = EncodingPreset::from_storage_str(&preset);
        }
        if let Ok(Some(q)) = store.get_setting("default_quality") {
            quick_form.quality_mode = quality_from_name(&q);
        }
        if let Ok(Some(sc)) = store.get_setting("default_scaling") {
            quick_form.scaling = ScalingMode::from_bookmark_str(&sc);
        }
        if let Ok(Some(proxy_str)) = store.get_setting("default_proxy")
            && !proxy_str.trim().is_empty()
        {
            quick_form.proxy_setting = proxy_str;
        }
        if let Ok(Some(sh)) = store.get_setting("default_shared") {
            quick_form.shared = sh == "1" || sh.eq_ignore_ascii_case("true");
        }
        if let Ok(Some(vo)) = store.get_setting("default_view_only") {
            quick_form.view_only = vo == "1" || vo.eq_ignore_ascii_case("true");
        }
    }

    let mut credentials = CredentialManager::from_store(
        OsKeyringStore::default(),
        vault_path.clone(),
        &store,
        &config_reg,
    );
    let credential_status = CredentialStatus::read(&mut credentials);
    let password_state = PasswordStore {
        credentials,
        store: Arc::clone(&store),
    };
    let store_state = Arc::clone(&store);
    let thread_error = |err| format!("failed to start a background thread: {err}");
    let password_worker =
        Worker::start("rfb-passwords", move || password_state).map_err(thread_error)?;
    let store_worker = Worker::start("rfb-database", move || store_state).map_err(thread_error)?;
    let clipboard_worker =
        Worker::start("rfb-clipboard", LocalClipboard::new).map_err(thread_error)?;
    let inbound_server = InboundServerState::load_from_store(&store);

    let mut app = ViewerApp {
        rt_handle: rt_handle.clone(),
        proxy,
        _instance_guard: instance_guard,
        store,
        store_worker,
        password_worker,
        credential_status,
        vault_path,
        vault_op_generation: 0,
        vault_op_in_flight: None,
        vault_error: None,
        vault_notice: None,
        vault_unlock_dialog: None,
        pending_vault_action: None,
        pending_vault_queue: VecDeque::new(),
        clipboard_worker,
        clipboard_poll_running: Arc::new(AtomicBool::new(false)),
        last_clipboard_poll: Instant::now(),
        locale: saved_locale,
        theme_pref: saved_theme,
        system_theme: None,
        bookmarks,
        recents,
        known_servers: KnownServers::default(),
        discovered: Vec::new(),
        mdns_scanning: false,
        update_checking: false,
        association: None,
        available_update: None,
        staged_update: None,
        update_dialog: None,
        update_in_settings: false,
        startup_update_check: saved_startup_update,
        save_thumbnails: saved_save_thumbnails,
        keep_history,
        history: Vec::new(),
        startup_update_check_done: false,
        pending_exit_for_update: false,
        settings_dialog: SettingsDialogState::default(),
        placement_dirty_at: None,
        normal_placement: None,
        next_animation_frame_at: Instant::now(),
        address_book: ab,
        inbound_server,
        tray: None,
        quick_form,
        show_password: false,
        last_error: store_fallback_warning,
        info_note: None,
        connecting: Vec::new(),
        next_connect_attempt_id: 1,
        auth_dialog: None,
        auth_dialog_opts: None,
        auth_dialog_replace_session_id: None,
        listening_cancel: None,
        listening_addr: None,
        reverse_connect_attempt_id: None,
        pending_prompts: VecDeque::new(),
        next_session_id: 1,
        sessions: Vec::new(),
        active_tab: MainTab::AddressBook,
        gpu_shared: None,
        windows: HashMap::new(),
        focused_window: None,
        system_keys,
        main_window_id: None,
        settings_window_id: None,
        auto_connect_pending: auto_connect,
        auto_listen_pending: auto_listen,
        pending_detach_requests: Vec::new(),
        pending_reattach_requests: Vec::new(),
        pending_multi_surface_requests: Vec::new(),
        log_buf,
        hardening_report,
    };

    let run_res = event_loop
        .run_app(&mut app)
        .map_err(|e| format!("winit event loop failed: {e}"));

    app.shutdown_all();
    run_res
}

fn start_single_instance_listener(
    rt_handle: &RuntimeHandle,
    proxy: &EventLoopProxy<UserEvent>,
) -> Option<SingleInstanceGuard> {
    let paths = AppPaths::resolve_default().ok()?;
    let desc = paths.data_dir.join("instance.json");
    let (guard, mut rx) = rt_handle.block_on(start_primary_instance(desc)).ok()?;
    let proxy_clone = proxy.clone();
    rt_handle.spawn(async move {
        while let Some(target) = rx.recv().await {
            let _ = proxy_clone.send_event(UserEvent::ExternalTarget(target));
        }
    });
    Some(guard)
}

#[allow(clippy::struct_excessive_bools)]
struct ViewerApp {
    rt_handle: RuntimeHandle,
    proxy: EventLoopProxy<UserEvent>,
    _instance_guard: Option<SingleInstanceGuard>,
    store: Arc<AppStore>,
    /// Runs database work in order; see [`ViewerApp::store_job`].
    store_worker: Worker<Arc<AppStore>>,
    password_worker: Worker<PasswordStore>,
    credential_status: CredentialStatus,
    vault_path: PathBuf,
    vault_op_generation: u64,
    vault_op_in_flight: Option<VaultOpKind>,
    vault_error: Option<String>,
    vault_notice: Option<String>,
    vault_unlock_dialog: Option<VaultUnlockDialogState>,
    pending_vault_action: Option<PendingVaultAction>,
    pending_vault_queue: VecDeque<PendingVaultAction>,
    clipboard_worker: Worker<LocalClipboard>,
    /// A slow clipboard owner must not make polls pile up.
    clipboard_poll_running: Arc<AtomicBool>,
    last_clipboard_poll: Instant,
    locale: Locale,
    theme_pref: ThemePreference,
    system_theme: Option<WinitTheme>,
    bookmarks: Vec<BookmarkEntry>,
    recents: Vec<RecentEntry>,
    known_servers: KnownServers,
    discovered: Vec<DiscoveredServer>,
    mdns_scanning: bool,
    update_checking: bool,
    association: Option<AssociationStatus>,
    available_update: Option<AvailableUpdate>,
    staged_update: Option<StagedUpdate>,
    update_dialog: Option<UpdateDialogState>,
    update_in_settings: bool,
    startup_update_check: bool,
    save_thumbnails: bool,
    keep_history: bool,
    history: Vec<HistoryEntry>,
    startup_update_check_done: bool,
    pending_exit_for_update: bool,
    settings_dialog: SettingsDialogState,
    placement_dirty_at: Option<Instant>,
    /// Last place of the main window while it was neither maximized, minimized nor fullscreen.
    normal_placement: Option<WindowPlacement>,
    next_animation_frame_at: Instant,
    address_book: AddressBookState,
    inbound_server: InboundServerState,
    tray: Option<AppTray>,
    quick_form: LaunchOptions,
    show_password: bool,
    last_error: Option<String>,
    info_note: Option<String>,
    connecting: Vec<ConnectingTask>,
    next_connect_attempt_id: u64,
    auth_dialog: Option<AuthDialogState>,
    auth_dialog_opts: Option<LaunchOptions>,
    auth_dialog_replace_session_id: Option<u64>,
    listening_cancel: Option<CancellationToken>,
    listening_addr: Option<String>,
    reverse_connect_attempt_id: Option<u64>,
    pending_prompts: VecDeque<PendingSecurityPrompt>,
    next_session_id: u64,
    sessions: Vec<SessionTab>,
    active_tab: MainTab,
    gpu_shared: Option<GpuShared>,
    windows: HashMap<WindowId, WindowSurface>,
    focused_window: Option<WindowId>,
    system_keys: SystemKeys,
    main_window_id: Option<WindowId>,
    settings_window_id: Option<WindowId>,
    auto_connect_pending: bool,
    auto_listen_pending: bool,
    pending_detach_requests: Vec<u64>,
    pending_reattach_requests: Vec<(u64, WindowId)>,
    pending_multi_surface_requests: Vec<u64>,
    log_buf: MemoryLogBuffer,
    hardening_report: HardeningReport,
}

impl ViewerApp {
    /// Runs `job`, which needs neither store, in the background.
    fn background_job<R: Send + 'static>(
        &self,
        job: impl FnOnce() -> R + Send + 'static,
        done: impl FnOnce(&mut Self, R) + Send + 'static,
    ) {
        let proxy = self.proxy.clone();
        self.rt_handle.spawn_blocking(move || {
            let result = job();
            send_apply(&proxy, move |app| done(app, result));
        });
    }

    fn is_dark(&self) -> bool {
        self.theme_pref.is_dark(self.system_theme)
    }

    fn palette(&self) -> AppPalette {
        AppPalette::for_mode(self.is_dark())
    }

    fn request_redraw_all(&self) {
        for surf in self.windows.values() {
            surf.window.request_redraw();
        }
    }

    fn shutdown_all(&mut self) {
        self.placement_dirty_at = None;
        self.save_main_window_placement();
        self.stop_inbound_server();
        self.tray = None;
        for conn in self.connecting.drain(..) {
            conn.cancel.cancel();
        }
        if let Some(cancel) = self.listening_cancel.take() {
            cancel.cancel();
        }
        self.reverse_connect_attempt_id = None;
        for pending in self.pending_prompts.drain(..) {
            let _ = pending.reply.send(TrustDecision::Reject);
        }
        let mut tasks = Vec::new();
        let mut ended = Vec::new();
        for mut s in self.sessions.drain(..) {
            if let Some(rec) = s.recorder.take() {
                let _ = rec.stop();
            }
            s.release_input();
            let _ = s.input_tx.send(SessionInput::Disconnect);
            s.cancel.cancel();
            ended.extend(s.take_history());
            if let Some(task) = s.task.take() {
                tasks.push(task);
            }
        }
        self.add_history(ended);
        // Briefly await clean TCP FIN / TLS close_notify flush on active sessions (bounded at 250ms)
        if !tasks.is_empty() {
            self.rt_handle.block_on(async {
                let _ = tokio::time::timeout(Duration::from_millis(250), async {
                    for task in tasks {
                        let _ = task.await;
                    }
                })
                .await;
            });
        }
        // What the user saved last must reach the disk. A password store that waits for an
        // answer of the user must not keep the program open.
        self.password_worker.finish(Duration::from_secs(3));
        self.store_worker.finish(Duration::from_secs(6));
        self.clipboard_worker.finish(Duration::from_secs(1));
    }
}
