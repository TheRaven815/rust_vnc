//! Hybrid multi-session, multi-window GPU VNC Viewer (`winit` + `wgpu` + `egui` — P4).
//!
//! - Shared `wgpu::Device` / `wgpu::Queue` across Main, Settings and Detached Session windows +
//!   `MultiSurface` per-monitor windows (`P4.2.2` / `P4.2.3`)
//! - `RealVNC` Connect-style Address Book with cached SQLite PNG thumbnails (`P4.1.2`)
//! - `rfb-ipc::EventBus` UI <-> Core event separation & single-instance wakeup (`P4.1.1` / `P4.1.5`)
//! - Auto-hide/pinnable floating toolbar, F8 menu, Keyboard Grab, Auto-Reconnect, File Manager,
//!   Chat, Audio, Screen Recorder, Annotation overlay, and XVP Power controls (`P4.2` / `P4.3`)

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rfb_client::{
    ClipboardConfig, QueueSender, SessionConfig, SessionEvent, SessionHandle, SessionInput,
    SharedFramebuffer, SqliteTrustStore, default_pseudo_encodings, emit_session_event_on_bus,
};
use rfb_config::{
    AppPaths, AppStore, BookmarkEntry, ConfigError, ConfigPriority, ConfigRegistry,
    ConnectCredentialLookup, CredentialManager, DiagnosticsBundleInput, MasterPasswordVault,
    MigrationReport, OsKeyringStore, PreparedPasswordChange, PreparedVaultInit, RecentEntry,
    SecretBackend, TofuIdentityRecord, UnencryptedApprovalRecord, UnlockedVaultData,
    VncConnectionFile, WindowPlacement, canonical_host_port, decode_rgba_png,
    encode_rgba_thumbnail_png, format_vnc_file, parse_vnc_file, write_redacted_diagnostics_zip,
};
use rfb_core::{
    CloseReason, Encoding, EncodingId, PseudoEncoding, TextChatPayload, branding, pointer_buttons,
};
use rfb_crypto::{
    EncryptionLevel, SecVerifier, SecurityPolicy, TrustDecision, VerificationCallback,
    VerificationPrompt,
};
use rfb_decode::{QualityMode, QualityProfile, QualityTier};
use rfb_framebuffer::OutputPixelOrder;
use rfb_hardening::HardeningReport;
use rfb_ipc::logging::{MemoryLogBuffer, current_hostname};
use rfb_ipc::{
    ConnectStage, CoreEvent, EventBus, SingleInstanceGuard, generate_windows_registration_reg,
    parse_file_uri, parse_vnc_uri, start_primary_instance,
};
use rfb_platform::{GrabError, GrabbedKey, SystemKeyGrab};
use rfb_transport::{
    DiscoveredServer, ProxyConfig, ReverseListener, ReverseListenerConfig, parse_target,
};
use tokio::runtime::Handle as RuntimeHandle;
use tokio_util::sync::CancellationToken;
use winit::application::ApplicationHandler;
use winit::dpi::{LogicalSize, PhysicalPosition};
use winit::event::{ElementState, Modifiers, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{Key, NamedKey as WinitNamedKey};
#[cfg(windows)]
use winit::platform::windows::{IconExtWindows, WindowAttributesExtWindows, WindowExtWindows};
use winit::window::{
    Fullscreen, Icon as WinitIcon, Theme as WinitTheme, Window, WindowAttributes, WindowId,
};
use zeroize::{Zeroize, Zeroizing};

use crate::address_book::{
    AddressBookActions, AddressBookState, AddressBookView, QUICK_PASSWORD_EDIT_ID,
    render_address_book,
};
use crate::annotation::AnnotationState;
use crate::audio::AudioEngine;
use crate::background::Worker;
use crate::clipboard::{ClipboardRecipientInfo, LocalClipboard, select_clipboard_recipient};
use crate::dialogs::{
    AuthDialogAction, AuthDialogState, ConnectingEntry, UpdateDialogAction, UpdateDialogState,
    VaultUnlockDialogAction, VaultUnlockDialogState, VaultUnlockPurpose, clear_password_edit_state,
    render_auth_dialog, render_connecting_modal, render_security_prompt_modal_with_queue,
    render_update_dialog, render_vault_unlock_dialog,
};
use crate::file_manager::FileManagerState;
use crate::i18n::{Locale, TextKey, t, tr};
use crate::inbound_ui::{InboundServerState, render_inbound_approval_modal};
use crate::input::{KeyboardState, ScrollAccumulator, extended_mouse_button_bit, mouse_button_bit};
use crate::recorder::RecorderConfig;
use crate::screen_copy::ScreenCopy;
use crate::session_state::{
    ChatMessage, MonitorSelection, PendingRedirect, ReconnectState, ScalingMode, SessionTab,
    ViewportLayout, apply_bump_scroll, current_hms_string, layout_viewport_to_framebuffer,
};
use crate::session_ui::{SessionUiActions, paint_session_cursor, render_session_view};
use crate::settings_ui::{
    AboutActions, KnownServerRemoval, PasswordStorageView, SettingsActions, SettingsDialogState,
    SettingsView, VaultSettingsAction, VaultStatus, render_about_modal, render_settings_page,
};
use crate::theme::{
    AppPalette, ThemePreference, ToolbarIcon, apply_theme, paint_status_dot, tiny_icon_button,
};
use crate::tray::{AppTray, TrayAction};
use crate::updater::{
    ApplyOutcome, AvailableUpdate, StagedUpdate, UpdateCheckResult, apply_staged_update,
    check_for_updates, download_update, open_release_url, startup_update_check_enabled,
};

/// Embedded 64×64 RGBA PNG application icon (filter-0) decoded at startup for OS windows.
const APP_ICON_PNG: &[u8] = include_bytes!("../../../packaging/assets/rustvnc-icon-64.png");
const ANIMATION_FRAME_INTERVAL: Duration = Duration::from_millis(16);

/// Decodes the embedded `RustVNC` application icon into a `winit` window icon.
fn load_app_window_icon() -> Option<WinitIcon> {
    let (w, h, rgba) = decode_rgba_png(APP_ICON_PNG).ok()?;
    WinitIcon::from_rgba(rgba, w, h).ok()
}

fn load_app_icon_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let (w, h, rgba) = decode_rgba_png(APP_ICON_PNG).ok()?;
    let img = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &rgba);
    Some(ctx.load_texture("app_logo_icon", img, egui::TextureOptions::LINEAR))
}

fn viewer_window_attributes() -> WindowAttributes {
    let attrs = Window::default_attributes().with_min_inner_size(LogicalSize::new(440.0, 320.0));
    let icon = load_app_window_icon();
    #[cfg(windows)]
    let attrs = {
        // Let Windows choose its taskbar size from the multi-resolution ICO in build.rs.
        // Builds without a Windows resource compiler still have the embedded PNG.
        let taskbar = WinitIcon::from_resource(1, None)
            .ok()
            .or_else(|| icon.clone());
        // Keep Explorer from querying the icon before WM_SETICON or during GPU setup.
        attrs
            .with_taskbar_icon(taskbar)
            .with_skip_taskbar(true)
            .with_visible(false)
    };
    attrs.with_window_icon(icon)
}

#[cfg(windows)]
fn show_initialized_window(window: &Window) {
    window.set_visible(true);
    window.set_skip_taskbar(false);
}

fn settings_window_title(locale: Locale) -> String {
    format!(
        "{} — {}",
        tr(locale, TextKey::SettingsTitle),
        branding::APP_DISPLAY_NAME
    )
}

/// Selectable RFB encoding preference presets (P1–P3 pure-Rust codecs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingPreset {
    /// Automatic modern order (`Tight/JPEG`, `ZRLE`, `CopyRect`, `Hextile`, `Zlib`, `TRLE`, `Raw`).
    Auto,
    /// Prefer `Tight (7)` + pure-Rust `JPEG`.
    Tight,
    /// Prefer `ZRLE (16)` tiled zlib compression.
    Zrle,
    /// Prefer `Zlib (6)` persistent stream compression.
    Zlib,
    /// Prefer `TRLE (15)` tiled RLE.
    Trle,
    /// Prefer `Hextile (5)` with `CopyRect` + `Raw` fallback.
    Hextile,
    /// Prefer `RRE (2)` with `CopyRect` + `Raw` fallback.
    Rre,
    /// Prefer `CopyRect (1)` + `Raw (0)`.
    CopyRect,
    /// Uncompressed `Raw (0)` only.
    Raw,
}

impl EncodingPreset {
    /// Localized human-readable label shown in dropdowns.
    #[must_use]
    pub const fn label(self, locale: Locale) -> &'static str {
        match self {
            Self::Auto => tr(locale, TextKey::PresetAuto),
            Self::Tight => tr(locale, TextKey::PresetTight),
            Self::Zrle => tr(locale, TextKey::PresetZrle),
            Self::Zlib => tr(locale, TextKey::PresetZlib),
            Self::Trle => tr(locale, TextKey::PresetTrle),
            Self::Hextile => tr(locale, TextKey::PresetHextile),
            Self::Rre => tr(locale, TextKey::PresetRre),
            Self::CopyRect => tr(locale, TextKey::PresetCopyRect),
            Self::Raw => tr(locale, TextKey::PresetRaw),
        }
    }

    /// Canonical storage key persisted in SQLite `app_settings`.
    #[must_use]
    pub const fn as_storage_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Tight => "tight",
            Self::Zrle => "zrle",
            Self::Zlib => "zlib",
            Self::Trle => "trle",
            Self::Hextile => "hextile",
            Self::Rre => "rre",
            Self::CopyRect => "copyrect",
            Self::Raw => "raw",
        }
    }

    /// Parses a persisted storage key back into [`EncodingPreset`].
    #[must_use]
    pub fn from_storage_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tight" => Self::Tight,
            "zrle" => Self::Zrle,
            "zlib" => Self::Zlib,
            "trle" => Self::Trle,
            "hextile" => Self::Hextile,
            "rre" => Self::Rre,
            "copyrect" => Self::CopyRect,
            "raw" => Self::Raw,
            _ => Self::Auto,
        }
    }

    /// Converts this preset into the RFB `SetEncodings` list (including P3/P4 pseudo-encodings).
    #[must_use]
    pub fn to_encoding_list(self) -> Vec<EncodingId> {
        if self == Self::Auto {
            return QualityProfile::for_tier(QualityTier::High)
                .to_set_encodings(&default_pseudo_encodings());
        }
        let mut list = match self {
            Self::Auto => unreachable!(),
            Self::Tight => vec![
                EncodingId::Encoding(Encoding::Tight),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Zrle),
                EncodingId::Encoding(Encoding::Raw),
                EncodingId::Pseudo(PseudoEncoding::jpeg_quality(7)),
                EncodingId::Pseudo(PseudoEncoding::compress_level(5)),
            ],
            Self::Zrle => vec![
                EncodingId::Encoding(Encoding::Zrle),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Zlib => vec![
                EncodingId::Encoding(Encoding::Zlib),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Trle => vec![
                EncodingId::Encoding(Encoding::Trle),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Hextile => vec![
                EncodingId::Encoding(Encoding::Hextile),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Rre => vec![
                EncodingId::Encoding(Encoding::Rre),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::CopyRect => vec![
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Raw => vec![EncodingId::Encoding(Encoding::Raw)],
        };
        list.extend(default_pseudo_encodings());
        list
    }
}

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
            Self::Remote => tr(locale, TextKey::CursorRemote),
            Self::Dot => tr(locale, TextKey::CursorDot),
            Self::Local => tr(locale, TextKey::CursorLocal),
        }
    }
}

/// Initial parameters used to populate the Quick Connect launcher or connect immediately.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct LaunchOptions {
    /// Target host string (e.g. `192.0.2.10` or `127.0.0.1:5900`).
    pub target: String,
    /// Optional username (`RA2`/`RA256`, `VeNCrypt` `Plain`, Apple `ARD`).
    pub username: String,
    /// Optional password (zeroized on drop; redacted in `Debug`).
    pub password: Zeroizing<String>,
    /// Encryption policy (`PreferOn`, `AlwaysMaximum`, etc.).
    pub encryption: EncryptionLevel,
    /// Outbound proxy URL (`direct`, `system`, `http://...`, `socks5://...`).
    pub proxy_setting: String,
    /// Whether to save password in the active credential store upon successful connection.
    pub remember_password: bool,
    /// Request a shared session in `ClientInit`.
    pub shared: bool,
    /// Open session in view-only mode.
    pub view_only: bool,
    /// Encoding preference preset.
    pub encoding: EncodingPreset,
    /// Initial quality mode.
    pub quality_mode: QualityMode,
    /// Initial scaling mode.
    pub scaling: ScalingMode,
    /// If `true`, initiate outbound connection immediately when the window opens.
    pub auto_connect: bool,
    /// If `true`, start Reverse VNC listener immediately when the window opens.
    pub auto_listen: bool,
    /// Local bind address for Reverse VNC listening mode.
    pub listen_bind: String,
    /// Username carried from a redirected session solely to prefill the credentials dialog if the
    /// new host asks for auth (never sent to the new server before user confirmation).
    pub(crate) redirect_prefill_username: Option<String>,
    /// Legacy `host:port` credential key that supplied `password` and should be migrated ONLY
    /// after authentication succeeds.
    pub(crate) legacy_key_to_migrate: Option<String>,
    /// Skip automatic credential-store lookup (e.g., user chose "continue without saved password",
    /// submitted the Auth dialog, or auto-reconnect is running).
    pub(crate) skip_credential_lookup: bool,
    /// Clear the quick-connect form password after this connection succeeds.
    pub(crate) clear_quick_form_password_on_success: bool,
}

impl fmt::Debug for LaunchOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchOptions")
            .field("target", &self.target)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("encryption", &self.encryption)
            .field("proxy_setting", &self.proxy_setting)
            .field("remember_password", &self.remember_password)
            .field("shared", &self.shared)
            .field("view_only", &self.view_only)
            .field("encoding", &self.encoding)
            .field("quality_mode", &self.quality_mode)
            .field("scaling", &self.scaling)
            .field("auto_connect", &self.auto_connect)
            .field("auto_listen", &self.auto_listen)
            .field("listen_bind", &self.listen_bind)
            .finish_non_exhaustive()
    }
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            username: String::new(),
            password: Zeroizing::new(String::new()),
            encryption: EncryptionLevel::PreferOn,
            proxy_setting: "direct".to_owned(),
            remember_password: false,
            shared: true,
            view_only: false,
            encoding: EncodingPreset::Auto,
            quality_mode: QualityMode::Auto,
            scaling: ScalingMode::Fit,
            auto_connect: false,
            auto_listen: false,
            listen_bind: format!("127.0.0.1:{}", branding::DEFAULT_REVERSE_PORT),
            redirect_prefill_username: None,
            legacy_key_to_migrate: None,
            skip_credential_lookup: false,
            clear_quick_form_password_on_success: false,
        }
    }
}

/// Builds clean [`LaunchOptions`] for an accepted `ClientRedirect (-311)` target.
///
/// The old session's password is NEVER carried over, and the old username is stored only in
/// `redirect_prefill_username` so it is not sent to the new server before user confirmation
/// (unless a password is already saved specifically for the new host and that account).
fn build_redirect_launch_options(
    session: &SessionTab,
    listen_bind: &str,
    new_host: &str,
    new_port: u16,
) -> LaunchOptions {
    let trimmed_user = session.username.trim();
    LaunchOptions {
        target: canonical_host_port(new_host, new_port),
        username: String::new(),
        password: Zeroizing::new(String::new()),
        encryption: session.encryption,
        proxy_setting: session.proxy_setting.clone(),
        remember_password: false,
        shared: session.shared,
        view_only: session.view_only,
        encoding: session.encoding,
        quality_mode: session.quality_mode,
        scaling: session.scaling,
        auto_connect: false,
        auto_listen: false,
        listen_bind: listen_bind.to_owned(),
        redirect_prefill_username: (!trimmed_user.is_empty()).then(|| trimmed_user.to_owned()),
        legacy_key_to_migrate: None,
        skip_credential_lookup: false,
        clear_quick_form_password_on_success: false,
    }
}

/// Outcome of applying a [`ConnectCredentialLookup`] to [`LaunchOptions`].
#[derive(Debug, PartialEq, Eq)]
enum CredentialPrefillOutcome {
    /// Proceed with connecting using the (possibly updated) options.
    Proceed,
    /// Master Password vault is locked; ask the user to unlock or continue without.
    NeedsVaultUnlock,
    /// Non-fatal read error; show warning and still proceed with connecting.
    ProceedWithWarning(String),
}

/// Applies the result of a credential store lookup to `opts` before dialing.
fn apply_credential_lookup_to_launch_options(
    opts: &mut LaunchOptions,
    lookup: ConnectCredentialLookup,
    is_redirect: bool,
    locale: Locale,
) -> CredentialPrefillOutcome {
    match lookup {
        ConnectCredentialLookup::Found {
            password,
            resolved_username,
            legacy_key_to_migrate,
        } => {
            opts.password = password;
            if is_redirect {
                if let Some(user) = opts.redirect_prefill_username.take().or(resolved_username) {
                    opts.username = user;
                }
            } else if opts.username.trim().is_empty()
                && let Some(user) = resolved_username
            {
                opts.username = user;
            }
            opts.remember_password = true;
            opts.legacy_key_to_migrate = legacy_key_to_migrate;
            CredentialPrefillOutcome::Proceed
        }
        ConnectCredentialLookup::NotFound | ConnectCredentialLookup::Ambiguous => {
            CredentialPrefillOutcome::Proceed
        }
        ConnectCredentialLookup::VaultLocked => CredentialPrefillOutcome::NeedsVaultUnlock,
        ConnectCredentialLookup::ReadError(err) => {
            CredentialPrefillOutcome::ProceedWithWarning(format!(
                "{}: {}",
                t(
                    locale,
                    "Kayıtlı parola okunamadı",
                    "Could not read saved password"
                ),
                format_vault_error(locale, &err)
            ))
        }
    }
}

/// Formats a credential/vault error into a clear, localized message without ever exposing secrets.
fn format_vault_error(locale: Locale, err: &ConfigError) -> String {
    match err {
        ConfigError::VaultWrongPasswordOrCorrupt => t(
            locale,
            "Ana parola yanlış veya kasa dosyası bozulmuş.",
            "Wrong master password or damaged vault file.",
        )
        .to_owned(),
        ConfigError::VaultNotFound => {
            t(locale, "Kasa dosyası bulunamadı.", "Vault file not found.").to_owned()
        }
        ConfigError::VaultAlreadyExists => t(
            locale,
            "Kasa dosyası zaten mevcut.",
            "A vault file already exists.",
        )
        .to_owned(),
        ConfigError::VaultUnsupportedVersion(v) => match locale {
            Locale::Tr => format!("Desteklenmeyen kasa sürümü ({v})."),
            Locale::En => format!("Unsupported vault file version ({v})."),
        },
        ConfigError::VaultInvalidParameters(detail) => match locale {
            Locale::Tr => format!("Geçersiz kasa dosyası veya parametreleri: {detail}"),
            Locale::En => format!("Invalid vault file or parameters: {detail}"),
        },
        ConfigError::VaultExternallyChanged => t(
            locale,
            "Kasa başka bir örnek tarafından değiştirildi veya silindi; kilidi yeniden açın.",
            "Vault was modified or wiped by another process; please unlock it again.",
        )
        .to_owned(),
        ConfigError::VaultLocked => t(
            locale,
            "Ana Parola Kasası kilitli.",
            "Master Password Vault is locked.",
        )
        .to_owned(),
        ConfigError::RememberPasswordsDisabled => t(
            locale,
            "Parola kaydetme yapılandırma ile devre dışı bırakılmış.",
            "Saving passwords is disabled by configuration.",
        )
        .to_owned(),
        ConfigError::KeyringUnavailable(_) => t(
            locale,
            "OS Anahtarlığı servisi kullanılamıyor.",
            "OS Keyring service is unavailable.",
        )
        .to_owned(),
        other => other.to_string(),
    }
}

/// Formats a cross-backend migration summary without ever including secrets.
fn format_migration_report(locale: Locale, report: &MigrationReport) -> String {
    if report.failed.is_empty() {
        match locale {
            Locale::Tr => format!("{} parola taşındı ve doğrulandı.", report.moved),
            Locale::En => format!("Moved and verified {} password(s).", report.moved),
        }
    } else {
        let failed_list: Vec<String> = report
            .failed
            .iter()
            .map(|f| format!("{} ({})", f.target_label, f.reason))
            .collect();
        match locale {
            Locale::Tr => format!(
                "{} parola taşındı; {} başarısız (tekrar denenebilir): {}",
                report.moved,
                report.failed.len(),
                failed_list.join(", ")
            ),
            Locale::En => format!(
                "Moved {} password(s); {} failed (safe to retry): {}",
                report.moved,
                report.failed.len(),
                failed_list.join(", ")
            ),
        }
    }
}

/// New connection handles transferred into an existing [`SessionTab`] upon reconnect/redirect.
struct SessionReplacement {
    info: rfb_client::SessionInfo,
    framebuffer: Arc<SharedFramebuffer>,
    input_tx: QueueSender<SessionInput>,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<CloseReason>,
    session_pw: Option<Zeroizing<String>>,
}

/// Replaces all live connection fields on an existing [`SessionTab`] after a redirect or reconnect,
/// ensuring the prior connection is cancelled and stale metadata/passwords never survive.
fn apply_replaced_session_fields(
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
    tab.thumbnail_saved = false;
    tab.remote_cursor_pos = None;
    tab.server_cursor_pos = None;
    tab.remote_cursor_shape = None;
    tab.cursor_texture = None;
    tab.file_manager.reset_remote_session();
    tab.connection_gen
}

/// Produces a safe Unicode filename stem for exporting a `.vnc` profile without turning all
/// non-ASCII letters into `_` (which would cause names like "Şube" and "Çube" to collide).
fn sanitize_vnc_export_stem(name: &str) -> String {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = stem.trim_matches(|c| c == '.' || c == ' ').to_owned();
    let stem = trimmed;
    let upper = stem.to_ascii_uppercase();
    let reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if stem.is_empty() || reserved {
        format!("profile_{stem}")
    } else {
        stem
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
    /// Independent detached session OS window (`P4.2.2`).
    DetachedSession { session_id: u64 },
    /// Per-monitor window spawned via `MultiSurface` (`P4.2.3`).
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

/// Shared GPU adapter & device reused across all main and detached OS windows.
struct GpuShared {
    instance: wgpu::Instance,
    adapter: wgpu::Adapter,
    device: wgpu::Device,
    queue: wgpu::Queue,
}

impl GpuShared {
    fn initialize(
        event_loop: &ActiveEventLoop,
        rt_handle: &RuntimeHandle,
        window: &Arc<Window>,
    ) -> Result<(Self, wgpu::Surface<'static>), String> {
        let try_backends = |backends| {
            let mut descriptor = wgpu::InstanceDescriptor::new_with_display_handle(Box::new(
                event_loop.owned_display_handle(),
            ));
            descriptor.backends = backends;
            let instance = wgpu::Instance::new(descriptor);
            let surface = instance
                .create_surface(Arc::clone(window))
                .map_err(|e| format!("failed to create wgpu surface: {e}"))?;
            let adapter = rt_handle
                .block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
                    power_preference: wgpu::PowerPreference::HighPerformance,
                    compatible_surface: Some(&surface),
                    force_fallback_adapter: false,
                    apply_limit_buckets: false,
                }))
                .map_err(|e| format!("no compatible GPU adapter found: {e}"))?;
            let (device, queue) = rt_handle
                .block_on(adapter.request_device(&wgpu::DeviceDescriptor::default()))
                .map_err(|e| format!("failed to request GPU device: {e}"))?;
            let gpu = Self {
                instance,
                adapter,
                device,
                queue,
            };
            Ok((gpu, surface))
        };

        let available = wgpu::Instance::enabled_backend_features();
        if let Some(requested) = wgpu::Backends::from_env().filter(|b| b.intersects(available)) {
            return try_backends(requested);
        }
        // Avoid probing the Vulkan loader on Windows when native DX12 is available.
        // Let wgpu compare all adapters if DX12 offers only software rendering.
        #[cfg(windows)]
        if available.contains(wgpu::Backends::DX12) {
            match try_backends(wgpu::Backends::DX12) {
                Ok((gpu, surface))
                    if gpu.adapter.get_info().device_type != wgpu::DeviceType::Cpu =>
                {
                    return Ok((gpu, surface));
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::debug!(target: "Viewer", %err, "DX12 unavailable, trying other GPU backends");
                    return try_backends(available - wgpu::Backends::DX12);
                }
            }
        }
        try_backends(available)
    }
}

struct FbTexture {
    texture: wgpu::Texture,
    id: egui::TextureId,
    size: (u16, u16),
    generation: u64,
}

const fn texture_extent(width: u16, height: u16) -> wgpu::Extent3d {
    wgpu::Extent3d {
        width: width as u32,
        height: height as u32,
        depth_or_array_layers: 1,
    }
}

struct WindowSurface {
    window: Arc<Window>,
    surface: wgpu::Surface<'static>,
    surface_config: wgpu::SurfaceConfiguration,
    egui_ctx: egui::Context,
    egui_state: egui_winit::State,
    egui_renderer: egui_wgpu::Renderer,
    repaint_at: Option<Instant>,
    fb_textures: HashMap<u64, FbTexture>,
    screen_copy: ScreenCopy,
    thumbnails: HashMap<String, egui::TextureHandle>,
    app_icon_tex: Option<egui::TextureHandle>,
    role: WindowRole,
    modifiers: Modifiers,
    multi_pan: egui::Vec2,
}

impl WindowSurface {
    fn new(
        event_loop: &ActiveEventLoop,
        rt_handle: &RuntimeHandle,
        shared: &mut Option<GpuShared>,
        window: Arc<Window>,
        role: WindowRole,
        dark_mode: bool,
    ) -> Result<Self, String> {
        let surface = if let Some(gpu) = shared.as_ref() {
            gpu.instance
                .create_surface(Arc::clone(&window))
                .map_err(|e| format!("failed to create wgpu surface: {e}"))?
        } else {
            let (gpu, surface) = GpuShared::initialize(event_loop, rt_handle, &window)?;
            let adapter_info = gpu.adapter.get_info();
            tracing::debug!(target: "Viewer", adapter = %adapter_info.name, backend = ?adapter_info.backend, "Selected GPU adapter");
            *shared = Some(gpu);
            surface
        };
        let gpu = shared
            .as_ref()
            .ok_or_else(|| "GPU shared state missing".to_owned())?;

        let phys = window.inner_size();
        let caps = surface.get_capabilities(&gpu.adapter);
        let surface_format = egui_wgpu::preferred_framebuffer_format(&caps.formats)
            .map_err(|e| format!("failed to select framebuffer format: {e}"))?;
        tracing::debug!(target: "Viewer", ?surface_format, "Selected framebuffer format");

        let surface_config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format: surface_format,
            color_space: wgpu::SurfaceColorSpace::Auto,
            width: phys.width.max(1),
            height: phys.height.max(1),
            present_mode: wgpu::PresentMode::Fifo,
            alpha_mode: caps
                .alpha_modes
                .first()
                .copied()
                .unwrap_or(wgpu::CompositeAlphaMode::Auto),
            view_formats: Vec::new(),
            desired_maximum_frame_latency: 2,
        };
        surface.configure(&gpu.device, &surface_config);
        let egui_ctx = egui::Context::default();
        crate::theme::configure_fonts(&egui_ctx);
        let _ = apply_theme(&egui_ctx, dark_mode);
        #[allow(clippy::cast_possible_truncation)]
        let pixels_per_point = window.scale_factor() as f32;
        let egui_state = egui_winit::State::new(
            egui_ctx.clone(),
            egui::ViewportId::ROOT,
            &window,
            Some(pixels_per_point),
            None,
            None,
        );
        let egui_renderer = egui_wgpu::Renderer::new(
            &gpu.device,
            surface_format,
            egui_wgpu::RendererOptions {
                dithering: false,
                ..Default::default()
            },
        );

        let app_icon_tex = load_app_icon_texture(&egui_ctx);

        #[cfg(windows)]
        show_initialized_window(&window);

        Ok(Self {
            window,
            surface,
            surface_config,
            egui_ctx,
            egui_state,
            egui_renderer,
            repaint_at: None,
            fb_textures: HashMap::new(),
            screen_copy: ScreenCopy::default(),
            thumbnails: HashMap::new(),
            app_icon_tex,
            role,
            modifiers: Modifiers::default(),
            multi_pan: egui::Vec2::ZERO,
        })
    }

    fn resize_surface(&mut self, device: &wgpu::Device, width: u32, height: u32) {
        if (width, height) == (self.surface_config.width, self.surface_config.height) {
            return;
        }
        self.surface_config.width = width;
        self.surface_config.height = height;
        self.surface.configure(device, &self.surface_config);
    }

    fn sync_framebuffer_texture(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        session_id: u64,
        fb: &SharedFramebuffer,
    ) -> Option<(egui::TextureId, u16, u16)> {
        let known = self
            .fb_textures
            .get(&session_id)
            .map(|t| (t.size, t.generation));
        // The screen is locked only inside `read`, not during the upload.
        if self.screen_copy.read(fb, known) {
            let size = self.screen_copy.size;
            if known.is_none_or(|(old_size, _)| old_size != size) {
                let texture = device.create_texture(&wgpu::TextureDescriptor {
                    label: Some("rfb_framebuffer"),
                    size: texture_extent(size.0, size.1),
                    mip_level_count: 1,
                    sample_count: 1,
                    dimension: wgpu::TextureDimension::D2,
                    // egui expects gamma-encoded bytes without sRGB decoding on sampling.
                    format: wgpu::TextureFormat::Rgba8Unorm,
                    usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
                    view_formats: &[],
                });
                let view = texture.create_view(&wgpu::TextureViewDescriptor::default());
                let id = self.egui_renderer.register_native_texture(
                    device,
                    &view,
                    wgpu::FilterMode::Linear,
                );
                let created = FbTexture {
                    texture,
                    id,
                    size,
                    generation: 0,
                };
                if let Some(old) = self.fb_textures.insert(session_id, created) {
                    self.egui_renderer.free_texture(&old.id);
                }
            }
            if let Some(fb_tex) = self.fb_textures.get_mut(&session_id) {
                for (area, pixels) in self.screen_copy.areas() {
                    queue.write_texture(
                        wgpu::TexelCopyTextureInfo {
                            texture: &fb_tex.texture,
                            mip_level: 0,
                            origin: wgpu::Origin3d {
                                x: u32::from(area.x),
                                y: u32::from(area.y),
                                z: 0,
                            },
                            aspect: wgpu::TextureAspect::All,
                        },
                        pixels,
                        wgpu::TexelCopyBufferLayout {
                            offset: 0,
                            bytes_per_row: Some(u32::from(area.width) * 4),
                            rows_per_image: Some(u32::from(area.height)),
                        },
                        texture_extent(area.width, area.height),
                    );
                }
                fb_tex.generation = self.screen_copy.generation;
            }
        }

        self.fb_textures
            .get(&session_id)
            .map(|t| (t.id, t.size.0, t.size.1))
    }

    fn show_thumbnails(&mut self, images: Vec<(String, egui::ColorImage)>) {
        self.thumbnails = images
            .into_iter()
            .map(|(id, image)| {
                let name = format!("thumb_{id}");
                let texture = self
                    .egui_ctx
                    .load_texture(name, image, egui::TextureOptions::LINEAR);
                (id, texture)
            })
            .collect();
    }
}

/// Reads and decodes the previews of the address book.
fn load_thumbnails(store: &AppStore) -> Vec<(String, egui::ColorImage)> {
    store
        .list_thumbnails()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(id, png)| {
            let (w, h, rgba) = decode_rgba_png(&png).ok()?;
            let size = [w as usize, h as usize];
            Some((id, egui::ColorImage::from_rgba_unmultiplied(size, &rgba)))
        })
        .collect()
}

/// Saves a preview of `screen` for the address book entries of `host:port`.
fn save_thumbnail(store: &AppStore, screen: &SharedFramebuffer, host: &str, port: u16) {
    let Some((w, h, rgba)) = screen.snapshot_rgba() else {
        return;
    };
    let saved = encode_rgba_thumbnail_png(u32::from(w), u32::from(h), &rgba, 320, 180)
        .and_then(|png| store.save_thumbnail_for_target(host, port, &png));
    if let Err(err) = saved {
        tracing::warn!(target: "Viewer", %err, "Failed to save session thumbnail");
    }
}

/// Servers whose identity or security exceptions are remembered.
#[derive(Default)]
struct KnownServers {
    identities: Vec<TofuIdentityRecord>,
    unencrypted_approvals: Vec<UnencryptedApprovalRecord>,
    /// Hosts known only from encrypted sessions.
    encrypted_only: Vec<String>,
}

impl KnownServers {
    fn load(store: &AppStore) -> Self {
        let identities = store.list_tofu_identities().unwrap_or_default();
        let unencrypted_approvals = store.list_unencrypted_approvals().unwrap_or_default();
        let mut encrypted_only = store.list_encrypted_hosts().unwrap_or_default();
        encrypted_only.retain(|host| {
            !identities
                .iter()
                .any(|id| id.host_port.eq_ignore_ascii_case(host))
                && !unencrypted_approvals
                    .iter()
                    .any(|u| u.host_port.eq_ignore_ascii_case(host))
        });
        Self {
            identities,
            unencrypted_approvals,
            encrypted_only,
        }
    }
}

/// The password store, which may wait for the user or a system service. It lives on its own
/// thread; the window works with [`CredentialStatus`].
struct PasswordStore {
    credentials: CredentialManager<OsKeyringStore>,
    store: Arc<AppStore>,
}

/// State of the password store after its last job.
#[derive(Debug, Clone, Copy)]
struct CredentialStatus {
    backend: SecretBackend,
    remember_passwords_allowed: bool,
    vault: VaultStatus,
    vault_timeout_secs: u64,
    auto_lock_deadline: Option<Instant>,
}

impl CredentialStatus {
    fn read(credentials: &mut CredentialManager<OsKeyringStore>) -> Self {
        let vault = if !credentials.vault_exists() {
            VaultStatus::NotCreated
        } else if credentials.vault_is_unlocked() {
            VaultStatus::Unlocked {
                entry_count: credentials.vault_entry_count(),
            }
        } else {
            VaultStatus::Locked
        };
        Self {
            backend: credentials.backend(),
            remember_passwords_allowed: credentials.remember_passwords_allowed(),
            vault,
            vault_timeout_secs: credentials.vault_timeout_secs(),
            auto_lock_deadline: credentials.auto_lock_deadline(),
        }
    }

    fn active_vault_is_locked(&self) -> bool {
        self.backend == SecretBackend::MasterVault && self.vault == VaultStatus::Locked
    }
}

/// Writes `bm` as a new `.vnc` profile and returns the message for the user.
fn export_vnc_profile(bm: &BookmarkEntry, locale: Locale) -> Result<String, String> {
    let paths = AppPaths::resolve_default().map_err(|err| {
        format!(
            "{}: {err}",
            t(
                locale,
                "Ayar klasörü bulunamadı",
                "Could not resolve config directory"
            )
        )
    })?;
    paths.ensure_dirs().map_err(|err| {
        format!(
            "{}: {err}",
            t(
                locale,
                ".vnc profil klasörü oluşturulamadı",
                "Failed to create .vnc profile directory"
            )
        )
    })?;
    let base = sanitize_vnc_export_stem(&bm.friendly_name);
    let first = paths.config_dir.join(format!("{base}.vnc"));
    let file_path = std::iter::once(first.clone())
        .chain((2..10_000).map(|n| paths.config_dir.join(format!("{base}_{n}.vnc"))))
        .find(|path| !path.exists())
        .unwrap_or(first);
    let vnc = VncConnectionFile {
        host: bm.host.clone(),
        port: Some(bm.port),
        friendly_name: Some(bm.friendly_name.clone()),
        username: bm.username.clone(),
        encryption: Some(bm.encryption.clone()),
        view_only: Some(bm.view_only),
        shared: Some(bm.shared),
        ..VncConnectionFile::default()
    };
    match std::fs::write(&file_path, format_vnc_file(&vnc, false)) {
        Ok(()) => Ok(format!(
            "{}: {}",
            t(locale, ".vnc profili kaydedildi", ".vnc profile exported"),
            file_path.display()
        )),
        Err(err) => Err(format!(
            "{}: {err}",
            t(
                locale,
                ".vnc profili kaydedilemedi",
                "Failed to export .vnc profile"
            )
        )),
    }
}

/// Limit for reading every known server.
const ALL_RECENTS: usize = 10_000;

/// Maximum time a background handshake waits for the user to answer a security prompt.
const SECURITY_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Pending interactive TOFU / MITM / Unencrypted security dialog awaiting user choice.
struct PendingSecurityPrompt {
    attempt_id: u64,
    prompt: VerificationPrompt,
    reply: tokio::sync::oneshot::Sender<TrustDecision>,
    deadline: Instant,
}

/// In-flight connection task metadata.
struct ConnectingTask {
    attempt_id: u64,
    replace_session_id: Option<u64>,
    target: String,
    stage: ConnectStage,
    cancel: CancellationToken,
}

/// Background Argon2id vault operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VaultOpKind {
    Create,
    UnlockForSettings,
    UnlockForModal,
    ChangeMasterPassword,
    /// Not a key derivation: passwords move to the other store.
    MovePasswords,
}

/// Output delivered from a background Argon2id worker thread.
enum VaultOpResult {
    Created(Result<PreparedVaultInit, ConfigError>),
    Unlocked(Result<UnlockedVaultData, ConfigError>),
    PasswordChanged(Result<PreparedPasswordChange, ConfigError>),
}

/// Pending action paused while the Master Password vault is locked.
enum PendingVaultAction {
    Connect(PendingConnect),
    Save(PasswordToSave),
}

/// Arguments of a connection that waits for the password store.
struct PendingConnect {
    opts: LaunchOptions,
    replace_session_id: Option<u64>,
    is_redirect: bool,
}

/// Password of a server for the active password store.
struct PasswordToSave {
    host: String,
    port: u16,
    username: Option<String>,
    password: Zeroizing<String>,
    legacy_key_to_migrate: Option<String>,
    target_display: String,
    /// Whether to tell the user that it was saved.
    announce: bool,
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
        session_id: u64,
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

/// Bridges `rfb-crypto`'s synchronous [`VerificationCallback`] to the `egui` modal queue
/// with cancellation and timeout so worker threads never stay blocked indefinitely.
#[derive(Debug)]
struct GuiVerificationCallback {
    proxy: EventLoopProxy<UserEvent>,
    rt_handle: RuntimeHandle,
    attempt_id: u64,
    cancel: CancellationToken,
    timeout: Duration,
}

fn wait_for_security_decision(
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

    let (bus, _cmd_rx) = EventBus::new(64, 256);
    let bus = Arc::new(bus);

    // Start single-instance local IPC listener (P4.1.5)
    let instance_guard = start_single_instance_listener(rt_handle, &proxy);

    let system_keys = SystemKeys::new(&proxy);

    let mut ab = AddressBookState::default();
    if !options.target.is_empty() {
        ab.direct_target.clone_from(&options.target);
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
            quick_form.quality_mode = match q.to_ascii_lowercase().as_str() {
                "high" => QualityMode::High,
                "medium" => QualityMode::Medium,
                "low" => QualityMode::Low,
                _ => QualityMode::Auto,
            };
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
        bus,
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
        available_update: None,
        staged_update: None,
        update_dialog: None,
        update_in_settings: false,
        startup_update_check: saved_startup_update,
        save_thumbnails: saved_save_thumbnails,
        startup_update_check_done: false,
        pending_exit_for_update: false,
        settings_dialog: SettingsDialogState::default(),
        about_open: false,
        placement_dirty_at: None,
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

fn open_persistent_store() -> (Arc<AppStore>, Option<String>) {
    let err_detail = match AppPaths::resolve_default() {
        Ok(paths) => match paths.ensure_dirs() {
            Ok(()) => match AppStore::open(&paths.sqlite_db_path()) {
                Ok(store) => return (Arc::new(store), None),
                Err(err) => err.to_string(),
            },
            Err(err) => err.to_string(),
        },
        Err(err) => err.to_string(),
    };
    tracing::warn!(
        target: "Viewer",
        %err_detail,
        "Falling back to in-memory SQLite store; changes will not persist across restarts"
    );
    let store = Arc::new(
        AppStore::open_in_memory()
            .unwrap_or_else(|err| panic!("in-memory SQLite initialization failed: {err}")),
    );
    let notice = format!(
        "Database unavailable ({err_detail}); running with temporary in-memory storage (changes will not be saved)."
    );
    (store, Some(notice))
}

/// Grab of system shortcuts for the window that has the keyboard focus.
struct SystemKeys {
    grab: SystemKeyGrab,
    window: Option<WindowId>,
    /// Set when the desktop cannot do it, so that it is not tried again and again.
    unsupported: bool,
    /// When to try again after a failure that may pass.
    retry_at: Option<Instant>,
}

impl SystemKeys {
    fn new(proxy: &EventLoopProxy<UserEvent>) -> Self {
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

    fn release_window(&mut self, id: WindowId) {
        if self.window == Some(id) {
            self.follow(None);
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
struct ViewerApp {
    rt_handle: RuntimeHandle,
    proxy: EventLoopProxy<UserEvent>,
    bus: Arc<EventBus>,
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
    available_update: Option<AvailableUpdate>,
    staged_update: Option<StagedUpdate>,
    update_dialog: Option<UpdateDialogState>,
    update_in_settings: bool,
    startup_update_check: bool,
    save_thumbnails: bool,
    startup_update_check_done: bool,
    pending_exit_for_update: bool,
    settings_dialog: SettingsDialogState,
    about_open: bool,
    placement_dirty_at: Option<Instant>,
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
    /// Runs `job` on the database thread, after the jobs that were given before, and `done` with
    /// its result on the window thread.
    fn store_job<R: Send + 'static>(
        &self,
        job: impl FnOnce(&AppStore) -> R + Send + 'static,
        done: impl FnOnce(&mut Self, R) + Send + 'static,
    ) {
        let proxy = self.proxy.clone();
        self.store_worker.run(move |store| {
            let result = job(store);
            send_apply(&proxy, move |app| done(app, result));
        });
    }

    /// Like [`Self::store_job`] for the password store.
    fn password_job<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut CredentialManager<OsKeyringStore>, &AppStore) -> R + Send + 'static,
        done: impl FnOnce(&mut Self, R) + Send + 'static,
    ) {
        let proxy = self.proxy.clone();
        self.password_worker.run(move |passwords| {
            let result = job(&mut passwords.credentials, &passwords.store);
            let status = CredentialStatus::read(&mut passwords.credentials);
            send_apply(&proxy, move |app| {
                app.credential_status = status;
                done(app, result);
            });
        });
    }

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

    /// Runs `export` in the background and shows its message.
    fn export_in_background(
        &self,
        export: impl FnOnce() -> Result<String, String> + Send + 'static,
    ) {
        self.background_job(export, |app, result| match result {
            Ok(note) => app.info_note = Some(note),
            Err(err) => app.last_error = Some(err),
        });
    }

    fn export_diagnostics_bundle(&self) {
        let locale = self.locale;
        let log_buf = self.log_buf.clone();
        let bookmarks = self.bookmarks.clone();
        let hardening_report_json = serde_json::to_string(&self.hardening_report).ok();
        self.export_in_background(move || {
            let paths = AppPaths::resolve_default()
                .map_err(|_| tr(locale, TextKey::ErrResolveDataDir).to_owned())?;
            let _ = paths.ensure_dirs();

            let mut reg = ConfigRegistry::with_standard_defaults();
            if let Ok(raw_toml) = std::fs::read_to_string(paths.config_toml_path()) {
                let _ = reg.load_toml_str(&raw_toml, ConfigPriority::UserSetting, "config.toml");
            }
            let config_summary = reg.export_user_toml().unwrap_or_default();

            let mut log_bytes = Vec::new();
            let _ = log_buf.snapshot_into(
                &mut log_bytes,
                &current_hostname(),
                branding::APP_NAME,
                std::process::id(),
            );
            let logs_text = String::from_utf8_lossy(&log_bytes).into_owned();
            let bookmarks_json =
                serde_json::to_string_pretty(&bookmarks).unwrap_or_else(|_| "[]".to_owned());

            let stamp = time::OffsetDateTime::now_utc().unix_timestamp();
            let out_path = paths
                .data_dir
                .join(format!("rustvnc-diagnostics-{stamp}.zip"));

            let input = DiagnosticsBundleInput {
                app_version: branding::APP_VERSION.to_owned(),
                os: std::env::consts::OS.to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
                hardening_report_json,
                config_summary,
                logs_text,
                bookmarks_json,
                build_features: vec![
                    format!("turbojpeg={}", cfg!(feature = "turbojpeg")),
                    format!("h264={}", cfg!(feature = "h264")),
                ],
            };

            match write_redacted_diagnostics_zip(&out_path, &input) {
                Ok(bytes) => Ok(format!(
                    "{}: {} ({bytes} B)",
                    t(
                        locale,
                        "Tanılama paketi oluşturuldu",
                        "Diagnostics bundle written"
                    ),
                    out_path.display()
                )),
                Err(err) => Err(format!(
                    "{}: {err}",
                    t(
                        locale,
                        "Tanılama paketi oluşturulamadı",
                        "Failed to export diagnostics"
                    )
                )),
            }
        });
    }

    fn is_dark(&self) -> bool {
        self.theme_pref.is_dark(self.system_theme)
    }

    fn palette(&self) -> AppPalette {
        AppPalette::for_mode(self.is_dark())
    }

    fn apply_theme_to_all_windows(&mut self) {
        let dark = self.is_dark();
        let win_theme = self.theme_pref.winit_theme();
        for surf in self.windows.values_mut() {
            surf.window.set_theme(win_theme);
            let _ = apply_theme(&surf.egui_ctx, dark);
            surf.window.request_redraw();
        }
    }

    fn persist_setting(&self, key: &'static str, value: &str) {
        self.persist_settings(vec![(key, value.to_owned())]);
    }

    fn persist_settings(&self, settings: Vec<(&'static str, String)>) {
        let proxy = self.proxy.clone();
        self.store_worker.run(move |store| {
            for (key, value) in settings {
                if let Err(err) = store.set_setting(key, &value) {
                    tracing::warn!(target: "Viewer", key, %err, "Failed to persist setting");
                    send_apply(&proxy, move |app| {
                        app.last_error = Some(format!(
                            "{} ({key}): {err}",
                            t(app.locale, "Ayar kaydedilemedi", "Failed to save setting")
                        ));
                    });
                }
            }
        });
    }

    fn persist_connection_defaults(&self) {
        let q = &self.quick_form;
        let quality = match q.quality_mode {
            QualityMode::High => "High",
            QualityMode::Medium => "Medium",
            QualityMode::Low => "Low",
            QualityMode::Auto | QualityMode::Custom => "Auto",
        };
        self.persist_settings(vec![
            ("default_encryption", format!("{:?}", q.encryption)),
            ("default_encoding", q.encoding.as_storage_str().to_owned()),
            ("default_quality", quality.to_owned()),
            ("default_scaling", q.scaling.to_bookmark_str()),
            ("default_proxy", q.proxy_setting.trim().to_owned()),
            ("default_shared", q.shared.to_string()),
            ("default_view_only", q.view_only.to_string()),
        ]);
    }

    fn export_uri_registration(&self) {
        let locale = self.locale;
        self.export_in_background(move || {
            let exe = std::env::current_exe()
                .map_err(|err| format!("Failed to locate executable: {err}"))?;
            let paths = AppPaths::resolve_default()
                .map_err(|err| format!("Failed to resolve config directory: {err}"))?;
            paths
                .ensure_dirs()
                .map_err(|err| format!("Failed to create config directory: {err}"))?;
            let reg = generate_windows_registration_reg(&exe.display().to_string());
            let reg_path = paths.config_dir.join("register_rustvnc.reg");
            match std::fs::write(&reg_path, reg) {
                Ok(()) => Ok(format!(
                    "{}: {}",
                    t(
                        locale,
                        "Kayıt dosyası oluşturuldu",
                        "Registration file written"
                    ),
                    reg_path.display()
                )),
                Err(err) => Err(format!(
                    "{}: {err}",
                    t(
                        locale,
                        "Kayıt dosyası yazılamadı",
                        "Failed to write registration file"
                    )
                )),
            }
        });
    }

    fn request_redraw_all(&self) {
        for surf in self.windows.values() {
            surf.window.request_redraw();
        }
    }

    fn save_main_window_placement(&self) {
        let Some(main_id) = self.main_window_id else {
            return;
        };
        let Some(surf) = self.windows.get(&main_id) else {
            return;
        };
        let maximized = surf.window.is_maximized();
        let scale = surf.window.scale_factor().max(0.5);
        let phys = surf.window.inner_size();
        let pos = surf
            .window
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
        self.store_worker.run(move |store| {
            let _ = store.save_window_placement("main", placement);
        });
    }

    fn shutdown_all(&mut self) {
        self.placement_dirty_at = None;
        self.save_main_window_placement();
        self.inbound_server.stop(&self.rt_handle);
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
        for mut s in self.sessions.drain(..) {
            if let Some(rec) = s.recorder.take() {
                let _ = rec.stop();
            }
            s.release_input();
            let _ = s.input_tx.send(SessionInput::Disconnect);
            s.cancel.cancel();
            if let Some(task) = s.task.take() {
                tasks.push(task);
            }
        }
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

    /// Reads the address book again.
    fn reload_store_lists(&self) {
        self.store_job(
            |store| {
                (
                    store.list_bookmarks().unwrap_or_default(),
                    store.list_recents(25).unwrap_or_default(),
                    KnownServers::load(store),
                    load_thumbnails(store),
                )
            },
            |app, (bookmarks, recents, known_servers, thumbnails)| {
                app.bookmarks = bookmarks;
                app.recents = recents;
                app.known_servers = known_servers;
                app.show_thumbnails(thumbnails);
            },
        );
    }

    fn reload_known_servers(&self) {
        self.store_job(KnownServers::load, |app, known| app.known_servers = known);
    }

    fn show_thumbnails(&mut self, images: Vec<(String, egui::ColorImage)>) {
        if let Some(main_id) = self.main_window_id
            && let Some(surf) = self.windows.get_mut(&main_id)
        {
            surf.show_thumbnails(images);
        }
    }

    fn enqueue_vault_unlock_action(&mut self, action: PendingVaultAction) {
        if self.vault_unlock_dialog.is_some() {
            self.pending_vault_queue.push_back(action);
            return;
        }
        self.open_vault_unlock_for(action);
    }

    fn open_vault_unlock_for(&mut self, action: PendingVaultAction) {
        let purpose = match &action {
            PendingVaultAction::Connect(PendingConnect { opts, .. }) => {
                VaultUnlockPurpose::Connect {
                    target: opts.target.clone(),
                }
            }
            PendingVaultAction::Save(save) => VaultUnlockPurpose::Save {
                target: save.target_display.clone(),
            },
        };
        self.pending_vault_action = Some(action);
        self.vault_unlock_dialog = Some(VaultUnlockDialogState {
            purpose,
            master_password: Zeroizing::new(String::new()),
            show_password: false,
            error: None,
            busy: false,
        });
        self.request_redraw_all();
    }

    fn drain_next_vault_unlock_action(&mut self) {
        while self.vault_unlock_dialog.is_none()
            && let Some(next) = self.pending_vault_queue.pop_front()
        {
            if self.credential_status.active_vault_is_locked() {
                self.open_vault_unlock_for(next);
                return;
            }
            self.execute_pending_vault_action(next);
        }
    }

    /// Continues requests that waited for the vault once nothing is left to unlock, for example
    /// after it was unlocked, wiped or replaced by the keyring in Settings.
    fn resume_after_vault_change(&mut self) {
        if self.vault_unlock_dialog.is_none() || self.credential_status.active_vault_is_locked() {
            return;
        }
        self.vault_unlock_dialog = None;
        if let Some(action) = self.pending_vault_action.take() {
            self.execute_pending_vault_action(action);
        }
        self.drain_next_vault_unlock_action();
    }

    /// Makes the result of a running unlock started from the modal irrelevant.
    fn abandon_modal_unlock(&mut self) {
        if self.vault_op_in_flight == Some(VaultOpKind::UnlockForModal) {
            self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
            self.vault_op_in_flight = None;
        }
    }

    fn execute_pending_vault_action(&mut self, action: PendingVaultAction) {
        match action {
            PendingVaultAction::Connect(PendingConnect {
                opts,
                replace_session_id,
                is_redirect,
            }) => {
                self.start_connect(opts, replace_session_id, is_redirect);
            }
            PendingVaultAction::Save(save) => self.save_password(save),
        }
    }

    /// Saves a password in the background; asks to unlock the vault if that is needed.
    fn save_password(&self, save: PasswordToSave) {
        self.password_job(
            move |credentials, store| {
                let result = credentials.save_after_connect(
                    &save.host,
                    save.port,
                    save.username.as_deref(),
                    save.password.as_str(),
                    save.legacy_key_to_migrate.as_deref(),
                    store,
                );
                (save, result)
            },
            |app, (save, result)| match result {
                Ok(Some(warn)) => {
                    app.info_note = Some(format!(
                        "{} ({}): {warn}",
                        t(
                            app.locale,
                            "Parola kaydedildi ancak eski kayıt silinemedi",
                            "Password saved, but removing old entry failed",
                        ),
                        save.target_display
                    ));
                }
                Ok(None) => {
                    if save.announce {
                        app.info_note = Some(format!(
                            "{}: {}",
                            t(app.locale, "Parola kaydedildi", "Password saved"),
                            save.target_display
                        ));
                    }
                }
                Err(ConfigError::VaultLocked) => {
                    app.enqueue_vault_unlock_action(PendingVaultAction::Save(PasswordToSave {
                        announce: true,
                        ..save
                    }));
                }
                Err(err) => {
                    app.last_error = Some(format!(
                        "{}: {}",
                        t(
                            app.locale,
                            "Parola kaydedilemedi",
                            "Could not save password"
                        ),
                        format_vault_error(app.locale, &err)
                    ));
                }
            },
        );
    }

    fn connect_from_bookmark(&mut self, bm: &BookmarkEntry) {
        let quality = match bm.quality.to_ascii_lowercase().as_str() {
            "high" => QualityMode::High,
            "medium" => QualityMode::Medium,
            "low" => QualityMode::Low,
            _ => QualityMode::Auto,
        };
        let opts = LaunchOptions {
            target: bm.target_string(),
            username: bm.username.clone().unwrap_or_default(),
            password: Zeroizing::new(String::new()),
            encryption: EncryptionLevel::parse(&bm.encryption).unwrap_or(EncryptionLevel::PreferOn),
            proxy_setting: self.quick_form.proxy_setting.clone(),
            remember_password: false,
            shared: bm.shared,
            view_only: bm.view_only,
            encoding: EncodingPreset::Auto,
            quality_mode: quality,
            scaling: ScalingMode::from_bookmark_str(&bm.scaling),
            auto_connect: false,
            auto_listen: false,
            listen_bind: self.quick_form.listen_bind.clone(),
            ..LaunchOptions::default()
        };
        self.start_connect(opts, None, false);
    }

    fn sanitize_external_encryption(
        &mut self,
        requested: Option<EncryptionLevel>,
        source_label: &str,
    ) -> EncryptionLevel {
        match requested {
            Some(EncryptionLevel::AlwaysOff) => {
                self.info_note = Some(format!(
                    "{} ({source_label})",
                    t(
                        self.locale,
                        "Uyarı: Harici profil/bağlantı şifrelemeyi kapatmak istedi (AlwaysOff); onaylı şifresiz geçişe (PreferOff) düşürüldü.",
                        "Warning: External profile/URI requested unencrypted mode (AlwaysOff); downgraded to PreferOff so confirmation is required.",
                    )
                ));
                EncryptionLevel::PreferOff
            }
            Some(other) => other,
            None => EncryptionLevel::PreferOn,
        }
    }

    fn handle_external_target(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        // 1. Check `rustvnc://` or `vnc://` URI
        if let Some(uri) = parse_vnc_uri(trimmed) {
            let requested_enc = uri.encryption.as_deref().and_then(EncryptionLevel::parse);
            let encryption = self.sanitize_external_encryption(requested_enc, "URI");
            let opts = LaunchOptions {
                target: uri.target_string(),
                username: uri.username.unwrap_or_default(),
                encryption,
                view_only: uri.view_only.unwrap_or(false),
                shared: uri.shared.unwrap_or(true),
                ..LaunchOptions::default()
            };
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
        let opts = if let Some(vnc) = profile {
            let requested_enc = vnc.encryption.as_deref().and_then(EncryptionLevel::parse);
            let encryption = self.sanitize_external_encryption(requested_enc, ".vnc");
            LaunchOptions {
                target: vnc.effective_target(),
                username: vnc.username.unwrap_or_default(),
                password: vnc
                    .password
                    .unwrap_or_else(|| Zeroizing::new(String::new())),
                encryption,
                view_only: vnc.view_only.unwrap_or(false),
                shared: vnc.shared.unwrap_or(true),
                ..LaunchOptions::default()
            }
        } else {
            LaunchOptions {
                target,
                ..LaunchOptions::default()
            }
        };
        self.start_connect(opts, None, false);
    }

    fn alloc_connect_attempt_id(&mut self) -> u64 {
        let id = self.next_connect_attempt_id;
        self.next_connect_attempt_id = self.next_connect_attempt_id.wrapping_add(1).max(1);
        id
    }

    fn is_attempt_active(&self, attempt_id: u64) -> bool {
        self.connecting.iter().any(|c| c.attempt_id == attempt_id)
            || self.reverse_connect_attempt_id == Some(attempt_id)
    }

    fn take_active_attempt(&mut self, attempt_id: u64) -> bool {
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

    fn dismiss_prompts_for_attempt(&mut self, attempt_id: u64) {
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

    fn prune_expired_prompts(&mut self) -> bool {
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

    fn cancel_connect_attempt(&mut self, attempt_id: u64) {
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

    fn start_connect(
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
            opts.target = uri.target_string();
            if opts.username.is_empty()
                && let Some(u) = uri.username
            {
                opts.username = u;
            }
            if let Some(enc) = uri.encryption.as_deref().and_then(EncryptionLevel::parse) {
                opts.encryption = self.sanitize_external_encryption(Some(enc), "URI");
            }
            if let Some(vo) = uri.view_only {
                opts.view_only = vo;
            }
            if let Some(sh) = uri.shared {
                opts.shared = sh;
            }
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
                    tr(self.locale, TextKey::ErrProxyPrefix)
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
        cfg.quality_mode = opts.quality_mode;
        cfg.output_order = OutputPixelOrder::Rgba8;

        let _ = self.bus.emit(CoreEvent::SessionConnecting {
            session_id,
            endpoint: target.clone(),
            stage: ConnectStage::ConnectingTcp,
        });

        let proxy = self.proxy.clone();
        let bus = Arc::clone(&self.bus);
        let cancel_msg = tr(self.locale, TextKey::ErrCancelledByUser).to_owned();
        self.rt_handle.spawn(async move {
            let _ = proxy.send_event(UserEvent::ConnectStageChanged {
                attempt_id,
                stage: ConnectStage::Authenticating,
            });
            let _ = bus.emit(CoreEvent::SessionConnecting {
                session_id,
                endpoint: target.clone(),
                stage: ConnectStage::Authenticating,
            });

            let result = tokio::select! {
                () = cancel_bg.cancelled() => {
                    let _ = proxy.send_event(UserEvent::ConnectFailed {
                        attempt_id,
                        session_id,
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
                        session_id,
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
    fn toggle_reverse_listen(&mut self) {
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
            self.last_error = Some(tr(self.locale, TextKey::ErrReverseBindEmpty).to_owned());
            return;
        }

        let listener_attempt_id = self.alloc_connect_attempt_id();
        let cancel = CancellationToken::new();
        let cancel_bg = cancel.clone();
        self.listening_cancel = Some(cancel);
        self.reverse_connect_attempt_id = Some(listener_attempt_id);

        let proxy = self.proxy.clone();
        let bind_err_prefix = tr(self.locale, TextKey::ErrReverseBindFailed);
        let accept_err_prefix = tr(self.locale, TextKey::ErrReverseAcceptFailed);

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

    fn handle_reverse_accepted(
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
        cfg.output_order = OutputPixelOrder::Rgba8;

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
                        session_id,
                        opts,
                        reason: err.close_reason(),
                        detail: err.to_string(),
                        replace_session_id: None,
                    });
                }
            }
        });
    }

    fn start_mdns_scan(&mut self) {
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

    fn start_update_check(&mut self, silent: bool) {
        if self.update_checking {
            if !silent && self.update_dialog.is_none() {
                self.update_dialog = Some(UpdateDialogState::Checking);
            }
            return;
        }
        self.update_checking = true;
        if !silent {
            self.update_dialog = Some(UpdateDialogState::Checking);
        }
        let proxy = self.proxy.clone();
        self.rt_handle.spawn(async move {
            let result = check_for_updates(branding::GITHUB_REPO).await;
            let _ = proxy.send_event(UserEvent::UpdateCheckFinished { silent, result });
        });
        self.request_redraw_all();
    }

    fn start_update_download(&mut self, update: AvailableUpdate) {
        let total = update
            .asset
            .as_ref()
            .map(|a| a.size_bytes)
            .filter(|&s| s > 0);
        self.update_dialog = Some(UpdateDialogState::Downloading {
            update: Box::new(update.clone()),
            downloaded: 0,
            total,
        });
        let proxy = self.proxy.clone();
        self.rt_handle.spawn(async move {
            let mut last_emit = Instant::now();
            let res = download_update(&update, |downloaded, total_bytes| {
                if downloaded == 0
                    || total_bytes.is_some_and(|t| downloaded >= t)
                    || last_emit.elapsed() >= Duration::from_millis(80)
                {
                    last_emit = Instant::now();
                    let _ = proxy.send_event(UserEvent::UpdateDownloadProgress {
                        downloaded,
                        total: total_bytes,
                    });
                }
            })
            .await;
            let _ = proxy.send_event(UserEvent::UpdateDownloadFinished(res));
        });
        self.request_redraw_all();
    }

    fn handle_update_dialog_action(&mut self, action: UpdateDialogAction) {
        match action {
            UpdateDialogAction::None => {}
            UpdateDialogAction::Close => {
                self.update_dialog = None;
            }
            UpdateDialogAction::CheckAgain => {
                self.start_update_check(false);
            }
            UpdateDialogAction::OpenReleasePage(url) => {
                if let Err(err) = open_release_url(&url) {
                    self.last_error = Some(err);
                }
            }
            UpdateDialogAction::Download => {
                if let Some(UpdateDialogState::Available(update)) = self.update_dialog.clone() {
                    self.start_update_download(*update);
                }
            }
            UpdateDialogAction::ApplyAndRestart => {
                if let Some(UpdateDialogState::ReadyToInstall { staged, .. }) =
                    self.update_dialog.clone()
                {
                    match apply_staged_update(&staged) {
                        Ok(ApplyOutcome::Restarting) => {
                            self.update_dialog = None;
                            self.pending_exit_for_update = true;
                        }
                        Ok(ApplyOutcome::SavedOnly(path)) => {
                            self.update_dialog = None;
                            self.info_note = Some(format!(
                                "{}: {}",
                                t(
                                    self.locale,
                                    "Güncelleme dosyası kaydedildi",
                                    "Update package saved"
                                ),
                                path.display()
                            ));
                        }
                        Err(err) => {
                            self.update_dialog = Some(UpdateDialogState::Error {
                                message: err,
                                release_url: self.available_update.as_ref().map_or_else(
                                    || branding::GITHUB_RELEASES_URL.to_owned(),
                                    |u| u.html_url.clone(),
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn attach_session(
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

        // Spawn event forwarder projecting into both `winit` event loop and `rfb-ipc::EventBus`.
        let proxy = self.proxy.clone();
        let bus = Arc::clone(&self.bus);
        let _ = bus.emit(CoreEvent::SessionConnected {
            session_id,
            desktop_name: info.desktop_name.clone(),
            width: info.width,
            height: info.height,
            security_detail: info.security_detail.clone(),
            encrypted: info.encrypted,
        });
        self.rt_handle.spawn(async move {
            while let Some(event) = event_rx.recv().await {
                emit_session_event_on_bus(&bus, session_id, &event);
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
            detached_window: None,
        };

        self.sessions.push(tab);
        self.active_tab = MainTab::Session(session_id);
        self.sync_clipboard_for_focused_session();
        self.request_redraw_all();
    }

    fn close_session(&mut self, session_id: u64) {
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

    fn remove_window(&mut self, wid: WindowId) {
        self.system_keys.release_window(wid);
        self.windows.remove(&wid);
        if self.focused_window == Some(wid) {
            self.focused_window = None;
        }
    }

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

    fn sync_clipboard_for_focused_session(&self) {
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
                    target: recon.target.clone(),
                    username: recon.username.clone(),
                    password: recon.password.clone(),
                    encryption: recon.encryption,
                    proxy_setting: recon.proxy_setting.clone(),
                    remember_password: false,
                    shared: recon.shared,
                    view_only: recon.view_only,
                    encoding: recon.encoding,
                    quality_mode: recon.quality_mode,
                    scaling: s.scaling,
                    auto_connect: false,
                    auto_listen: false,
                    listen_bind: self.quick_form.listen_bind.clone(),
                    skip_credential_lookup: true,
                    ..LaunchOptions::default()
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

    fn open_settings_window(&mut self, event_loop: &ActiveEventLoop) -> Result<(), String> {
        self.reload_known_servers();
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
            .with_inner_size(LogicalSize::new(720.0, 540.0))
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

    fn close_settings_window(&mut self) {
        if let Some(id) = self.settings_window_id.take() {
            if let Some(surf) = self.windows.get(&id) {
                self.settings_dialog.passwords.clear_secrets(&surf.egui_ctx);
            }
            self.settings_dialog.passwords.pending_wipe_confirm = false;
            self.settings_dialog.passwords.pending_backend_switch = None;
            self.settings_dialog.passwords.form_error = None;
            self.remove_window(id);
            self.settings_dialog.about_open = false;
            self.settings_dialog.pending_removal = None;
            // Keep any ongoing update accessible in the main window.
            self.update_in_settings = false;
            self.request_redraw_all();
        }
    }

    fn process_pending_window_ops(&mut self, event_loop: &ActiveEventLoop) {
        // 1. Detach tabs into independent OS windows (P4.2.2)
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

        // 2. Re-attach detached windows back into main window tabs (P4.2.2)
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

        // 3. MultiSurface: spawn one OS window per remote monitor (P4.2.3)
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

    #[allow(clippy::too_many_lines)]
    fn apply_session_ui_actions(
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
        if let Some(s) = self.sessions.iter_mut().find(|s| s.id == session_id) {
            if actions.reconnect_now
                && let Some(ref recon) = s.reconnect
            {
                reconnect_opts = Some((
                    LaunchOptions {
                        target: recon.target.clone(),
                        username: recon.username.clone(),
                        password: recon.password.clone(),
                        encryption: recon.encryption,
                        proxy_setting: recon.proxy_setting.clone(),
                        remember_password: false,
                        shared: recon.shared,
                        view_only: recon.view_only,
                        encoding: recon.encoding,
                        quality_mode: recon.quality_mode,
                        scaling: s.scaling,
                        auto_connect: false,
                        auto_listen: false,
                        listen_bind: self.quick_form.listen_bind.clone(),
                        skip_credential_lookup: true,
                        ..LaunchOptions::default()
                    },
                    false,
                ));
            }
            if actions.cancel_reconnect {
                s.reconnect = None;
            }
            if actions.toggle_fullscreen {
                s.fullscreen = !s.fullscreen;
                // Auto-grab keyboard shortcuts in fullscreen, release in windowed mode (P4.2.1)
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
                let sz = surf.window.inner_size();
                let w = u16::try_from(sz.width.clamp(320, 7680)).unwrap_or(1280);
                let h = u16::try_from(sz.height.clamp(240, 4320)).unwrap_or(720);
                let _ = s.input_tx.send(SessionInput::RequestDesktopSize {
                    width: w,
                    height: h,
                });
            }
            if let Some(combo) = actions.send_special_keys {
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
                let redirect_opts =
                    build_redirect_launch_options(s, &self.quick_form.listen_bind, &host, port);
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

        if clipboard_policy_changed {
            self.sync_clipboard_for_focused_session();
        }
        if let Some((opts, is_redirect)) = reconnect_opts {
            self.start_connect(opts, Some(session_id), is_redirect);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn apply_address_book_actions(&mut self, actions: AddressBookActions) {
        if actions.cycle_theme {
            self.theme_pref = self.theme_pref.next();
            self.persist_setting("theme", self.theme_pref.as_storage_str());
            self.apply_theme_to_all_windows();
        }
        if actions.open_about {
            self.about_open = true;
        }
        if actions.scan_mdns {
            self.start_mdns_scan();
        }
        if actions.toggle_listen {
            self.toggle_reverse_listen();
        }
        if actions.open_update_modal {
            self.update_in_settings = false;
            if let (Some(update), Some(staged)) =
                (self.available_update.clone(), self.staged_update.clone())
            {
                self.update_dialog = Some(UpdateDialogState::ReadyToInstall {
                    update: Box::new(update),
                    staged,
                });
            } else if let Some(update) = self.available_update.clone() {
                self.update_dialog = Some(UpdateDialogState::Available(Box::new(update)));
            } else {
                self.start_update_check(false);
            }
        }
        if actions.inbound.save_settings || actions.inbound.start_server {
            self.store_job(self.inbound_server.save_settings(), |app, saved| {
                if let Err(err) = saved {
                    app.inbound_server.last_error = Some(err);
                }
            });
        }
        if actions.inbound.start_server {
            self.inbound_server.start(&self.rt_handle);
        }
        if actions.inbound.stop_server {
            self.inbound_server.stop(&self.rt_handle);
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

    fn delete_bookmark(&self, id: String) {
        self.store_worker.run(move |store| {
            let _ = store.delete_bookmark(&id);
        });
        self.reload_store_lists();
    }

    fn spawn_vault_create(&mut self, master_password: Zeroizing<String>) {
        self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
        let generation = self.vault_op_generation;
        self.vault_op_in_flight = Some(VaultOpKind::Create);
        self.vault_error = None;
        self.vault_notice = None;
        let proxy = self.proxy.clone();
        self.rt_handle.spawn_blocking(move || {
            let res = MasterPasswordVault::prepare_initialize(master_password.as_str());
            drop(master_password);
            let _ = proxy.send_event(UserEvent::VaultOpFinished {
                generation,
                kind: VaultOpKind::Create,
                result: VaultOpResult::Created(res),
            });
        });
        self.request_redraw_all();
    }

    fn spawn_vault_unlock(&mut self, master_password: Zeroizing<String>, kind: VaultOpKind) {
        self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
        let generation = self.vault_op_generation;
        self.vault_op_in_flight = Some(kind);
        if kind == VaultOpKind::UnlockForSettings {
            self.vault_error = None;
            self.vault_notice = None;
        }
        let path = self.vault_path.clone();
        let proxy = self.proxy.clone();
        self.rt_handle.spawn_blocking(move || {
            let res = MasterPasswordVault::prepare_unlock(&path, master_password.as_str());
            drop(master_password);
            let _ = proxy.send_event(UserEvent::VaultOpFinished {
                generation,
                kind,
                result: VaultOpResult::Unlocked(res),
            });
        });
        self.request_redraw_all();
    }

    fn spawn_vault_change_password(
        &mut self,
        current: Zeroizing<String>,
        new_password: Zeroizing<String>,
    ) {
        self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
        let generation = self.vault_op_generation;
        self.vault_op_in_flight = Some(VaultOpKind::ChangeMasterPassword);
        self.vault_error = None;
        self.vault_notice = None;
        let path = self.vault_path.clone();
        let proxy = self.proxy.clone();
        self.rt_handle.spawn_blocking(move || {
            let res = MasterPasswordVault::prepare_change_master_password(
                &path,
                current.as_str(),
                new_password.as_str(),
            );
            drop(current);
            drop(new_password);
            let _ = proxy.send_event(UserEvent::VaultOpFinished {
                generation,
                kind: VaultOpKind::ChangeMasterPassword,
                result: VaultOpResult::PasswordChanged(res),
            });
        });
        self.request_redraw_all();
    }

    /// Starts a job that moves passwords or replaces the vault. Results of vault operations
    /// that are still running no longer count.
    fn begin_vault_change(&mut self, kind: Option<VaultOpKind>) -> u64 {
        self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
        self.vault_op_in_flight = kind;
        self.vault_op_generation
    }

    /// Ends operation `generation` unless a newer one took its place.
    fn end_vault_op(&mut self, generation: u64) {
        if self.vault_op_generation == generation {
            self.vault_op_in_flight = None;
        }
    }

    /// Shows the outcome of a vault job and continues what waited for it.
    fn finish_vault_change(&mut self, outcome: Result<Option<String>, ConfigError>) {
        match outcome {
            Ok(Some(notice)) => self.vault_notice = Some(notice),
            Ok(None) => {}
            Err(err) => self.vault_error = Some(format_vault_error(self.locale, &err)),
        }
        self.resume_after_vault_change();
    }

    fn switch_credential_backend(&mut self, target: SecretBackend, migrate_passwords: bool) {
        let generation = self.begin_vault_change(Some(VaultOpKind::MovePasswords));
        let bookmarks = self.bookmarks.clone();
        let shown_recents = self.recents.clone();
        self.password_job(
            move |credentials, store| {
                let report = if migrate_passwords {
                    let recents = store.list_recents(ALL_RECENTS).unwrap_or(shown_recents);
                    let from = credentials.backend();
                    Some(
                        credentials
                            .migrate_known_passwords(from, target, &bookmarks, &recents, store)?,
                    )
                } else {
                    None
                };
                credentials.set_backend(target, store)?;
                Ok(report)
            },
            move |app, switched: Result<_, ConfigError>| {
                app.end_vault_op(generation);
                let locale = app.locale;
                app.finish_vault_change(switched.map(|report| {
                    let msg = match target {
                        SecretBackend::OsKeyring => t(
                            locale,
                            "Etkin depo OS Anahtarlığı olarak değiştirildi.",
                            "Switched active backend to OS Keyring.",
                        ),
                        SecretBackend::MasterVault => t(
                            locale,
                            "Etkin depo Ana Parola Kasası olarak değiştirildi.",
                            "Switched active backend to Master Password Vault.",
                        ),
                    };
                    Some(match report {
                        Some(report) => {
                            format!("{msg} {}", format_migration_report(locale, &report))
                        }
                        None => msg.to_owned(),
                    })
                }));
            },
        );
    }

    fn apply_vault_settings_action(&mut self, action: VaultSettingsAction) {
        self.vault_error = None;
        match action {
            VaultSettingsAction::SwitchBackend {
                target,
                migrate_passwords,
            } => self.switch_credential_backend(target, migrate_passwords),
            VaultSettingsAction::MigratePasswords { from, to } => {
                let generation = self.begin_vault_change(Some(VaultOpKind::MovePasswords));
                let bookmarks = self.bookmarks.clone();
                let shown_recents = self.recents.clone();
                self.password_job(
                    move |credentials, store| {
                        let recents = store.list_recents(ALL_RECENTS).unwrap_or(shown_recents);
                        credentials.migrate_known_passwords(from, to, &bookmarks, &recents, store)
                    },
                    move |app, moved| {
                        app.end_vault_op(generation);
                        let locale = app.locale;
                        app.finish_vault_change(
                            moved.map(|report| Some(format_migration_report(locale, &report))),
                        );
                    },
                );
            }
            VaultSettingsAction::CreateVault { master_password } => {
                self.spawn_vault_create(master_password);
            }
            VaultSettingsAction::UnlockVault { master_password } => {
                self.spawn_vault_unlock(master_password, VaultOpKind::UnlockForSettings);
            }
            VaultSettingsAction::LockVault => {
                self.begin_vault_change(None);
                self.password_job(
                    |credentials, _| credentials.lock_vault(),
                    |app, ()| {
                        let notice = t(
                            app.locale,
                            "Kasa kilitlendi ve anahtar bellekten silindi.",
                            "Vault locked and key wiped from memory.",
                        );
                        app.finish_vault_change(Ok(Some(notice.to_owned())));
                    },
                );
            }
            VaultSettingsAction::ChangeMasterPassword {
                current,
                new_password,
            } => {
                self.spawn_vault_change_password(current, new_password);
            }
            VaultSettingsAction::SetTimeoutSecs(secs) => {
                self.password_job(
                    move |credentials, store| credentials.set_vault_timeout_secs(secs, store),
                    |app, changed| app.finish_vault_change(changed.map(|()| None)),
                );
            }
            VaultSettingsAction::WipeVault => {
                self.begin_vault_change(None);
                self.password_job(
                    |credentials, _| credentials.wipe_vault(),
                    |app, wiped| {
                        let notice = t(
                            app.locale,
                            "Ana Parola Kasası ve kayıtlı parolaları silindi.",
                            "Master Password Vault and its stored passwords were wiped.",
                        );
                        app.finish_vault_change(wiped.map(|()| Some(notice.to_owned())));
                    },
                );
            }
        }
        if self.vault_op_in_flight != Some(VaultOpKind::UnlockForModal)
            && let Some(ref mut dlg) = self.vault_unlock_dialog
        {
            dlg.busy = false;
        }
        self.request_redraw_all();
    }

    /// Hands the result of a key derivation to the password store. The operation stays in
    /// flight until the store has taken it over.
    fn commit_vault_op(&mut self, generation: u64, kind: VaultOpKind, result: VaultOpResult) {
        let notice = match kind {
            VaultOpKind::Create => t(
                self.locale,
                "Ana Parola Kasası oluşturuldu ve açıldı.",
                "Master Password Vault created and unlocked.",
            ),
            VaultOpKind::ChangeMasterPassword => t(
                self.locale,
                "Ana parola güncellendi.",
                "Master password updated.",
            ),
            _ => t(self.locale, "Kasa kilidi açıldı.", "Vault unlocked."),
        };
        self.password_job(
            move |credentials, _| match result {
                VaultOpResult::Created(prepared) => credentials.commit_vault_initialize(prepared?),
                VaultOpResult::Unlocked(data) => {
                    credentials.apply_vault_unlocked(data?);
                    Ok(())
                }
                VaultOpResult::PasswordChanged(prepared) => {
                    credentials.commit_vault_password_change(prepared?)
                }
            },
            move |app, committed| {
                if generation != app.vault_op_generation {
                    return;
                }
                app.vault_op_in_flight = None;
                if kind != VaultOpKind::UnlockForModal {
                    if committed.is_ok() {
                        app.vault_error = None;
                    }
                    app.finish_vault_change(committed.map(|()| Some(notice.to_owned())));
                } else if let Err(err) = committed {
                    let msg = format_vault_error(app.locale, &err);
                    if let Some(ref mut dlg) = app.vault_unlock_dialog {
                        dlg.busy = false;
                        dlg.error = Some(msg);
                    }
                } else {
                    app.vault_unlock_dialog = None;
                    if let Some(action) = app.pending_vault_action.take() {
                        app.execute_pending_vault_action(action);
                    }
                    app.drain_next_vault_unlock_action();
                }
            },
        );
    }

    fn apply_settings_actions(&mut self, actions: SettingsActions) {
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
        if actions.connection_defaults_changed {
            self.persist_connection_defaults();
            self.request_redraw_all();
        }
        if actions.export_uri_registration {
            self.export_uri_registration();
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
                            app.info_note =
                                Some(tr(app.locale, TextKey::SettingsThumbnailsCleared).to_owned());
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
        if actions.close {
            self.close_settings_window();
        }
    }

    fn apply_about_actions(&mut self, actions: AboutActions) {
        if actions.open_github
            && let Err(err) =
                open_release_url(&format!("https://github.com/{}", branding::GITHUB_REPO))
        {
            self.last_error = Some(err);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn render_window(&mut self, event_loop: &ActiveEventLoop, window_id: WindowId) {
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
        let mut about_actions = AboutActions::default();
        let mut session_actions: Option<(u64, SessionUiActions)> = None;
        let mut cancel_connect_attempt: Option<u64> = None;
        let mut security_decision = None;
        let mut auth_action = AuthDialogAction::None;
        let mut vault_unlock_action = VaultUnlockDialogAction::None;
        let mut update_action = UpdateDialogAction::None;
        let mut close_tab_id = None;

        let CredentialStatus {
            backend: active_backend,
            remember_passwords_allowed,
            vault: vault_status,
            vault_timeout_secs,
            ..
        } = self.credential_status;

        let prev_active_tab = self.active_tab;
        let ctx = &egui_ctx;
        let mut full_output = egui_ctx.run_ui(raw_input, |root_ui| match role {
            WindowRole::Main => {
                close_tab_id = render_session_tabs(
                    root_ui,
                    &self.sessions,
                    &mut self.active_tab,
                    locale,
                    &palette,
                );

                match self.active_tab {
                    MainTab::AddressBook => {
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
                            about_open: self.about_open,
                            listening_addr: self.listening_addr.as_deref(),
                            last_error: self.last_error.as_deref(),
                            info_note: self.info_note.as_deref(),
                            password_save_backend: remember_passwords_allowed
                                .then_some(active_backend),
                            locale,
                            theme_pref: self.theme_pref,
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
                    security_decision = render_security_prompt_modal_with_queue(
                        ctx,
                        &pending.prompt,
                        self.pending_prompts.len(),
                        locale,
                        &palette,
                    );
                }
                if self.inbound_server.pending_approval_count() > 0 {
                    render_inbound_approval_modal(ctx, &mut self.inbound_server, locale, &palette);
                }
                if !self.update_in_settings
                    && let Some(ref upd_state) = self.update_dialog
                {
                    update_action = render_update_dialog(ctx, upd_state, locale, &palette);
                }
                if self.about_open {
                    about_actions = render_about_modal(
                        ctx,
                        &mut self.about_open,
                        surf.app_icon_tex.as_ref(),
                        locale,
                        &palette,
                    );
                }
                if let Some((sid, _)) = &session_actions
                    && close_tab_id != Some(*sid)
                    && let Some(tab) = self.sessions.iter_mut().find(|s| s.id == *sid)
                {
                    apply_session_cursor(ctx, &surf.window, tab);
                }
            }
            WindowRole::Settings => {
                let view = SettingsView {
                    locale,
                    theme_pref: self.theme_pref,
                    palette: &palette,
                    startup_update_check: self.startup_update_check,
                    save_thumbnails: self.save_thumbnails,
                    update_checking: self.update_checking,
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
                let can_escape = !self.settings_dialog.about_open
                    && update.is_none()
                    && !egui::Popup::is_any_open(ctx)
                    && !ctx.egui_wants_keyboard_input();
                settings_actions = render_settings_page(
                    root_ui,
                    &mut self.settings_dialog,
                    &mut self.quick_form,
                    &view,
                );
                if let Some(state) = update {
                    update_action = render_update_dialog(ctx, state, locale, &palette);
                }
                if self.settings_dialog.about_open {
                    about_actions = render_about_modal(
                        ctx,
                        &mut self.settings_dialog.about_open,
                        surf.app_icon_tex.as_ref(),
                        locale,
                        &palette,
                    );
                }
                settings_actions.close |= ctx.input_mut(|i| {
                    i.consume_key(egui::Modifiers::COMMAND, egui::Key::W)
                        || (can_escape && i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
                });
            }
            WindowRole::DetachedSession { session_id } => {
                if let Some(tab) = self.sessions.iter_mut().find(|s| s.id == session_id) {
                    let act =
                        render_session_view(root_ui, tab, active_fb_tex, true, locale, &palette);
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
                            self.address_book.direct_target.clone_from(&opts.target);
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
        if settings_actions.check_updates || about_actions.check_updates {
            self.update_in_settings = role == WindowRole::Settings;
            self.start_update_check(false);
        }
        self.apply_address_book_actions(ab_actions);
        self.apply_settings_actions(settings_actions);
        self.apply_about_actions(about_actions);
        if let Some((sid, act)) = session_actions {
            self.apply_session_ui_actions(sid, window_id, act);
        }
        if self.active_tab != prev_active_tab {
            self.sync_clipboard_for_focused_session();
        }
    }

    fn session_id_for_window(&self, window_id: WindowId) -> Option<(u64, Option<usize>)> {
        let surf = self.windows.get(&window_id)?;
        session_for_window_role(surf.role, self.active_tab)
    }

    #[allow(clippy::too_many_lines)]
    fn forward_pointer_event(&mut self, window_id: WindowId, event: &WindowEvent) {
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
    fn sync_keyboard_focus(&mut self) {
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
    fn handle_system_key(&mut self, key: &GrabbedKey) {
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
    fn tab_bypasses_egui(&self, window_id: WindowId) -> bool {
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
    fn handle_keyboard_event(&mut self, window_id: WindowId, key_event: &winit::event::KeyEvent) {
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
                self.address_book.focus_direct_bar = true;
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
        // Restore saved window placement from SQLite (`P4.2.2`)
        if let Ok(Some(pl)) = self.store.load_window_placement("main") {
            attrs = attrs
                .with_inner_size(LogicalSize::new(f64::from(pl.width), f64::from(pl.height)))
                .with_position(PhysicalPosition::new(pl.x, pl.y))
                .with_maximized(pl.maximized);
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
                session_id,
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
                let _ = self.bus.emit(CoreEvent::SessionClosed {
                    session_id,
                    reason,
                    detail: detail.clone(),
                });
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
                    // Open interactive Credentials modal so user can enter/correct credentials (`P4.1.3`)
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
                        if let Some(update) = self.available_update.clone() {
                            self.update_dialog = Some(UpdateDialogState::ReadyToInstall {
                                update: Box::new(update),
                                staged,
                            });
                        } else {
                            self.update_dialog = None;
                        }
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
                let _ = self.bus.emit(CoreEvent::ExternalLaunchRequested {
                    target: target.clone(),
                });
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
                                tr(self.locale, TextKey::InfoXvpStatus)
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
                                    target: s.target.clone(),
                                    username: s.username.clone(),
                                    password: s
                                        .session_password
                                        .clone()
                                        .unwrap_or_else(|| Zeroizing::new(String::new())),
                                    encryption: s.encryption,
                                    proxy_setting: s.proxy_setting.clone(),
                                    shared: s.shared,
                                    view_only: s.view_only,
                                    encoding: s.encoding,
                                    quality_mode: s.quality_mode,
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

        // Track OS theme changes dynamically (`P4.1.4`)
        if let WindowEvent::ThemeChanged(theme) = event {
            self.system_theme = Some(theme);
            self.apply_theme_to_all_windows();
            return;
        }

        // Handle OS Drag-and-Drop files directly into File Manager (`P4.3.2`)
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
            WindowEvent::CloseRequested => {
                let role = self.windows.get(&window_id).map(|s| s.role);
                match role {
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
            WindowEvent::Resized(phys) => {
                if Some(window_id) == self.main_window_id {
                    self.placement_dirty_at = Some(Instant::now());
                }
                if let Some((sid, None)) = self.session_id_for_window(window_id)
                    && let Some(s) = self.sessions.iter_mut().find(|s| s.id == sid)
                    && s.auto_resize
                    && s.extended_desktop_supported
                {
                    let w = u16::try_from(phys.width.clamp(320, 7680)).unwrap_or(1280);
                    let h = u16::try_from(phys.height.clamp(240, 4320)).unwrap_or(720);
                    s.pending_resize = Some((w, h, Instant::now() + Duration::from_millis(250)));
                }
            }
            WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                // Per-Monitor HiDPI handling (`P4.2.2`)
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

fn render_session_tabs(
    root_ui: &mut egui::Ui,
    sessions: &[SessionTab],
    active_tab: &mut MainTab,
    locale: Locale,
    palette: &AppPalette,
) -> Option<u64> {
    if sessions
        .iter()
        .all(|session| session.detached_window.is_some())
        || sessions
            .iter()
            .any(|session| *active_tab == MainTab::Session(session.id) && session.fullscreen)
    {
        return None;
    }

    let mut close_tab = None;
    egui::Panel::top("main_tab_strip")
        .frame(
            egui::Frame::NONE
                .fill(palette.topbar_bg)
                .inner_margin(egui::Margin::symmetric(6, 2)),
        )
        .show(root_ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.spacing_mut().button_padding = egui::vec2(7.0, 2.0);
                if tab_label(
                    ui,
                    palette,
                    *active_tab == MainTab::AddressBook,
                    t(locale, "Adres Defteri", "Address Book"),
                )
                .clicked()
                {
                    *active_tab = MainTab::AddressBook;
                }
                ui.separator();
                let selection_key = ui.make_persistent_id("visible_session_tab");
                let previous_tab = ui.ctx().data_mut(|data| {
                    let previous = data.get_temp::<MainTab>(selection_key);
                    data.insert_temp(selection_key, *active_tab);
                    previous
                });
                egui::ScrollArea::horizontal().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        for session in sessions.iter().filter(|s| s.detached_window.is_none()) {
                            let tab = MainTab::Session(session.id);
                            let selected = *active_tab == tab;
                            ui.push_id(session.id, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 1.0;
                                    if session.closed_reason.is_some() {
                                        paint_status_dot(
                                            ui,
                                            palette.danger,
                                            t(locale, "Bağlantı kesildi", "Disconnected"),
                                        );
                                    }
                                    let title = if session.chat_unread > 0 {
                                        format!(
                                            "{} ({})",
                                            session.display_title(),
                                            session.chat_unread
                                        )
                                    } else {
                                        session.display_title().to_owned()
                                    };
                                    let response = ui
                                        .scope(|ui| {
                                            ui.set_max_width(148.0);
                                            tab_label(ui, palette, selected, &title)
                                        })
                                        .inner
                                        .on_hover_text(&title);
                                    if response.clicked() {
                                        *active_tab = tab;
                                    }
                                    let close = tiny_icon_button(
                                        ui,
                                        palette,
                                        ToolbarIcon::Disconnect,
                                        true,
                                        t(locale, "Oturumu kapat", "Close session"),
                                    );
                                    if selected && previous_tab != Some(tab) {
                                        close.scroll_to_me(None);
                                    }
                                    if close.clicked() {
                                        close_tab = Some(session.id);
                                    }
                                });
                            });
                        }
                    });
                });
            });
        });
    close_tab
}

fn tab_label(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    selected: bool,
    label: &str,
) -> egui::Response {
    crate::theme::board_tab(ui, palette, selected, label)
}

fn apply_session_cursor(ctx: &egui::Context, window: &Window, tab: &mut SessionTab) {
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

#[cfg(test)]
mod icon_tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn device_row_actions_are_independent_at_both_breakpoints() {
        use crate::address_book::BookmarkEditorState;
        let mut bookmark = BookmarkEditorState::new_for_target("studio.local:5901").to_bookmark();
        bookmark.friendly_name = "Studio".into();
        for (width, locale, dark) in [(440.0, Locale::En, false), (1040.0, Locale::Tr, true)] {
            let ctx = egui::Context::default();
            crate::theme::configure_fonts(&ctx);
            let palette = apply_theme(&ctx, dark);
            let mut book = AddressBookState::default();
            let mut host = InboundServerState::default();
            let mut form = LaunchOptions::default();
            let view = AddressBookView {
                bookmarks: std::slice::from_ref(&bookmark),
                recents: &[],
                discovered: &[],
                thumbnails: &HashMap::new(),
                mdns_scanning: false,
                update_available_version: None,
                settings_open: false,
                about_open: false,
                listening_addr: None,
                last_error: None,
                info_note: None,
                password_save_backend: Some(SecretBackend::OsKeyring),
                locale,
                theme_pref: ThemePreference::System,
                palette: &palette,
            };
            let mut frame = |events| {
                let mut actions = AddressBookActions::default();
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(width, 540.0),
                        )),
                        events,
                        ..Default::default()
                    },
                    |ui| {
                        actions = render_address_book(
                            ui, &mut book, &mut host, &mut form, &mut false, &view,
                        );
                    },
                );
                output.textures_delta.clear();
                (output, actions)
            };
            let _ = frame(vec![]);
            let (output, _) = frame(vec![]);
            let title = text_rect(&output, "Studio");
            let address = text_rect(
                &output,
                if width < 500.0 {
                    "studio.local:5901"
                } else {
                    "studio.local"
                },
            );
            assert!(address.right() < width - 70.0 && !title.intersects(address));
            let y = f32::midpoint(title.center().y, address.center().y);
            let mut click = |pos| {
                let _ = frame(vec![egui::Event::PointerMoved(pos)]);
                let event = |pressed| egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                };
                let _ = frame(vec![event(true)]);
                frame(vec![event(false)]).1
            };
            let star = click(egui::pos2(title.left() - 24.0, y));
            assert_eq!(star.toggle_favorite.as_ref(), Some(&bookmark.id));
            assert!(star.connect_bookmark.is_none());
            let launch = click(title.center());
            assert_eq!(
                launch.connect_bookmark.as_ref().map(|entry| &entry.id),
                Some(&bookmark.id)
            );
            assert!(launch.toggle_favorite.is_none());
            let menu = click(egui::pos2(width - (title.left() - 38.0) - 24.0, y));
            assert!(menu.connect_bookmark.is_none() && menu.toggle_favorite.is_none());
            let (popup, _) = frame(vec![]);
            let properties = text_rect(&popup, t(locale, "Özellikler / Ayarlar", "Properties"));
            assert!(properties.left() >= 0.0 && properties.right() <= width);
        }
    }

    fn headless_session(id: u64) -> SessionTab {
        let (input_tx, _) = rfb_client::queue();
        SessionTab {
            id,
            connection_gen: 1,
            target: "127.0.0.1:5900".into(),
            username: String::new(),
            encryption: LaunchOptions::default().encryption,
            proxy_setting: String::new(),
            shared: true,
            encoding: EncodingPreset::Auto,
            info: rfb_client::SessionInfo {
                desktop_name: format!("Raspberry Pi — long local workstation {id}"),
                width: 1280,
                height: 720,
                version: rfb_core::RfbVersion::V3_8,
                security_type: rfb_core::SecurityTypeId::None,
                security_detail: "TLS".into(),
                encrypted: true,
                host_fingerprint: None,
                pixel_format: rfb_core::PixelFormat::rgba8888(),
            },
            framebuffer: Arc::new(SharedFramebuffer::new(1280, 720, OutputPixelOrder::Rgba8)),
            input_tx,
            cancel: CancellationToken::new(),
            task: None,
            screens: Vec::new(),
            monitor_selection: MonitorSelection::All,
            scaling: ScalingMode::Fit,
            pan: egui::Vec2::ZERO,
            bump_scroll_speed: 14.0,
            last_layout: None,
            viewport_layer_id: None,
            toolbar_pinned: true,
            toolbar_revealed_until: None,
            f8_menu_open: false,
            keyboard_grab: false,
            fullscreen: false,
            info_panel_open: false,
            view_only: false,
            button_mask: 0,
            extended_button_mask: 0,
            last_cursor_logical: None,
            cursor_mode: CursorMode::Remote,
            remote_cursor_pos: None,
            server_cursor_pos: None,
            remote_cursor_shape: None,
            cursor_texture: None,
            quality_mode: QualityMode::Auto,
            clipboard_config: ClipboardConfig::default(),
            session_password: None,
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
            detached_window: None,
        }
    }

    fn text_rect(output: &egui::FullOutput, label: &str) -> egui::Rect {
        fn find(shape: &egui::Shape, label: &str) -> Option<egui::Rect> {
            match shape {
                egui::Shape::Text(text) if text.galley.job.text == label => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()))
                }
                egui::Shape::Vec(shapes) => shapes.iter().find_map(|shape| find(shape, label)),
                _ => None,
            }
        }
        output
            .shapes
            .iter()
            .find_map(|shape| find(&shape.shape, label))
            .unwrap_or_else(|| panic!("missing on screen: {label}"))
    }

    fn click(
        frame: &mut impl FnMut(Vec<egui::Event>) -> egui::FullOutput,
        pos: egui::Pos2,
    ) -> egui::FullOutput {
        let _ = frame(vec![egui::Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            let _ = frame(vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            }]);
        }
        frame(Vec::new())
    }

    #[test]
    fn local_headless_chrome_check() {
        for (width, locale, dark) in [(1064.0, Locale::Tr, true), (440.0, Locale::En, false)] {
            let ctx = egui::Context::default();
            crate::theme::configure_fonts(&ctx);
            let palette = apply_theme(&ctx, dark);
            let mut tabs: Vec<_> = (0..if width > 600.0 { 2 } else { 8 })
                .map(headless_session)
                .collect();
            let mut active_tab = MainTab::Session(0);
            let texture = ctx.load_texture(
                "headless-desktop",
                egui::ColorImage::filled([1, 1], egui::Color32::DARK_GRAY),
                egui::TextureOptions::NEAREST,
            );
            let mut frame = |events| {
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(width, 640.0),
                        )),
                        events,
                        ..Default::default()
                    },
                    |ui| {
                        render_session_tabs(ui, &tabs, &mut active_tab, locale, &palette);
                        render_session_view(
                            ui,
                            &mut tabs[0],
                            Some((texture.id(), 1280, 720)),
                            false,
                            locale,
                            &palette,
                        );
                        assert!(
                            tabs[0]
                                .last_layout
                                .is_some_and(|layout| layout.image_rect.width() > 0.0)
                        );
                    },
                );
                output.textures_delta.clear();
                output
            };
            let _ = frame(Vec::new());
            let output = frame(Vec::new());
            let tools = text_rect(&output, t(locale, "Araçlar", "Tools"));
            assert!(
                tools.center().x < width && tools.bottom() < 60.0,
                "toolbar geometry: {tools:?}"
            );
            let tab = text_rect(&output, t(locale, "Adres Defteri", "Address Book"));
            assert!(tab.bottom() < 27.0);
            let output = click(&mut frame, tools.center());
            let files = text_rect(&output, t(locale, "Dosya Yöneticisi", "File Manager"));
            assert!(files.left() >= 0.0 && files.right() <= width);
            let clipboard = text_rect(&output, t(locale, "Pano Senkronizasyonu", "Clipboard Sync"));
            let output = click(&mut frame, clipboard.center());
            let _ = text_rect(&output, t(locale, "Pano Gönder", "Send Clipboard"));
            println!(
                "{locale:?} dark={dark} width={width}: tab bottom {}, toolbar label bottom {}, tools and clipboard submenu reachable",
                tab.bottom(),
                tools.bottom()
            );
        }
    }

    #[test]
    fn directory_menu_grows_when_tools_expand() {
        for (width, locale, dark, with_labels) in [
            (1180.0, Locale::Tr, false, false),
            (440.0, Locale::En, true, false),
            (540.0, Locale::Tr, false, true),
        ] {
            let ctx = egui::Context::default();
            crate::theme::configure_fonts(&ctx);
            let palette = apply_theme(&ctx, dark);
            let mut book = AddressBookState::default();
            let mut inbound = InboundServerState::default();
            let mut defaults = LaunchOptions::default();
            let mut show_password = false;
            let mut toggled = false;
            let mut bookmarks = vec![];
            if with_labels {
                let mut bm =
                    crate::address_book::BookmarkEditorState::new_for_target("studio.local:5901")
                        .to_bookmark();
                bm.labels = "studio, work, lab".into();
                bookmarks.push(bm);
            }
            let view = AddressBookView {
                bookmarks: &bookmarks,
                recents: &[],
                discovered: &[],
                thumbnails: &HashMap::new(),
                mdns_scanning: false,
                update_available_version: None,
                settings_open: false,
                about_open: false,
                listening_addr: None,
                last_error: None,
                info_note: None,
                password_save_backend: Some(SecretBackend::OsKeyring),
                locale,
                theme_pref: ThemePreference::System,
                palette: &palette,
            };
            let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 540.0));
            let mut frame = |events| {
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        events,
                        ..Default::default()
                    },
                    |ui| {
                        let actions = render_address_book(
                            ui,
                            &mut book,
                            &mut inbound,
                            &mut defaults,
                            &mut show_password,
                            &view,
                        );
                        toggled |= actions.toggle_listen;
                    },
                );
                output.textures_delta.clear();
                output
            };
            let first = frame(Vec::new());
            let lan = text_rect(&first, t(locale, "Yerel ağ", "LAN"));
            let menu = click(&mut frame, lan.right_center() + egui::vec2(24.0, 0.0));
            let tools = text_rect(&menu, tr(locale, TextKey::ToolsHeader));
            let mut expanded = click(&mut frame, tools.center());
            if with_labels {
                // Allow the popup to finish scrolling past the team and label rows.
                for _ in 0..30 {
                    expanded = frame(Vec::new());
                }
            }
            let scan = text_rect(&expanded, tr(locale, TextKey::ScanLanMdns));
            let listen = text_rect(&expanded, tr(locale, TextKey::StartListening));
            assert!(screen.contains_rect(scan) && screen.contains_rect(listen));
            let _ = click(&mut frame, listen.center());
            assert!(toggled, "last menu action must be clickable at {width}");
        }
    }

    #[test]
    fn editor_recovers_after_resize_and_about_fits_narrow_windows() {
        use crate::address_book::BookmarkEditorState;
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, false);
        let mut book = AddressBookState::default();
        book.editor = Some(BookmarkEditorState::new_for_target("office.local:5900"));
        let mut inbound = InboundServerState::default();
        let mut defaults = LaunchOptions::default();
        let view = AddressBookView {
            bookmarks: &[],
            recents: &[],
            discovered: &[],
            thumbnails: &HashMap::new(),
            mdns_scanning: false,
            update_available_version: None,
            settings_open: false,
            about_open: false,
            listening_addr: None,
            last_error: None,
            info_note: None,
            password_save_backend: Some(SecretBackend::OsKeyring),
            locale: Locale::Tr,
            theme_pref: ThemePreference::Light,
            palette: &palette,
        };
        let mut frame = |height, about| {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(440.0, height),
                    )),
                    ..Default::default()
                },
                |ui| {
                    if about {
                        render_about_modal(ui.ctx(), &mut true, None, view.locale, &palette);
                    } else {
                        render_address_book(
                            ui,
                            &mut book,
                            &mut inbound,
                            &mut defaults,
                            &mut false,
                            &view,
                        );
                    }
                },
            );
            out.textures_delta.clear();
            out
        };
        for _ in 0..3 {
            let _ = frame(320.0, false);
        }
        for (about, key) in [(false, TextKey::Save), (true, TextKey::Close)] {
            for _ in 0..3 {
                let _ = frame(540.0, about);
            }
            let output = frame(540.0, about);
            let button = text_rect(&output, tr(view.locale, key));
            assert!(button.right() < 440.0 && button.bottom() < 540.0);
            let id = egui::Id::unique(if about {
                "app_about_modal"
            } else {
                "bookmark_properties_modal"
            });
            let Some(modal) = ctx.memory(|m| m.area_rect(id)) else {
                panic!("missing modal {id:?}");
            };
            assert!(modal.left() >= 8.0 && modal.right() <= 432.0, "{modal:?}");
        }
    }

    #[test]
    fn session_panels_fit_long_addresses_and_narrow_file_lists() {
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, true);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(440.0, 540.0));
        let mut session = headless_session(1);
        session.target = "office-workstation-03.west.corporate.example.org:5901".into();
        session.file_manager.local_entries = (0..16)
            .map(|i| crate::file_manager::LocalFileEntry {
                name: format!("report-{i}.txt"),
                path: std::path::PathBuf::new(),
                size: 100,
                is_dir: false,
            })
            .collect();
        for info in [true, false] {
            session.info_panel_open = info;
            session.file_manager.open = !info;
            let mut frame = || {
                let mut out = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ui| {
                        render_session_view(ui, &mut session, None, false, Locale::En, &palette);
                    },
                );
                out.textures_delta.clear();
                out
            };
            for _ in 0..3 {
                let _ = frame();
            }
            let out = frame();
            if info {
                assert!(screen.contains_rect(text_rect(&out, &session.target)));
                let version = text_rect(&out, "RFB Version:");
                let resolution = text_rect(&out, "Resolution:");
                assert!(resolution.center().y - version.center().y < 80.0);
            } else {
                for label in ["Upload", "Download", "+"] {
                    assert!(screen.contains_rect(text_rect(&out, label)), "{label}");
                }
            }
        }
    }

    #[test]
    fn local_headless_address_book_and_settings_check() {
        use crate::settings_ui::SettingsTab;

        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, true);
        let mut address_book = AddressBookState::default();
        let mut inbound = InboundServerState::default();
        let mut defaults = LaunchOptions::default();
        let mut show_password = false;
        let mut render = |width, locale, tab: Option<SettingsTab>| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 520.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    let flags = AddressBookView {
                        bookmarks: &[],
                        recents: &[],
                        discovered: &[],
                        thumbnails: &HashMap::new(),
                        mdns_scanning: false,
                        update_available_version: None,
                        settings_open: tab.is_some(),
                        about_open: false,
                        listening_addr: None,
                        last_error: None,
                        info_note: None,
                        password_save_backend: Some(SecretBackend::OsKeyring),
                        locale,
                        theme_pref: ThemePreference::Dark,
                        palette: &palette,
                    };
                    if let Some(tab) = tab {
                        render_settings_page(
                            ui,
                            &mut SettingsDialogState {
                                tab,
                                ..Default::default()
                            },
                            &mut defaults,
                            &SettingsView {
                                locale,
                                theme_pref: ThemePreference::Dark,
                                palette: &palette,
                                startup_update_check: true,
                                save_thumbnails: true,
                                update_checking: false,
                                update_available_version: None,
                                known_identities: &[],
                                unencrypted_approvals: &[],
                                encrypted_only_hosts: &[],
                                password_storage: PasswordStorageView::default(),
                            },
                        );
                    } else {
                        render_address_book(
                            ui,
                            &mut address_book,
                            &mut inbound,
                            &mut defaults,
                            &mut show_password,
                            &flags,
                        );
                    }
                },
            );
            output.textures_delta.clear();
            output
        };
        for (width, locale) in [
            (720.0, Locale::Tr),
            (440.0, Locale::Tr),
            (1064.0, Locale::En),
        ] {
            let first = render(width, locale, None);
            let connect = text_rect(&first, tr(locale, TextKey::Connect));
            assert!(connect.right() <= width && connect.center().x > width * 0.5);
            assert!(text_rect(&first, t(locale, "+ Yeni cihaz", "+ New device")).right() <= width);
            for (tab, key) in [
                (SettingsTab::Connection, TextKey::SettingsEncryptionLabel),
                (SettingsTab::General, TextKey::SettingsLanguageLabel),
                (SettingsTab::System, TextKey::SettingsUpdatesSection),
            ] {
                let _ = render(width, locale, Some(tab));
                let page = render(width, locale, Some(tab));
                let close = text_rect(&page, tr(locale, TextKey::Close));
                assert!(
                    close.left() > width * 0.75 && close.right() <= width && close.bottom() < 40.0
                );
                let label = text_rect(&page, tr(locale, key));
                assert!(label.left() >= 15.0, "{tab:?} at {width}: {label:?}");
                if tab == SettingsTab::Connection {
                    let preset = text_rect(&page, tr(locale, TextKey::PresetAuto));
                    assert!(preset.right() <= width - 16.0, "{width}: {preset:?}");
                }
            }
        }
    }

    #[test]
    fn embedded_app_window_icon_decodes_cleanly() {
        let icon = load_app_window_icon();
        assert!(icon.is_some(), "embedded 64x64 RGBA PNG icon must decode");
    }

    #[test]
    fn focused_window_role_maps_to_only_its_visible_session() {
        assert_eq!(
            session_for_window_role(WindowRole::Main, MainTab::AddressBook),
            None
        );
        assert_eq!(
            session_for_window_role(WindowRole::Main, MainTab::Session(7)),
            Some((7, None))
        );
        assert_eq!(
            session_for_window_role(WindowRole::Settings, MainTab::Session(7)),
            None
        );
        assert_eq!(
            session_for_window_role(
                WindowRole::DetachedSession { session_id: 9 },
                MainTab::Session(7)
            ),
            Some((9, None))
        );
        assert_eq!(
            session_for_window_role(
                WindowRole::MultiSurfaceMonitor {
                    session_id: 11,
                    monitor_index: 1,
                },
                MainTab::AddressBook
            ),
            Some((11, Some(1)))
        );
    }

    #[test]
    fn redirect_launch_options_never_carry_password_or_unconfirmed_username() {
        let mut session = headless_session(1);
        session.username = "alice".to_owned();
        session.session_password = Some(Zeroizing::new("old-secret".to_owned()));
        session.encryption = EncryptionLevel::AlwaysMaximum;
        session.proxy_setting = "socks5://proxy:1080".to_owned();
        session.encoding = EncodingPreset::Tight;
        session.quality_mode = QualityMode::High;
        session.scaling = ScalingMode::Actual100;

        let mut opts = build_redirect_launch_options(&session, "0.0.0.0:5500", "::1", 5901);
        assert_eq!(opts.target, "[::1]:5901");
        assert_eq!(
            opts.password.as_str(),
            "",
            "old password must never be copied"
        );
        assert_eq!(
            opts.username, "",
            "old username must not be sent before confirmation or saved-entry match"
        );
        assert_eq!(opts.redirect_prefill_username.as_deref(), Some("alice"));

        // When no saved password exists for the new host, username stays empty (prefill kept).
        let outcome = apply_credential_lookup_to_launch_options(
            &mut opts,
            ConnectCredentialLookup::NotFound,
            true,
            Locale::En,
        );
        assert_eq!(outcome, CredentialPrefillOutcome::Proceed);
        assert_eq!(opts.username, "");
        assert_eq!(opts.password.as_str(), "");
        assert_eq!(opts.redirect_prefill_username.as_deref(), Some("alice"));

        // When the user DOES have a saved password for the NEW host + same account, use it.
        let outcome = apply_credential_lookup_to_launch_options(
            &mut opts,
            ConnectCredentialLookup::Found {
                password: Zeroizing::new("new-host-saved-pw".to_owned()),
                resolved_username: None,
                legacy_key_to_migrate: None,
            },
            true,
            Locale::En,
        );
        assert_eq!(outcome, CredentialPrefillOutcome::Proceed);
        assert_eq!(opts.username, "alice");
        assert_eq!(opts.password.as_str(), "new-host-saved-pw");
        assert!(opts.redirect_prefill_username.is_none());
    }

    #[test]
    fn releasing_input_leaves_nothing_pressed_on_the_server() {
        let (input_tx, mut input_rx) = rfb_client::queue();
        let mut tab = headless_session(1);
        tab.input_tx = input_tx;
        assert!(!tab.has_held_input());

        for tk in tab.keyboard.translate_grabbed(&GrabbedKey {
            key: rfb_platform::SystemKey::SuperLeft,
            down: true,
            modifiers: Vec::new(),
        }) {
            tab.send_key(tk);
        }
        tab.button_mask = pointer_buttons::LEFT;
        tab.remote_cursor_pos = Some((3, 4));
        assert!(tab.has_held_input());
        // A second release has nothing left to do.
        tab.release_input();
        tab.release_input();
        assert!(!tab.has_held_input());

        let mut keys = Vec::new();
        while let Ok(SessionInput::ExtendedKeyEvent { down, .. }) = input_rx.try_recv() {
            keys.push(down);
            if !down {
                break;
            }
        }
        assert_eq!(keys, [true, false]);
        assert_eq!(
            input_rx.try_recv().ok(),
            Some(SessionInput::ExtendedPointerEvent {
                button_mask: 0,
                extended_buttons: 0,
                x: 3,
                y: 4,
            })
        );
        assert!(input_rx.try_recv().is_err());
    }

    #[test]
    fn replace_session_fields_updates_all_metadata_cancels_old_and_wipes_old_password()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = tokio::runtime::Builder::new_current_thread().build()?;
        let mut tab = headless_session(5);
        let old_cancel = tab.cancel.clone();
        tab.target = "old.example:5900".to_owned();
        tab.username = "olduser".to_owned();
        tab.session_password = Some(Zeroizing::new("old-secret-pw".to_owned()));
        tab.encryption = EncryptionLevel::PreferOff;
        tab.proxy_setting = "direct".to_owned();
        tab.pending_redirect = Some(PendingRedirect {
            host: "new.example".to_owned(),
            port: 5902,
            x509_subject: String::new(),
        });

        let new_opts = LaunchOptions {
            target: "new.example:5902".to_owned(),
            username: "newuser".to_owned(),
            password: Zeroizing::new(String::new()),
            encryption: EncryptionLevel::AlwaysMaximum,
            proxy_setting: "socks5://127.0.0.1:1080".to_owned(),
            shared: false,
            view_only: true,
            encoding: EncodingPreset::Zrle,
            quality_mode: QualityMode::Low,
            scaling: ScalingMode::Actual100,
            ..LaunchOptions::default()
        };
        let (new_tx, _) = rfb_client::queue();
        let new_cancel = CancellationToken::new();
        let new_task = rt.spawn(async { CloseReason::UserDisconnect });
        let new_info = tab.info.clone();
        let new_fb = Arc::clone(&tab.framebuffer);

        let new_gen = apply_replaced_session_fields(
            &mut tab,
            &new_opts,
            SessionReplacement {
                info: new_info,
                framebuffer: new_fb,
                input_tx: new_tx,
                cancel: new_cancel,
                task: new_task,
                session_pw: None,
            },
        );
        assert_eq!(new_gen, 2);
        assert!(old_cancel.is_cancelled(), "old session must be cancelled");
        assert_eq!(tab.target, "new.example:5902");
        assert_eq!(tab.username, "newuser");
        assert_eq!(tab.encryption, EncryptionLevel::AlwaysMaximum);
        assert_eq!(tab.proxy_setting, "socks5://127.0.0.1:1080");
        assert!(!tab.shared);
        assert!(tab.view_only);
        assert_eq!(tab.encoding, EncodingPreset::Zrle);
        assert_eq!(tab.quality_mode, QualityMode::Low);
        assert!(tab.session_password.is_none());
        assert!(tab.pending_redirect.is_none());
        assert!(tab.reconnect.is_none());
        Ok(())
    }

    #[test]
    fn redirect_host_sanitization_strips_controls_bidi_and_bounds_length() {
        use crate::session_ui::{format_redirect_target_display, sanitize_server_display_text};

        let evil = "evil\r\n\t\u{202E}moc.elpm\u{2066}axe\u{0000}.lan";
        let clean = sanitize_server_display_text(evil, 64);
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\t'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{2066}'));
        assert!(!clean.contains('\0'));
        assert_eq!(clean, "evilmoc.elpmaxe.lan");

        let huge = "a".repeat(300);
        let bounded = sanitize_server_display_text(&huge, 32);
        assert!(bounded.ends_with('…'));
        assert!(bounded.chars().count() <= 33);

        assert_eq!(format_redirect_target_display("::1", 5901), "[::1]:5901");
    }

    #[test]
    fn password_bearing_types_redact_debug_and_clear_egui_text_edit_state() {
        use crate::address_book::{AddressBookActions, BookmarkEditorState};
        use crate::dialogs::AUTH_PASSWORD_EDIT_ID;

        let secret = "SuperSecret!Pass42";

        let opts = LaunchOptions {
            password: Zeroizing::new(secret.to_owned()),
            ..LaunchOptions::default()
        };
        assert!(!format!("{opts:?}").contains(secret));
        assert!(format!("{opts:?}").contains("[REDACTED]"));

        let auth = AuthDialogState {
            target: "h:5900".to_owned(),
            username: "u".to_owned(),
            password: Zeroizing::new(secret.to_owned()),
            show_password: false,
            remember_password: true,
            hint: None,
        };
        assert!(!format!("{auth:?}").contains(secret));
        assert!(format!("{auth:?}").contains("[REDACTED]"));

        let unlock = VaultUnlockDialogState {
            purpose: VaultUnlockPurpose::Connect {
                target: "h:5900".to_owned(),
            },
            master_password: Zeroizing::new(secret.to_owned()),
            show_password: false,
            error: None,
            busy: false,
        };
        assert!(!format!("{unlock:?}").contains(secret));

        let mut bm_ed = BookmarkEditorState::new_for_target("h:5900");
        bm_ed.password = Zeroizing::new(secret.to_owned());
        assert!(!format!("{bm_ed:?}").contains(secret));

        let ab_act = AddressBookActions {
            save_bookmark: Some((bm_ed.to_bookmark(), Some(Zeroizing::new(secret.to_owned())))),
            ..Default::default()
        };
        assert!(!format!("{ab_act:?}").contains(secret));

        let recon = ReconnectState {
            attempt: 1,
            next_attempt_at: Instant::now(),
            delay_secs: 2,
            target: "h:5900".to_owned(),
            username: "u".to_owned(),
            password: Zeroizing::new(secret.to_owned()),
            encryption: EncryptionLevel::PreferOn,
            proxy_setting: "direct".to_owned(),
            shared: true,
            view_only: false,
            encoding: EncodingPreset::Auto,
            quality_mode: QualityMode::Auto,
        };
        assert!(!format!("{recon:?}").contains(secret));
        assert!(format!("{recon:?}").contains("[REDACTED]"));

        let mut inbound = InboundServerState::default();
        inbound.password = Zeroizing::new(secret.to_owned());
        assert!(!format!("{inbound:?}").contains(secret));

        // Verify clear_password_edit_state removes egui's TextEditState (including undoer)
        let ctx = egui::Context::default();
        let id = egui::Id::unique(AUTH_PASSWORD_EDIT_ID);
        let mut buf = Zeroizing::new("abc".to_owned());
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                let resp = ui.add(egui::TextEdit::singleline(&mut *buf).id(id).password(true));
                resp.request_focus();
            });
        });
        out.textures_delta.clear();
        let mut out2 = ctx.run_ui(
            egui::RawInput {
                events: vec![egui::Event::Text("xyz".to_owned())],
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    ui.add(egui::TextEdit::singleline(&mut *buf).id(id).password(true));
                });
            },
        );
        out2.textures_delta.clear();
        assert!(egui::TextEdit::load_state(&ctx, id).is_some());
        clear_password_edit_state(&ctx, id);
        assert!(egui::TextEdit::load_state(&ctx, id).is_none());
    }

    #[test]
    fn vault_error_and_migration_messages_are_clear_and_secret_free() {
        let missing = format_vault_error(Locale::En, &ConfigError::VaultNotFound);
        let version = format_vault_error(Locale::En, &ConfigError::VaultUnsupportedVersion(7));
        let wrong = format_vault_error(Locale::En, &ConfigError::VaultWrongPasswordOrCorrupt);
        assert_ne!(missing, wrong);
        assert_ne!(version, wrong);
        assert!(version.contains('7'));

        let report = MigrationReport {
            moved: 2,
            skipped: 1,
            failed: vec![rfb_config::MigrationFailure {
                target_label: "alice@srv.lan:5900".to_owned(),
                reason: "write failed".to_owned(),
            }],
        };
        let summary = format_migration_report(Locale::En, &report);
        assert!(summary.contains('2'));
        assert!(summary.contains("alice@srv.lan:5900"));
    }

    #[test]
    fn security_prompt_wait_handles_reply_cancel_timeout_and_drop() -> std::io::Result<()> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;

        // 1. Immediate reply
        let (tx, rx) = tokio::sync::oneshot::channel();
        let _ = tx.send(TrustDecision::AcceptAndTrust);
        let res = wait_for_security_decision(
            rt.handle(),
            rx,
            CancellationToken::new(),
            Duration::from_secs(5),
        );
        assert_eq!(res, TrustDecision::AcceptAndTrust);

        // 2. Cancellation wakes immediately and rejects
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        rt.spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            cancel_trigger.cancel();
        });
        let start = Instant::now();
        let res = wait_for_security_decision(rt.handle(), rx, cancel, Duration::from_secs(10));
        assert_eq!(res, TrustDecision::Reject);
        assert!(start.elapsed() < Duration::from_secs(2));

        // 3. Timeout expires and rejects
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let res = wait_for_security_decision(
            rt.handle(),
            rx,
            CancellationToken::new(),
            Duration::from_millis(30),
        );
        assert_eq!(res, TrustDecision::Reject);

        // 4. Dropped sender rejects immediately
        let (tx, rx) = tokio::sync::oneshot::channel();
        drop(tx);
        let res = wait_for_security_decision(
            rt.handle(),
            rx,
            CancellationToken::new(),
            Duration::from_secs(5),
        );
        assert_eq!(res, TrustDecision::Reject);
        Ok(())
    }
}
