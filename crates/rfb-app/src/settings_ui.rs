//! Content of the Settings window.

use std::fmt;

use rfb_config::{
    AppPaths, HistoryEntry, MIN_MASTER_PASSWORD_CHARS, SecretBackend, TofuIdentityRecord,
    UnencryptedApprovalRecord,
};
use rfb_core::branding;
use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;
use rfb_platform::AssociationStatus;
use time::{OffsetDateTime, UtcOffset};
use zeroize::{Zeroize, Zeroizing};

use crate::dialogs::{clear_password_edit_state, secret_backend_label};
use crate::i18n::{Locale, encryption_label, quality_label, scaling_label, t, theme_label};
use crate::launch::{EncodingPreset, LaunchOptions};
use crate::session_state::ScalingMode;
use crate::theme::{
    AppPalette, Icon, Notice, StyledButton, ThemePreference, block_row, caption, card, check,
    danger_button, drop_down, form_group, ghost_button, hint, icon_button, navigation_row, notice,
    primary_button, secondary_button, setting_row, strong, switch_row, text_field, title,
};

/// Both licenses ask for their text to travel with the font, also in a bare executable.
const FONT_LICENSES: [(&str, &str); 2] = [
    ("Inter", include_str!("../assets/fonts/Inter-LICENSE.txt")),
    ("Lucide", include_str!("../assets/fonts/Lucide-LICENSE.txt")),
];

/// Shown on the About page.
const DEVELOPER_NAME: &str = "Enes Eliağır";

/// Active category tab inside the Settings window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SettingsTab {
    /// Language and appearance theme.
    #[default]
    General,
    /// Default connection preferences (encryption, encoding, quality, scaling, proxy).
    Connection,
    /// Password storage backend (OS Keyring or Master Password Vault).
    Passwords,
    /// Trusted server identities and saved unencrypted-connection approvals.
    KnownServers,
    /// Finished connections in both directions.
    History,
    /// Startup update check, URI registration, diagnostics export, cache cleanup.
    System,
    /// Version, license and project page.
    About,
}

impl SettingsTab {
    const ALL: [Self; 7] = [
        Self::General,
        Self::Connection,
        Self::Passwords,
        Self::KnownServers,
        Self::History,
        Self::System,
        Self::About,
    ];

    const fn icon(self) -> Icon {
        match self {
            Self::General => Icon::Settings,
            Self::Connection => Icon::Link,
            Self::Passwords => Icon::Key,
            Self::KnownServers => Icon::Shield,
            Self::History => Icon::Clock,
            Self::System => Icon::System,
            Self::About => Icon::Info,
        }
    }

    fn title(self, locale: Locale) -> &'static str {
        match self {
            Self::General => t(locale, "Genel", "General"),
            Self::Connection => t(locale, "Bağlantı", "Connection"),
            Self::Passwords => t(locale, "Parolalar", "Passwords"),
            Self::KnownServers => t(locale, "Sunucular", "Servers"),
            Self::History => t(locale, "Geçmiş", "History"),
            Self::System => t(locale, "Sistem", "System"),
            Self::About => t(locale, "Hakkında", "About"),
        }
    }
}

/// Stable egui widget IDs for password inputs inside Settings -> Passwords.
const VAULT_CREATE_PW_ID: &str = "settings_vault_create_pw";
const VAULT_CREATE_CONFIRM_ID: &str = "settings_vault_create_confirm";
const VAULT_UNLOCK_PW_ID: &str = "settings_vault_unlock_pw";
const VAULT_CHANGE_CURR_ID: &str = "settings_vault_change_curr";
const VAULT_CHANGE_NEW_ID: &str = "settings_vault_change_new";
const VAULT_CHANGE_CONFIRM_ID: &str = "settings_vault_change_confirm";

const ALL_VAULT_EDIT_IDS: [&str; 6] = [
    VAULT_CREATE_PW_ID,
    VAULT_CREATE_CONFIRM_ID,
    VAULT_UNLOCK_PW_ID,
    VAULT_CHANGE_CURR_ID,
    VAULT_CHANGE_NEW_ID,
    VAULT_CHANGE_CONFIRM_ID,
];

/// Interactive form state for Settings -> Passwords (all secrets zeroized and redacted in `Debug`).
#[derive(Default)]
pub struct PasswordSettingsState {
    /// Master password input when creating a new vault.
    pub create_password: Zeroizing<String>,
    /// Confirmation input when creating a new vault.
    pub create_confirm: Zeroizing<String>,
    /// Master password input when unlocking an existing vault.
    pub unlock_password: Zeroizing<String>,
    /// Current master password when changing master password.
    pub change_current: Zeroizing<String>,
    /// New master password when changing master password.
    pub change_new: Zeroizing<String>,
    /// Confirmation for new master password.
    pub change_confirm: Zeroizing<String>,
    /// Reveal password fields in the currently visible vault form.
    pub show_passwords: bool,
    /// Two-step confirmation for wiping the vault.
    pub pending_wipe_confirm: bool,
    /// Pending backend switch confirmation (offers migrating known passwords).
    pub pending_backend_switch: Option<SecretBackend>,
    /// Validation error from the local form (never contains a password).
    pub form_error: Option<String>,
}

impl fmt::Debug for PasswordSettingsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordSettingsState")
            .field("create_password", &"[REDACTED]")
            .field("create_confirm", &"[REDACTED]")
            .field("unlock_password", &"[REDACTED]")
            .field("change_current", &"[REDACTED]")
            .field("change_new", &"[REDACTED]")
            .field("change_confirm", &"[REDACTED]")
            .field("show_passwords", &self.show_passwords)
            .field("pending_wipe_confirm", &self.pending_wipe_confirm)
            .field("pending_backend_switch", &self.pending_backend_switch)
            .field("form_error", &self.form_error)
            .finish()
    }
}

impl PasswordSettingsState {
    /// Zeroizes all password fields and clears their egui `TextEditState` undo buffers.
    pub fn clear_secrets(&mut self, ctx: &egui::Context) {
        self.create_password.zeroize();
        self.create_confirm.zeroize();
        self.unlock_password.zeroize();
        self.change_current.zeroize();
        self.change_new.zeroize();
        self.change_confirm.zeroize();
        self.show_passwords = false;
        for id in ALL_VAULT_EDIT_IDS {
            clear_password_edit_state(ctx, egui::Id::unique(id));
        }
    }
}

/// Vault / password storage actions emitted by Settings -> Passwords.
pub enum VaultSettingsAction {
    /// Switch active backend, optionally migrating known saved passwords first.
    SwitchBackend {
        /// Desired backend.
        target: SecretBackend,
        /// Move saved passwords of address book + recents before switching.
        migrate_passwords: bool,
    },
    /// Move (or retry moving) known saved passwords from `from` to `to` without changing backend.
    MigratePasswords {
        /// Source backend.
        from: SecretBackend,
        /// Destination backend.
        to: SecretBackend,
    },
    /// Create a brand-new Master Password vault.
    CreateVault {
        /// Chosen master password.
        master_password: Zeroizing<String>,
    },
    /// Unlock an existing Master Password vault.
    UnlockVault {
        /// Entered master password.
        master_password: Zeroizing<String>,
    },
    /// Lock the vault immediately and wipe key/entries from memory.
    LockVault,
    /// Change the master password (verifies `current` first).
    ChangeMasterPassword {
        /// Current master password.
        current: Zeroizing<String>,
        /// New master password.
        new_password: Zeroizing<String>,
    },
    /// Update and persist the idle auto-lock timeout (`0` = never).
    SetTimeoutSecs(u64),
    /// Confirmed wipe of the vault file and memory.
    WipeVault,
}

impl fmt::Debug for VaultSettingsAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SwitchBackend {
                target,
                migrate_passwords,
            } => f
                .debug_struct("SwitchBackend")
                .field("target", target)
                .field("migrate_passwords", migrate_passwords)
                .finish(),
            Self::MigratePasswords { from, to } => f
                .debug_struct("MigratePasswords")
                .field("from", from)
                .field("to", to)
                .finish(),
            Self::CreateVault { .. } => f.write_str("CreateVault { master_password: [REDACTED] }"),
            Self::UnlockVault { .. } => f.write_str("UnlockVault { master_password: [REDACTED] }"),
            Self::LockVault => f.write_str("LockVault"),
            Self::ChangeMasterPassword { .. } => f.write_str(
                "ChangeMasterPassword { current: [REDACTED], new_password: [REDACTED] }",
            ),
            Self::SetTimeoutSecs(secs) => f.debug_tuple("SetTimeoutSecs").field(secs).finish(),
            Self::WipeVault => f.write_str("WipeVault"),
        }
    }
}

/// Current lifecycle state of the Master Password vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultStatus {
    /// Vault file does not exist yet.
    #[default]
    NotCreated,
    /// Vault file exists and is locked.
    Locked,
    /// Vault file exists and is currently unlocked with `entry_count` entries.
    Unlocked {
        /// Number of saved secrets held in the unlocked vault.
        entry_count: usize,
    },
}

/// Read-only snapshot of password storage state supplied to Settings -> Passwords.
#[derive(Debug, Clone, Copy)]
pub struct PasswordStorageView<'a> {
    /// Active password backend.
    pub active_backend: SecretBackend,
    /// Whether `RememberPasswords` allows saving passwords.
    pub remember_passwords_allowed: bool,
    /// Current lifecycle state of the Master Password vault.
    pub vault_status: VaultStatus,
    /// Active auto-lock timeout in seconds (`0` = never).
    pub vault_timeout_secs: u64,
    /// `true` while an Argon2id KDF task is running off-thread.
    pub vault_busy: bool,
    /// Last vault operation error (never contains a password).
    pub vault_error: Option<&'a str>,
    /// Last vault status/migration notice.
    pub vault_notice: Option<&'a str>,
}

impl Default for PasswordStorageView<'_> {
    fn default() -> Self {
        Self {
            active_backend: SecretBackend::OsKeyring,
            remember_passwords_allowed: true,
            vault_status: VaultStatus::NotCreated,
            vault_timeout_secs: 900,
            vault_busy: false,
            vault_error: None,
            vault_notice: None,
        }
    }
}

/// Identifies a stored trust record awaiting removal confirmation or deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownServerRemoval {
    /// Remove a stored cryptographic host identity `(host_port, kind)`.
    Identity {
        /// Canonical `host:port`.
        host_port: String,
        /// Key family (`"x509"` or `"rsa"`).
        kind: String,
    },
    /// Remove a persisted unencrypted-connection approval for `host_port`.
    UnencryptedApproval {
        /// Canonical `host:port`.
        host_port: String,
    },
    /// Remove encrypted-session history for `host_port`.
    EncryptedHistory {
        /// Canonical `host:port`.
        host_port: String,
    },
}

/// Interactive state for the Settings window.
#[derive(Debug, Default)]
pub struct SettingsDialogState {
    /// Active category inside Settings.
    pub tab: SettingsTab,
    /// Filter query for the Known Servers list.
    pub known_servers_filter: String,
    /// Record currently awaiting a second confirmation click before deletion.
    pub pending_removal: Option<KnownServerRemoval>,
    /// Interactive form state for Password Storage / Master Password Vault.
    pub passwords: PasswordSettingsState,
    /// Whether the About page shows the licenses of the bundled fonts.
    pub show_font_licenses: bool,
}

/// Actions emitted by one frame of the Settings popup window.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct SettingsActions {
    /// Selected a new UI locale.
    pub set_locale: Option<Locale>,
    /// Selected a new theme preference.
    pub set_theme: Option<ThemePreference>,
    /// Toggled automatic update checking on startup.
    pub set_startup_update_check: Option<bool>,
    /// Toggled saving remote desktop preview thumbnails to SQLite.
    pub set_save_thumbnails: Option<bool>,
    /// Toggled keeping a history of connections.
    pub set_keep_history: Option<bool>,
    /// Forget the finished connections.
    pub clear_history: bool,
    /// Default connection options were modified and should be persisted.
    pub connection_defaults_changed: bool,
    /// Check GitHub Releases for updates now.
    pub check_updates: bool,
    /// Open the project page in the default browser.
    pub open_github: bool,
    /// Open `rustvnc://` links and `.vnc` files with this program, or stop doing so.
    pub set_association: Option<bool>,
    /// Export redacted diagnostics `.zip` archive.
    pub export_diagnostics_zip: bool,
    /// Clear cached desktop preview thumbnails from SQLite.
    pub clear_thumbnails: bool,
    /// Confirmed removal of a stored identity, unencrypted approval, or encrypted history.
    pub remove_known_server: Option<KnownServerRemoval>,
    /// Password storage / Master Password vault action.
    pub vault_action: Option<VaultSettingsAction>,
}

/// Read-only context supplied to [`render_settings_page`].
#[allow(clippy::struct_excessive_bools)]
pub struct SettingsView<'a> {
    /// Active UI locale.
    pub locale: Locale,
    /// Active theme preference.
    pub theme_pref: ThemePreference,
    /// Resolved color palette.
    pub palette: &'a AppPalette,
    /// Whether automatic update checks on startup are enabled.
    pub startup_update_check: bool,
    /// Whether remote desktop preview thumbnails are saved locally in SQLite.
    pub save_thumbnails: bool,
    /// Whether finished connections are remembered.
    pub keep_history: bool,
    /// Finished connections, the latest one first.
    pub history: &'a [HistoryEntry],
    /// Whether a GitHub Releases update check is currently in flight.
    pub update_checking: bool,
    /// Whether `rustvnc://` links and `.vnc` files open with this program, once known.
    pub association: Option<AssociationStatus>,
    /// Latest available version string (without leading `v`), if discovered.
    pub update_available_version: Option<&'a str>,
    /// Cached TOFU cryptographic host identities (loaded outside the render loop).
    pub known_identities: &'a [TofuIdentityRecord],
    /// Cached unencrypted-connection approvals (loaded outside the render loop).
    pub unencrypted_approvals: &'a [UnencryptedApprovalRecord],
    /// Hosts that only have encrypted-session history without a saved identity row.
    pub encrypted_only_hosts: &'a [String],
    /// Read-only snapshot of password storage / vault state.
    pub password_storage: PasswordStorageView<'a>,
}

/// Encryption policies offered everywhere a connection is configured.
pub const ENCRYPTION_LEVELS: [EncryptionLevel; 4] = [
    EncryptionLevel::PreferOn,
    EncryptionLevel::AlwaysMaximum,
    EncryptionLevel::PreferOff,
    EncryptionLevel::AlwaysOff,
];
/// Encodings offered as a preference.
pub const ENCODINGS: [EncodingPreset; 7] = [
    EncodingPreset::Auto,
    EncodingPreset::Tight,
    EncodingPreset::Zrle,
    EncodingPreset::Zlib,
    EncodingPreset::Trle,
    EncodingPreset::Hextile,
    EncodingPreset::Raw,
];
/// Image quality levels offered as a preference.
pub const QUALITIES: [QualityMode; 4] = [
    QualityMode::Auto,
    QualityMode::High,
    QualityMode::Medium,
    QualityMode::Low,
];
/// Scaling modes offered as a preference.
pub const SCALINGS: [ScalingMode; 3] = [
    ScalingMode::Fit,
    ScalingMode::Actual100,
    ScalingMode::AspectFill,
];

/// Renders the contents of the independent Settings window.
pub fn render_settings_page(
    root_ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    defaults: &mut LaunchOptions,
    app_icon: Option<&egui::TextureHandle>,
    view: &SettingsView<'_>,
) -> SettingsActions {
    let mut actions = SettingsActions::default();
    let loc = view.locale;
    let pal = view.palette;
    let mut selected = state.tab;
    if root_ui.available_width() >= 600.0 {
        egui::Panel::left("settings_navigation")
            .exact_size(176.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::NONE.fill(pal.sidebar_bg).inner_margin(8))
            .show(root_ui, |ui| {
                let edge = ui.max_rect().expand(8.0);
                ui.painter().vline(
                    edge.right() - 0.5,
                    edge.y_range(),
                    egui::Stroke::new(1.0, pal.border_subtle),
                );
                ui.spacing_mut().item_spacing.y = 1.0;
                for tab in SettingsTab::ALL {
                    let label = tab.title(loc);
                    if navigation_row(ui, pal, state.tab == tab, Some(tab.icon()), label, None)
                        .clicked()
                    {
                        selected = tab;
                    }
                }
            });
    } else {
        egui::Panel::top("settings_navigation_narrow")
            .show_separator_line(false)
            .frame(
                egui::Frame::NONE
                    .fill(pal.sidebar_bg)
                    .inner_margin(egui::Margin::symmetric(16, 4)),
            )
            .show(root_ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 14.0;
                    for tab in SettingsTab::ALL {
                        if crate::theme::tab(ui, pal, state.tab == tab, tab.title(loc)).clicked() {
                            selected = tab;
                        }
                    }
                });
            });
    }
    if selected != state.tab {
        if state.tab == SettingsTab::Passwords {
            state.passwords.clear_secrets(root_ui.ctx());
            state.passwords.pending_wipe_confirm = false;
            state.passwords.pending_backend_switch = None;
            state.passwords.form_error = None;
        }
        state.tab = selected;
        state.pending_removal = None;
    }

    egui::CentralPanel::default()
        .frame(egui::Frame::NONE.fill(pal.canvas_bg))
        .show(root_ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt(state.tab)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Frame::NONE
                        .inner_margin(egui::Margin::symmetric(24, 18))
                        .show(ui, |ui| {
                            ui.set_max_width(ui.available_width().min(680.0));
                            ui.label(title(state.tab.title(loc)));
                            ui.add_space(8.0);
                            match state.tab {
                                SettingsTab::General => render_general_tab(ui, view, &mut actions),
                                SettingsTab::Connection => {
                                    render_connection_tab(ui, defaults, view, &mut actions);
                                }
                                SettingsTab::Passwords => {
                                    render_passwords_tab(ui, state, view, &mut actions);
                                }
                                SettingsTab::KnownServers => {
                                    render_known_servers_tab(ui, state, view, &mut actions);
                                }
                                SettingsTab::History => render_history_tab(ui, view, &mut actions),
                                SettingsTab::System => render_system_tab(ui, view, &mut actions),
                                SettingsTab::About => {
                                    render_about_tab(
                                        ui,
                                        app_icon,
                                        view,
                                        &mut state.show_font_licenses,
                                        &mut actions,
                                    );
                                }
                            }
                        });
                });
        });
    actions
}

fn render_general_tab(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let pal = view.palette;
    card(ui, pal, |ui| {
        let mut locale = loc;
        let label = t(loc, "Dil", "Language");
        if setting_row(ui, pal, label, None, |ui, width| {
            drop_down(
                ui,
                pal,
                "settings_language",
                width,
                &mut locale,
                Locale::ALL,
                Locale::native_name,
            )
        })
        .changed()
        {
            actions.set_locale = Some(locale);
        }
        let mut theme = view.theme_pref;
        let label = t(loc, "Tema", "Theme");
        if setting_row(ui, pal, label, None, |ui, width| {
            drop_down(
                ui,
                pal,
                "settings_theme",
                width,
                &mut theme,
                ThemePreference::ALL,
                |pref| theme_label(loc, pref),
            )
        })
        .changed()
        {
            actions.set_theme = Some(theme);
        }
    });
}

/// Switches for sharing a new session and for only watching it. Returns whether one changed.
fn session_switches(
    ui: &mut egui::Ui,
    defaults: &mut LaunchOptions,
    pal: &AppPalette,
    loc: Locale,
) -> bool {
    let shared = t(
        loc,
        "Oturumu diğer kullanıcılarla paylaş",
        "Share the session with other viewers",
    );
    let view_only = t(
        loc,
        "Yalnızca izle; klavye ve fare gönderme",
        "View only; do not send keyboard and mouse",
    );
    let shared_changed = switch_row(ui, pal, &mut defaults.shared, shared, None).changed();
    switch_row(ui, pal, &mut defaults.view_only, view_only, None).changed() || shared_changed
}

fn render_connection_tab(
    ui: &mut egui::Ui,
    defaults: &mut LaunchOptions,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    hint(
        ui,
        pal,
        t(
            loc,
            "Yeni bağlantılar bu ayarlarla açılır. Kayıtlı cihazların kendi ayarları vardır.",
            "New connections start with these settings. Saved devices have their own.",
        ),
    );
    ui.add_space(6.0);

    let mut changed = false;
    card(ui, pal, |ui| {
        let label = t(loc, "Şifreleme", "Encryption");
        changed |= setting_row(ui, pal, label, None, |ui, width| {
            drop_down(
                ui,
                pal,
                "settings_encryption",
                width,
                &mut defaults.encryption,
                &ENCRYPTION_LEVELS,
                |level| encryption_label(loc, level),
            )
        })
        .changed();
        let label = t(loc, "Kodlama", "Encoding");
        changed |= setting_row(ui, pal, label, None, |ui, width| {
            drop_down(
                ui,
                pal,
                "settings_encoding",
                width,
                &mut defaults.encoding,
                &ENCODINGS,
                |preset| preset.label(loc),
            )
        })
        .changed();
        let label = t(loc, "Görüntü kalitesi", "Image quality");
        changed |= setting_row(ui, pal, label, None, |ui, width| {
            drop_down(
                ui,
                pal,
                "settings_quality",
                width,
                &mut defaults.quality_mode,
                &QUALITIES,
                |mode| quality_label(loc, mode),
            )
        })
        .changed();
        let label = t(loc, "Ölçekleme", "Scaling");
        changed |= setting_row(ui, pal, label, None, |ui, width| {
            drop_down(
                ui,
                pal,
                "settings_scaling",
                width,
                &mut defaults.scaling,
                &SCALINGS,
                |mode| scaling_label(loc, mode),
            )
        })
        .changed();
        let label = t(loc, "Proxy", "Proxy");
        let description = t(
            loc,
            "direct, system veya socks5://adres:port",
            "direct, system or socks5://host:port",
        );
        changed |= setting_row(ui, pal, label, Some(description), |ui, width| {
            text_field(
                ui,
                width,
                egui::TextEdit::singleline(&mut defaults.proxy_setting).hint_text("direct"),
            )
        })
        .changed();
        changed |= session_switches(ui, defaults, pal, loc);
    });
    actions.connection_defaults_changed = changed;
}

fn validate_new_master_password(pw: &str, confirm: &str, locale: Locale) -> Result<(), String> {
    if pw.chars().count() < MIN_MASTER_PASSWORD_CHARS {
        return Err(match locale {
            Locale::Tr => {
                format!("Ana parola en az {MIN_MASTER_PASSWORD_CHARS} karakter olmalı.")
            }
            Locale::En => {
                format!(
                    "The master password needs at least {MIN_MASTER_PASSWORD_CHARS} characters."
                )
            }
        });
    }
    if pw != confirm {
        return Err(t(
            locale,
            "Girilen ana parolalar aynı değil.",
            "The master passwords do not match.",
        )
        .to_owned());
    }
    Ok(())
}

/// Row for the time without activity after which something happens, in seconds (`0` = never).
pub fn timeout_row(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    id: &str,
    label: &str,
    secs: &mut u64,
    choices: &[u64],
    locale: Locale,
) -> egui::Response {
    let mut choices = choices.to_vec();
    if !choices.contains(secs) {
        choices.push(*secs);
        choices.sort_unstable();
    }
    setting_row(ui, pal, label, None, |ui, width| {
        drop_down(ui, pal, id, width, secs, &choices, |secs| {
            timeout_option_label(locale, secs)
        })
    })
}

fn timeout_option_label(locale: Locale, secs: u64) -> String {
    match secs {
        0 => t(locale, "Hiçbir zaman", "Never").to_owned(),
        60 => t(locale, "1 dakika", "1 minute").to_owned(),
        3600 => t(locale, "1 saat", "1 hour").to_owned(),
        secs if secs % 60 == 0 => {
            let minutes = secs / 60;
            match locale {
                Locale::Tr => format!("{minutes} dakika"),
                Locale::En => format!("{minutes} minutes"),
            }
        }
        secs => match locale {
            Locale::Tr => format!("{secs} saniye"),
            Locale::En => format!("{secs} seconds"),
        },
    }
}

fn render_passwords_tab(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    let ps = view.password_storage;

    if !ps.remember_passwords_allowed {
        let text = t(
            loc,
            "Parola kaydetme yapılandırmada kapalı (RememberPasswords).",
            "Saving passwords is turned off in the configuration (RememberPasswords).",
        );
        notice(ui, pal, Notice::Warning, text, |_| {});
    }
    if let Some(error) = state.passwords.form_error.as_deref().or(ps.vault_error) {
        notice(ui, pal, Notice::Error, error, |_| {});
    }
    if let Some(note) = ps.vault_notice {
        notice(ui, pal, Notice::Info, note, |_| {});
    }

    card(ui, pal, |ui| {
        render_backend_selector(ui, state, ps, loc, pal, actions);
    });

    form_group(ui, t(loc, "Ana parolalı kasa", "Master password vault"));
    let status = match ps.vault_status {
        VaultStatus::NotCreated => t(loc, "Oluşturulmadı", "Not created").to_owned(),
        VaultStatus::Locked => t(loc, "Kilitli", "Locked").to_owned(),
        VaultStatus::Unlocked { entry_count } => match loc {
            Locale::Tr => format!("Açık · {entry_count} parola"),
            Locale::En => format!("Unlocked · {entry_count} passwords"),
        },
    };
    if ps.vault_status == VaultStatus::NotCreated {
        render_vault_create_form(ui, state, ps.vault_busy, loc, pal, actions);
        return;
    }
    let unlocked = ps.vault_status != VaultStatus::Locked;
    card(ui, pal, |ui| {
        let label = t(loc, "Durum", "Status");
        setting_row(ui, pal, label, Some(&status), |ui, _| {
            if ps.vault_busy {
                return ui.add(egui::Spinner::new().size(14.0).color(pal.accent));
            }
            if !unlocked {
                return ui.label("");
            }
            let lock = ui.add(secondary_button(pal, t(loc, "Şimdi kilitle", "Lock now")));
            if lock.clicked() {
                state.passwords.clear_secrets(ui.ctx());
                actions.vault_action = Some(VaultSettingsAction::LockVault);
            }
            lock
        });
        if !unlocked {
            render_vault_unlock_form(ui, state, ps.vault_busy, loc, pal, actions);
        }
        render_vault_timeout(ui, ps, loc, pal, actions);
    });
    if unlocked {
        render_vault_change_password_form(ui, state, ps.vault_busy, loc, pal, actions);
    }
    render_vault_wipe_section(ui, state, ps.vault_busy, loc, pal, actions);
}

fn render_backend_selector(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    ps: PasswordStorageView<'_>,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    let mut backend = state
        .passwords
        .pending_backend_switch
        .unwrap_or(ps.active_backend);
    let label = t(
        loc,
        "Parolaların saklandığı yer",
        "Where passwords are kept",
    );
    if setting_row(ui, pal, label, None, |ui, width| {
        ui.add_enabled_ui(!ps.vault_busy, |ui| {
            drop_down(
                ui,
                pal,
                "settings_password_backend",
                width,
                &mut backend,
                &[SecretBackend::OsKeyring, SecretBackend::MasterVault],
                |backend| secret_backend_label(loc, backend),
            )
        })
        .inner
    })
    .changed()
    {
        state.passwords.form_error = None;
        state.passwords.pending_backend_switch = Some(backend);
    }
    match state.passwords.pending_backend_switch {
        Some(target) if target == ps.active_backend => {
            state.passwords.pending_backend_switch = None;
        }
        Some(target) => block_row(ui, pal, |ui| {
            render_backend_switch_confirm(ui, state, target, ps, loc, pal, actions);
        }),
        None => {}
    }

    if state.passwords.pending_backend_switch.is_none()
        && matches!(ps.vault_status, VaultStatus::Unlocked { .. })
    {
        let (from, to, label) = match ps.active_backend {
            SecretBackend::MasterVault => (
                SecretBackend::OsKeyring,
                SecretBackend::MasterVault,
                t(
                    loc,
                    "Anahtarlıktaki parolaları kasaya taşı",
                    "Move passwords from the keyring to the vault",
                ),
            ),
            SecretBackend::OsKeyring => (
                SecretBackend::MasterVault,
                SecretBackend::OsKeyring,
                t(
                    loc,
                    "Kasadaki parolaları anahtarlığa taşı",
                    "Move passwords from the vault to the keyring",
                ),
            ),
        };
        let move_button = t(loc, "Taşı", "Move");
        if setting_row(ui, pal, label, None, |ui, _| {
            ui.add_enabled(!ps.vault_busy, secondary_button(pal, move_button))
        })
        .clicked()
        {
            actions.vault_action = Some(VaultSettingsAction::MigratePasswords { from, to });
        }
    }
}

const fn backend_switch_hint(
    loc: Locale,
    target: SecretBackend,
    vault_exists: bool,
    vault_unlocked: bool,
) -> &'static str {
    if matches!(target, SecretBackend::MasterVault) && !vault_exists {
        t(
            loc,
            "Henüz bir kasa yok. Önce aşağıdan bir kasa oluşturun.",
            "There is no vault yet. Create one below first.",
        )
    } else if !vault_exists {
        t(
            loc,
            "Taşınacak parola yok.",
            "There are no passwords to move.",
        )
    } else if !vault_unlocked {
        t(
            loc,
            "Kayıtlı parolaları da taşımak için önce kasanın kilidini açın.",
            "To move the saved passwords as well, unlock the vault first.",
        )
    } else {
        t(
            loc,
            "Kayıtlı cihazların parolaları yeni yere taşınıp eskisinden silinebilir.",
            "The passwords of saved devices can be moved to the new place and removed from the old one.",
        )
    }
}

fn render_backend_switch_confirm(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    target: SecretBackend,
    ps: PasswordStorageView<'_>,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    let vault_exists = ps.vault_status != VaultStatus::NotCreated;
    let vault_unlocked = matches!(ps.vault_status, VaultStatus::Unlocked { .. });
    hint(
        ui,
        pal,
        backend_switch_hint(loc, target, vault_exists, vault_unlocked),
    );
    let mut switch = None;
    ui.horizontal_wrapped(|ui| {
        if vault_unlocked
            && ui
                .add_enabled(
                    !ps.vault_busy,
                    primary_button(pal, t(loc, "Taşı ve geç", "Move and switch")),
                )
                .clicked()
        {
            switch = Some(true);
        }
        if (target == SecretBackend::OsKeyring || vault_exists)
            && ui
                .add_enabled(
                    !ps.vault_busy,
                    secondary_button(pal, t(loc, "Taşımadan geç", "Switch without moving")),
                )
                .clicked()
        {
            switch = Some(false);
        }
        if ui
            .add(ghost_button(pal, t(loc, "İptal", "Cancel")))
            .clicked()
        {
            state.passwords.pending_backend_switch = None;
        }
    });
    if let Some(migrate_passwords) = switch {
        actions.vault_action = Some(VaultSettingsAction::SwitchBackend {
            target,
            migrate_passwords,
        });
        state.passwords.pending_backend_switch = None;
    }
}

fn render_vault_timeout(
    ui: &mut egui::Ui,
    ps: PasswordStorageView<'_>,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    let mut timeout = ps.vault_timeout_secs;
    let label = t(loc, "Boştayken kilitle", "Lock when idle");
    let choices = [0, 60, 300, 900, 1800, 3600];
    let id = "settings_vault_timeout";
    if timeout_row(ui, pal, id, label, &mut timeout, &choices, loc).changed() {
        actions.vault_action = Some(VaultSettingsAction::SetTimeoutSecs(timeout));
    }
}

fn password_row(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    label: &str,
    id: &'static str,
    value: &mut Zeroizing<String>,
    visible: bool,
    enabled: bool,
) -> egui::Response {
    setting_row(ui, pal, label, None, |ui, width| {
        ui.add_enabled_ui(enabled, |ui| {
            text_field(
                ui,
                width,
                egui::TextEdit::singleline(&mut **value)
                    .id(egui::Id::unique(id))
                    .password(!visible),
            )
        })
        .inner
    })
}

/// Submit button on the right with the "show passwords" box on the left.
fn password_form_footer(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    visible: &mut bool,
    loc: Locale,
    enabled: bool,
    button: StyledButton,
) -> bool {
    block_row(ui, pal, |ui| {
        ui.horizontal(|ui| {
            check(ui, pal, visible, t(loc, "Parolayı göster", "Show password"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_enabled(enabled, button).clicked()
            })
            .inner
        })
        .inner
    })
}

fn render_vault_create_form(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    busy: bool,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    hint(
        ui,
        pal,
        t(
            loc,
            "Parolaları bu bilgisayarda, sizin belirlediğiniz tek bir parolayla şifreler. Ana parola unutulursa kurtarılamaz.",
            "Encrypts passwords on this computer with one password you choose. A forgotten master password cannot be recovered.",
        ),
    );
    ui.add_space(4.0);
    let visible = state.passwords.show_passwords;
    let submitted = card(ui, pal, |ui| {
        password_row(
            ui,
            pal,
            t(loc, "Ana parola", "Master password"),
            VAULT_CREATE_PW_ID,
            &mut state.passwords.create_password,
            visible,
            !busy,
        );
        password_row(
            ui,
            pal,
            t(loc, "Ana parola, yeniden", "Repeat master password"),
            VAULT_CREATE_CONFIRM_ID,
            &mut state.passwords.create_confirm,
            visible,
            !busy,
        );
        password_form_footer(
            ui,
            pal,
            &mut state.passwords.show_passwords,
            loc,
            !busy,
            primary_button(pal, t(loc, "Kasa oluştur", "Create vault")),
        )
    });
    if !submitted {
        return;
    }
    match validate_new_master_password(
        &state.passwords.create_password,
        &state.passwords.create_confirm,
        loc,
    ) {
        Ok(()) => {
            let master_password = std::mem::take(&mut state.passwords.create_password);
            state.passwords.clear_secrets(ui.ctx());
            state.passwords.form_error = None;
            actions.vault_action = Some(VaultSettingsAction::CreateVault { master_password });
        }
        Err(message) => state.passwords.form_error = Some(message),
    }
}

fn render_vault_unlock_form(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    busy: bool,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    let visible = state.passwords.show_passwords;
    let field = password_row(
        ui,
        pal,
        t(loc, "Ana parola", "Master password"),
        VAULT_UNLOCK_PW_ID,
        &mut state.passwords.unlock_password,
        visible,
        !busy,
    );
    let can_unlock = !busy && !state.passwords.unlock_password.is_empty();
    let enter = can_unlock && field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    if password_form_footer(
        ui,
        pal,
        &mut state.passwords.show_passwords,
        loc,
        can_unlock,
        primary_button(pal, t(loc, "Kilidi aç", "Unlock")),
    ) || enter
    {
        let master_password = std::mem::take(&mut state.passwords.unlock_password);
        state.passwords.clear_secrets(ui.ctx());
        state.passwords.form_error = None;
        actions.vault_action = Some(VaultSettingsAction::UnlockVault { master_password });
    }
}

fn render_vault_change_password_form(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    busy: bool,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    form_group(
        ui,
        t(loc, "Ana parolayı değiştir", "Change master password"),
    );
    let visible = state.passwords.show_passwords;
    let submitted = card(ui, pal, |ui| {
        let passwords = &mut state.passwords;
        for (label, id, value) in [
            (
                t(loc, "Şimdiki ana parola", "Current master password"),
                VAULT_CHANGE_CURR_ID,
                &mut passwords.change_current,
            ),
            (
                t(loc, "Yeni ana parola", "New master password"),
                VAULT_CHANGE_NEW_ID,
                &mut passwords.change_new,
            ),
            (
                t(
                    loc,
                    "Yeni ana parola, yeniden",
                    "Repeat new master password",
                ),
                VAULT_CHANGE_CONFIRM_ID,
                &mut passwords.change_confirm,
            ),
        ] {
            password_row(ui, pal, label, id, value, visible, !busy);
        }
        let can_submit = !busy && !state.passwords.change_current.is_empty();
        password_form_footer(
            ui,
            pal,
            &mut state.passwords.show_passwords,
            loc,
            can_submit,
            secondary_button(pal, t(loc, "Değiştir", "Change")),
        )
    });
    if !submitted {
        return;
    }
    match validate_new_master_password(
        &state.passwords.change_new,
        &state.passwords.change_confirm,
        loc,
    ) {
        Ok(()) => {
            let current = std::mem::take(&mut state.passwords.change_current);
            let new_password = std::mem::take(&mut state.passwords.change_new);
            state.passwords.clear_secrets(ui.ctx());
            state.passwords.form_error = None;
            actions.vault_action = Some(VaultSettingsAction::ChangeMasterPassword {
                current,
                new_password,
            });
        }
        Err(message) => state.passwords.form_error = Some(message),
    }
}

fn render_vault_wipe_section(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    busy: bool,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    form_group(ui, t(loc, "Kasayı sil", "Delete vault"));
    card(ui, pal, |ui| {
        let label = t(loc, "Bütün parolaları sil", "Delete every password");
        let description = t(
            loc,
            "Geri alınamaz. Ana parolayı unuttuysanız tek yol budur.",
            "Cannot be undone. This is the only way forward if you forgot the master password.",
        );
        setting_row(ui, pal, label, Some(description), |ui, _| {
            if !state.passwords.pending_wipe_confirm {
                let button = danger_button(pal, t(loc, "Kasayı sil…", "Delete vault…"));
                let button = ui.add_enabled(!busy, button);
                state.passwords.pending_wipe_confirm = button.clicked();
                return button;
            }
            let confirm = danger_button(pal, t(loc, "Silmeyi onayla", "Confirm deletion"));
            let confirm = ui.add_enabled(!busy, confirm);
            if confirm.clicked() {
                state.passwords.pending_wipe_confirm = false;
                state.passwords.clear_secrets(ui.ctx());
                actions.vault_action = Some(VaultSettingsAction::WipeVault);
            }
            if ui
                .add(ghost_button(pal, t(loc, "İptal", "Cancel")))
                .clicked()
            {
                state.passwords.pending_wipe_confirm = false;
            }
            confirm
        });
    });
}

#[allow(clippy::too_many_lines)]
fn render_known_servers_tab(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    let empty = view.known_identities.is_empty()
        && view.unencrypted_approvals.is_empty()
        && view.encrypted_only_hosts.is_empty();
    if empty {
        ui.label(t(loc, "Henüz kayıtlı sunucu yok", "No known servers yet"));
        hint(
            ui,
            pal,
            t(
                loc,
                "Güvendiğiniz sunucu imzaları ve şifresiz bağlantı izinleri burada görünür.",
                "Server signatures you trust and permissions for unencrypted connections appear here.",
            ),
        );
        return;
    }
    hint(
        ui,
        pal,
        t(
            loc,
            "Kaldırılan sunucu bir sonraki bağlantıda yeniden doğrulanır.",
            "A removed server is verified again on the next connection.",
        ),
    );
    ui.add_space(4.0);
    let width = ui.available_width().min(320.0);
    text_field(
        ui,
        width,
        egui::TextEdit::singleline(&mut state.known_servers_filter)
            .hint_text(t(loc, "Ara", "Search")),
    );

    let query = state.known_servers_filter.trim().to_ascii_lowercase();
    let matches = |host: &str| query.is_empty() || host.to_ascii_lowercase().contains(&query);
    let mut shown = false;

    let identities = view
        .known_identities
        .iter()
        .filter(|record| matches_identity_filter(record, &query))
        .map(|record| KnownServer {
            host: &record.host_port,
            detail: format!("{} · {}", identity_kind(&record.kind), record.words),
            fingerprint: Some(&record.sha256_hex),
            removal: KnownServerRemoval::Identity {
                host_port: record.host_port.clone(),
                kind: record.kind.clone(),
            },
        });
    shown |= render_known_server_group(
        ui,
        t(loc, "Güvenilen imzalar", "Trusted signatures"),
        identities,
        state,
        loc,
        pal,
        actions,
    );
    let approvals = view
        .unencrypted_approvals
        .iter()
        .filter(|record| matches(&record.host_port))
        .map(|record| KnownServer {
            host: &record.host_port,
            detail: String::new(),
            fingerprint: None,
            removal: KnownServerRemoval::UnencryptedApproval {
                host_port: record.host_port.clone(),
            },
        });
    shown |= render_known_server_group(
        ui,
        t(
            loc,
            "Şifresiz bağlantı izinleri",
            "Unencrypted connections allowed",
        ),
        approvals,
        state,
        loc,
        pal,
        actions,
    );
    let history = view
        .encrypted_only_hosts
        .iter()
        .filter(|host| matches(host))
        .map(|host| KnownServer {
            host,
            detail: String::new(),
            fingerprint: None,
            removal: KnownServerRemoval::EncryptedHistory {
                host_port: host.clone(),
            },
        });
    shown |= render_known_server_group(
        ui,
        t(
            loc,
            "Daha önce şifreli bağlanılanlar",
            "Connected with encryption before",
        ),
        history,
        state,
        loc,
        pal,
        actions,
    );
    if !shown {
        ui.add_space(8.0);
        hint(
            ui,
            pal,
            t(loc, "Eşleşen sunucu yok.", "No matching servers."),
        );
    }
}

fn matches_identity_filter(rec: &TofuIdentityRecord, query_lower: &str) -> bool {
    query_lower.is_empty()
        || rec.host_port.to_ascii_lowercase().contains(query_lower)
        || rec.kind.to_ascii_lowercase().contains(query_lower)
        || rec.sha256_hex.to_ascii_lowercase().contains(query_lower)
        || rec.words.to_ascii_lowercase().contains(query_lower)
}

fn identity_kind(kind: &str) -> &'static str {
    if kind.eq_ignore_ascii_case("x509") {
        "X.509"
    } else if kind.eq_ignore_ascii_case("rsa") {
        "RSA"
    } else {
        "?"
    }
}

struct KnownServer<'a> {
    host: &'a str,
    detail: String,
    fingerprint: Option<&'a String>,
    removal: KnownServerRemoval,
}

/// Lists one kind of record. Returns `false` when there is nothing to list.
fn render_known_server_group<'a>(
    ui: &mut egui::Ui,
    heading: &str,
    servers: impl Iterator<Item = KnownServer<'a>>,
    state: &mut SettingsDialogState,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) -> bool {
    let mut servers = servers.peekable();
    if servers.peek().is_none() {
        return false;
    }
    form_group(ui, heading);
    card(ui, pal, |ui| {
        for server in servers {
            block_row(ui, pal, |ui| {
                ui.push_id((heading, server.host, &server.detail), |ui| {
                    render_known_server(ui, &server, state, loc, pal, actions);
                });
            });
        }
    });
    true
}

fn render_known_server(
    ui: &mut egui::Ui,
    server: &KnownServer<'_>,
    state: &mut SettingsDialogState,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            render_removal_controls(ui, state, &server.removal, loc, pal, actions);
            if let Some(fingerprint) = server.fingerprint {
                let tooltip = t(loc, "SHA-256 değerini kopyala", "Copy SHA-256 value");
                if icon_button(ui, pal, Icon::Clipboard, false, tooltip).clicked() {
                    ui.copy_text(fingerprint.clone());
                }
            }
            // A single line lines up with the buttons beside it.
            let layout = if server.detail.is_empty() {
                egui::Layout::left_to_right(egui::Align::Center)
            } else {
                egui::Layout::top_down(egui::Align::Min)
            };
            ui.with_layout(layout, |ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.add(egui::Label::new(server.host).truncate());
                if !server.detail.is_empty() {
                    let label = egui::Label::new(caption(pal, &server.detail)).truncate();
                    let response = ui.add(label);
                    if let Some(fingerprint) = server.fingerprint {
                        response.on_hover_text(fingerprint);
                    }
                }
            });
        });
    });
}

fn render_removal_controls(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    target: &KnownServerRemoval,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    if state.pending_removal.as_ref() != Some(target) {
        if ui
            .add(ghost_button(pal, t(loc, "Kaldır", "Remove")))
            .clicked()
        {
            state.pending_removal = Some(target.clone());
        }
        return;
    }
    if ui
        .add(danger_button(
            pal,
            t(loc, "Kaldırmayı onayla", "Confirm removal"),
        ))
        .clicked()
    {
        actions.remove_known_server = Some(target.clone());
        state.pending_removal = None;
    }
    if ui
        .add(ghost_button(pal, t(loc, "İptal", "Cancel")))
        .clicked()
    {
        state.pending_removal = None;
    }
}

fn render_history_tab(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let pal = view.palette;
    card(ui, pal, |ui| {
        let mut keep = view.keep_history;
        let label = t(
            loc,
            "Bağlantı geçmişini tut",
            "Keep a history of connections",
        );
        let description = t(
            loc,
            "Biten bağlantılar yalnızca bu bilgisayarda saklanır.",
            "Finished connections are only stored on this computer.",
        );
        if switch_row(ui, pal, &mut keep, label, Some(description)).changed() {
            actions.set_keep_history = Some(keep);
        }
        if !view.history.is_empty() {
            let label = t(loc, "Geçmişi sil", "Delete the history");
            actions.clear_history = setting_row(ui, pal, label, None, |ui, _| {
                ui.add(secondary_button(pal, t(loc, "Temizle", "Clear")))
            })
            .clicked();
        }
    });
    for (incoming, heading) in [
        (false, t(loc, "Bağlandıklarım", "Connections I made")),
        (
            true,
            t(
                loc,
                "Bu bilgisayara bağlananlar",
                "Connections to this computer",
            ),
        ),
    ] {
        let mut entries = view
            .history
            .iter()
            .filter(|entry| entry.incoming == incoming)
            .peekable();
        if entries.peek().is_none() {
            continue;
        }
        form_group(ui, heading);
        card(ui, pal, |ui| {
            for entry in entries {
                block_row(ui, pal, |ui| render_history_entry(ui, entry, loc, pal));
            }
        });
    }
}

fn render_history_entry(ui: &mut egui::Ui, entry: &HistoryEntry, loc: Locale, pal: &AppPalette) {
    ui.spacing_mut().item_spacing.y = 1.0;
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(caption(pal, local_date_time(entry.started_unix, loc)));
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                let name = match &entry.user {
                    Some(user) => format!("{user} · {}", entry.peer),
                    None => entry.peer.clone(),
                };
                ui.add(egui::Label::new(name).truncate());
            });
        });
    });
    let length = duration_label(entry.ended_unix - entry.started_unix, loc);
    let detail = format!("{length} · {}", entry.security);
    ui.add(egui::Label::new(caption(pal, detail)).truncate());
}

/// Date and time of day of a unix timestamp in the time zone of this computer.
fn local_date_time(unix: i64, locale: Locale) -> String {
    let utc = OffsetDateTime::from_unix_timestamp(unix).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    let time = utc.to_offset(UtcOffset::local_offset_at(utc).unwrap_or(UtcOffset::UTC));
    let (year, month, day) = (time.year(), u8::from(time.month()), time.day());
    let (hour, minute) = (time.hour(), time.minute());
    match locale {
        Locale::Tr => format!("{day:02}.{month:02}.{year} {hour:02}:{minute:02}"),
        Locale::En => format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}"),
    }
}

/// How long something took, to the minute.
fn duration_label(secs: i64, locale: Locale) -> String {
    let (hour, minute) = match locale {
        Locale::Tr => ("sa", "dk"),
        Locale::En => ("h", "min"),
    };
    let minutes = secs / 60;
    match (minutes / 60, minutes % 60) {
        (0, ..1) => t(locale, "1 dakikadan kısa", "Less than a minute").to_owned(),
        (0, minutes) => format!("{minutes} {minute}"),
        (hours, 0) => format!("{hours} {hour}"),
        (hours, minutes) => format!("{hours} {hour} {minutes} {minute}"),
    }
}

fn render_system_tab(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let pal = view.palette;

    ui.label(strong(t(loc, "Güncellemeler", "Updates")));
    card(ui, pal, |ui| {
        let mut startup = view.startup_update_check;
        let label = t(
            loc,
            "Açılışta güncellemeleri denetle",
            "Check for updates on startup",
        );
        if switch_row(ui, pal, &mut startup, label, None).changed() {
            actions.set_startup_update_check = Some(startup);
        }
        let version = match (view.update_available_version, loc) {
            (Some(version), Locale::Tr) => format!("Sürüm {version} indirilebilir"),
            (Some(version), Locale::En) => format!("Version {version} is available"),
            (None, _) => format!("{} {}", t(loc, "Sürüm", "Version"), branding::APP_VERSION),
        };
        setting_row(
            ui,
            pal,
            branding::APP_DISPLAY_NAME,
            Some(&version),
            |ui, _| render_update_check(ui, view, actions),
        );
    });

    form_group(ui, t(loc, "Önizlemeler", "Previews"));
    card(ui, pal, |ui| {
        let mut save = view.save_thumbnails;
        let label = t(loc, "Masaüstü önizlemeleri", "Desktop previews");
        let description = t(
            loc,
            "Kart görünümünde göstermek için kaydedilir.",
            "Saved to show them in the card view.",
        );
        if switch_row(ui, pal, &mut save, label, Some(description)).changed() {
            actions.set_save_thumbnails = Some(save);
        }
        let label = t(loc, "Kayıtlı önizlemeleri sil", "Delete saved previews");
        actions.clear_thumbnails = setting_row(ui, pal, label, None, |ui, _| {
            ui.add(secondary_button(pal, t(loc, "Temizle", "Clear")))
        })
        .clicked();
    });

    form_group(ui, t(loc, "Bakım", "Maintenance"));
    card(ui, pal, |ui| {
        render_association(ui, view, actions);
        let label = t(loc, "Tanılama paketi", "Diagnostics package");
        let description = t(
            loc,
            "Günlükler, yapılandırma ve sistem bilgisi; parola içermez",
            "Logs, configuration and system information, without passwords",
        );
        actions.export_diagnostics_zip = setting_row(ui, pal, label, Some(description), |ui, _| {
            ui.add(secondary_button(pal, t(loc, "Dışa aktar", "Export")))
        })
        .clicked();
        if let Ok(paths) = AppPaths::resolve_default() {
            block_row(ui, pal, |ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(t(loc, "Veri klasörü", "Data directory"));
                ui.add(
                    egui::Label::new(caption(pal, paths.data_dir.display().to_string()))
                        .wrap()
                        .selectable(true),
                );
            });
        }
    });
}

fn render_association(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let installed = view.association == Some(AssociationStatus::Installation);
    let mut on = installed || view.association == Some(AssociationStatus::User);
    let label = t(
        loc,
        "Bağlantıları ve .vnc dosyalarını RustVNC ile aç",
        "Open links and .vnc files with RustVNC",
    );
    let description = if installed {
        t(
            loc,
            "Kurulum tarafından ayarlandı.",
            "Set by the installation.",
        )
    } else {
        t(
            loc,
            "rustvnc:// bağlantıları ve bağlantı dosyaları",
            "rustvnc:// links and connection files",
        )
    };
    let changeable = view.association.is_some() && !installed;
    ui.add_enabled_ui(changeable, |ui| {
        if switch_row(ui, view.palette, &mut on, label, Some(description)).changed() {
            actions.set_association = Some(on);
        }
    });
}

fn render_update_check(
    ui: &mut egui::Ui,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
) -> egui::Response {
    let label = if view.update_checking {
        t(view.locale, "Denetleniyor…", "Checking…")
    } else {
        t(view.locale, "Güncellemeleri denetle", "Check for updates")
    };
    let button = secondary_button(view.palette, label);
    let button = ui.add_enabled(!view.update_checking, button);
    actions.check_updates |= button.clicked();
    button
}

fn render_about_tab(
    ui: &mut egui::Ui,
    app_icon: Option<&egui::TextureHandle>,
    view: &SettingsView<'_>,
    show_font_licenses: &mut bool,
    actions: &mut SettingsActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    ui.horizontal(|ui| {
        if let Some(icon) = app_icon {
            ui.add(egui::Image::new((icon.id(), egui::Vec2::splat(48.0))));
            ui.add_space(4.0);
        }
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(strong(branding::APP_DISPLAY_NAME).size(16.0));
            ui.label(caption(
                pal,
                format!(
                    "{} {} · {} {}",
                    t(loc, "Sürüm", "Version"),
                    branding::APP_VERSION,
                    std::env::consts::OS,
                    std::env::consts::ARCH
                ),
            ));
        });
    });
    ui.add_space(8.0);
    ui.add(
        egui::Label::new(t(
            loc,
            "Windows, macOS ve Linux için VNC istemcisi ve sunucusu.",
            "VNC viewer and server for Windows, macOS and Linux.",
        ))
        .wrap(),
    );
    ui.add_space(4.0);
    hint(
        ui,
        pal,
        &format!(
            "{}: {DEVELOPER_NAME} · {}: MIT / Apache-2.0",
            t(loc, "Geliştirici", "Developer"),
            t(loc, "Lisans", "License"),
        ),
    );
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        render_update_check(ui, view, actions);
        actions.open_github = ui
            .add(secondary_button(
                pal,
                t(loc, "GitHub sayfası", "GitHub page"),
            ))
            .clicked();
        let licenses = t(loc, "Yazı tipi lisansları", "Font licenses");
        if ui.add(secondary_button(pal, licenses)).clicked() {
            *show_font_licenses = !*show_font_licenses;
        }
    });
    if *show_font_licenses {
        for (font, text) in FONT_LICENSES {
            ui.add_space(12.0);
            ui.label(strong(font));
            ui.add(egui::Label::new(caption(pal, text)).wrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::apply_theme;

    fn collect_texts(output: &egui::FullOutput) -> String {
        fn walk(shape: &egui::epaint::Shape, out: &mut String) {
            match shape {
                egui::epaint::Shape::Text(text) => {
                    out.push_str(text.galley.text());
                    out.push('\n');
                }
                egui::epaint::Shape::Vec(shapes) => {
                    for s in shapes {
                        walk(s, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = String::new();
        for clipped in &output.shapes {
            walk(&clipped.shape, &mut out);
        }
        out
    }

    #[test]
    fn known_servers_tab_renders_empty_state() {
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, true);
        let mut defaults = LaunchOptions::default();

        for locale in [Locale::Tr, Locale::En] {
            let mut state = SettingsDialogState {
                tab: SettingsTab::KnownServers,
                ..Default::default()
            };
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(720.0, 520.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    let _ = render_settings_page(
                        ui,
                        &mut state,
                        &mut defaults,
                        None,
                        &SettingsView {
                            locale,
                            theme_pref: ThemePreference::Dark,
                            palette: &palette,
                            startup_update_check: true,
                            save_thumbnails: true,
                            keep_history: true,
                            history: &[],
                            update_checking: false,
                            association: Some(AssociationStatus::User),
                            update_available_version: None,
                            known_identities: &[],
                            unencrypted_approvals: &[],
                            encrypted_only_hosts: &[],
                            password_storage: PasswordStorageView::default(),
                        },
                    );
                },
            );
            output.textures_delta.clear();
            let text = collect_texts(&output);
            assert!(text.contains(t(
                locale,
                "Henüz kayıtlı sunucu yok",
                "No known servers yet"
            )));
        }
    }

    #[test]
    fn known_servers_tab_filters_and_shows_removal_confirmation() {
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, true);
        let mut defaults = LaunchOptions::default();

        let identities = vec![
            TofuIdentityRecord {
                host_port: "alpha.lan:5900".to_owned(),
                kind: "x509".to_owned(),
                sha256_hex: "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF".to_owned(),
                words: "amber-anchor-atlas-aurora-badger-beacon".to_owned(),
                first_seen_unix: 100,
                last_seen_unix: 200,
            },
            TofuIdentityRecord {
                host_port: "beta.lan:5900".to_owned(),
                kind: "rsa".to_owned(),
                sha256_hex: "AA:BB:CC:DD".to_owned(),
                words: "cedar-cobalt-comet-compass-coral-crane".to_owned(),
                first_seen_unix: 100,
                last_seen_unix: 200,
            },
        ];
        let approvals = vec![UnencryptedApprovalRecord {
            host_port: "plain.lan:5900".to_owned(),
            approved_unix: 150,
        }];
        let mut state = SettingsDialogState {
            tab: SettingsTab::KnownServers,
            known_servers_filter: "alpha".to_owned(),
            pending_removal: Some(KnownServerRemoval::Identity {
                host_port: "alpha.lan:5900".to_owned(),
                kind: "x509".to_owned(),
            }),
            ..Default::default()
        };
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(720.0, 520.0),
                )),
                ..Default::default()
            },
            |ui| {
                let _ = render_settings_page(
                    ui,
                    &mut state,
                    &mut defaults,
                    None,
                    &SettingsView {
                        locale: Locale::En,
                        theme_pref: ThemePreference::Dark,
                        palette: &palette,
                        startup_update_check: true,
                        save_thumbnails: true,
                        keep_history: true,
                        history: &[],
                        update_checking: false,
                        association: Some(AssociationStatus::User),
                        update_available_version: None,
                        known_identities: &identities,
                        unencrypted_approvals: &approvals,
                        encrypted_only_hosts: &[],
                        password_storage: PasswordStorageView::default(),
                    },
                );
            },
        );
        output.textures_delta.clear();
        let text = collect_texts(&output);
        assert!(text.contains("alpha.lan:5900"));
        assert!(text.contains("Confirm removal"));
        assert!(!text.contains("beta.lan:5900"));
        assert!(!text.contains("plain.lan:5900"));
    }

    #[test]
    fn passwords_tab_renders_create_locked_wipe_and_redacts_debug() {
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, true);
        let mut defaults = LaunchOptions::default();

        // Redacting Debug on PasswordSettingsState and VaultSettingsAction
        let pstate = PasswordSettingsState {
            create_password: Zeroizing::new("UltraSecretMaster1!".to_owned()),
            unlock_password: Zeroizing::new("UnlockSecret2!".to_owned()),
            ..Default::default()
        };
        let pdbg = format!("{pstate:?}");
        assert!(!pdbg.contains("UltraSecretMaster1!"));
        assert!(!pdbg.contains("UnlockSecret2!"));
        assert!(pdbg.contains("[REDACTED]"));

        let act = VaultSettingsAction::CreateVault {
            master_password: Zeroizing::new("ActionSecret3!".to_owned()),
        };
        let adbg = format!("{act:?}");
        assert!(!adbg.contains("ActionSecret3!"));
        assert!(adbg.contains("[REDACTED]"));

        // Validation rejects too short or mismatched master password
        assert!(validate_new_master_password("short", "short", Locale::En).is_err());
        assert!(validate_new_master_password("LongPass123", "LongPass124", Locale::En).is_err());
        assert!(validate_new_master_password("LongPass123", "LongPass123", Locale::En).is_ok());

        // Locked vault renders unlock + two-step wipe confirmation
        let mut state = SettingsDialogState {
            tab: SettingsTab::Passwords,
            ..Default::default()
        };
        state.passwords.pending_wipe_confirm = true;
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(720.0, 620.0),
                )),
                ..Default::default()
            },
            |ui| {
                let _ = render_settings_page(
                    ui,
                    &mut state,
                    &mut defaults,
                    None,
                    &SettingsView {
                        locale: Locale::En,
                        theme_pref: ThemePreference::Dark,
                        palette: &palette,
                        startup_update_check: true,
                        save_thumbnails: true,
                        keep_history: true,
                        history: &[],
                        update_checking: false,
                        association: Some(AssociationStatus::User),
                        update_available_version: None,
                        known_identities: &[],
                        unencrypted_approvals: &[],
                        encrypted_only_hosts: &[],
                        password_storage: PasswordStorageView {
                            active_backend: SecretBackend::MasterVault,
                            vault_status: VaultStatus::Locked,
                            ..PasswordStorageView::default()
                        },
                    },
                );
            },
        );
        output.textures_delta.clear();
        let text = collect_texts(&output);
        assert!(text.contains("Master password vault"));
        assert!(text.contains("Locked"));
        assert!(text.contains("Confirm deletion"));
    }

    #[test]
    fn history_times_are_short_and_readable() {
        for (secs, turkish, english) in [
            (-5, "1 dakikadan kısa", "Less than a minute"),
            (59, "1 dakikadan kısa", "Less than a minute"),
            (60, "1 dk", "1 min"),
            (3_600, "1 sa", "1 h"),
            (9_300, "2 sa 35 dk", "2 h 35 min"),
        ] {
            assert_eq!(duration_label(secs, Locale::Tr), turkish);
            assert_eq!(duration_label(secs, Locale::En), english);
        }
        // Noon on 2026-06-15 is the same day in every time zone up to 12 hours away.
        let noon = 1_781_524_800;
        assert!(local_date_time(noon, Locale::Tr).starts_with("15.06.2026 "));
        assert!(local_date_time(noon, Locale::En).starts_with("2026-06-15 "));
    }
}
