//! Native Settings window content and the About dialog (`RustVNC Viewer`).

use std::fmt;

use rfb_config::{
    AppPaths, MIN_MASTER_PASSWORD_CHARS, SecretBackend, TofuIdentityRecord,
    UnencryptedApprovalRecord,
};
use rfb_core::branding;
use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;
use zeroize::{Zeroize, Zeroizing};

use crate::dialogs::{
    clear_password_edit_state, paint_hairline, secret_backend_label, show_compact_modal,
};
use crate::i18n::{
    Locale, TextKey, encryption_label, quality_label, scaling_label, t, theme_label, tr,
};
use crate::session_state::ScalingMode;
use crate::theme::{
    AppPalette, ThemePreference, ToolbarIcon, badge_pill, danger_button, ghost_button,
    paint_monitor_glyph, primary_button, secondary_button, tiny_icon_button, toolbar_toggle,
};
use crate::viewer::{EncodingPreset, LaunchOptions};

/// Developer attribution shown in the About popup.
const DEVELOPER_NAME: &str = "Enes Eliağır";

/// Repository HTTPS URL opened from the About dialog.
const GITHUB_REPO_URL: &str = "https://github.com/TheRaven815/rust_vnc";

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
    /// Startup update check, URI registration, diagnostics export, cache cleanup.
    System,
}

impl SettingsTab {
    const ALL: [Self; 5] = [
        Self::General,
        Self::Connection,
        Self::Passwords,
        Self::KnownServers,
        Self::System,
    ];

    fn title(self, locale: Locale) -> &'static str {
        match self {
            Self::General => tr(locale, TextKey::SettingsTabGeneral),
            Self::Connection => tr(locale, TextKey::SettingsTabConnection),
            Self::Passwords => t(locale, "Parolalar", "Passwords"),
            Self::KnownServers => t(locale, "Bilinen sunucular", "Known servers"),
            Self::System => tr(locale, TextKey::SettingsTabSystem),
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
    /// About was opened from this window.
    pub about_open: bool,
    /// Filter query for the Known Servers list.
    pub known_servers_filter: String,
    /// Record currently awaiting a second confirmation click before deletion.
    pub pending_removal: Option<KnownServerRemoval>,
    /// Interactive form state for Password Storage / Master Password Vault.
    pub passwords: PasswordSettingsState,
}

/// Actions emitted by one frame of the Settings popup window.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct SettingsActions {
    /// Close only the Settings window.
    pub close: bool,
    /// Selected a new UI locale.
    pub set_locale: Option<Locale>,
    /// Selected a new theme preference.
    pub set_theme: Option<ThemePreference>,
    /// Toggled automatic update checking on startup.
    pub set_startup_update_check: Option<bool>,
    /// Toggled saving remote desktop preview thumbnails to SQLite.
    pub set_save_thumbnails: Option<bool>,
    /// Default connection options were modified and should be persisted.
    pub connection_defaults_changed: bool,
    /// Check GitHub Releases for updates now.
    pub check_updates: bool,
    /// Export Windows `rustvnc://` & `.vnc` `.reg` registration file.
    pub export_uri_registration: bool,
    /// Export redacted diagnostics `.zip` archive.
    pub export_diagnostics_zip: bool,
    /// Clear cached desktop preview thumbnails from SQLite.
    pub clear_thumbnails: bool,
    /// Confirmed removal of a stored identity, unencrypted approval, or encrypted history.
    pub remove_known_server: Option<KnownServerRemoval>,
    /// Password storage / Master Password vault action.
    pub vault_action: Option<VaultSettingsAction>,
}

/// Actions emitted by one frame of the About popup window.
#[derive(Debug, Default, Clone, Copy)]
pub struct AboutActions {
    /// Open the GitHub repository URL in the default browser.
    pub open_github: bool,
    /// Trigger an update check from the About dialog.
    pub check_updates: bool,
}

/// Read-only context supplied to [`render_settings_page`].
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
    /// Whether a GitHub Releases update check is currently in flight.
    pub update_checking: bool,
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

/// Renders the contents of the independent Settings window.
pub fn render_settings_page(
    root_ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    defaults: &mut LaunchOptions,
    view: &SettingsView<'_>,
) -> SettingsActions {
    let mut actions = SettingsActions::default();
    let loc = view.locale;
    let pal = view.palette;
    egui::Panel::top("settings_header")
        .frame(
            egui::Frame::NONE
                .fill(pal.topbar_bg)
                .inner_margin(egui::Margin::symmetric(16, 7)),
        )
        .show(root_ui, |ui| {
            ui.horizontal(|ui| {
                heading(ui, pal, tr(loc, TextKey::SettingsTitle), 18.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            ghost_button(pal, tr(loc, TextKey::Close))
                                .with_icon(ToolbarIcon::Disconnect),
                        )
                        .clicked()
                    {
                        actions.close = true;
                    }
                    if ui
                        .add(
                            ghost_button(pal, tr(loc, TextKey::SettingsOpenAbout))
                                .with_icon(ToolbarIcon::Info),
                        )
                        .clicked()
                    {
                        state.about_open = true;
                    }
                });
            });
        });

    egui::Panel::top("settings_navigation")
        .frame(
            egui::Frame::NONE
                .fill(pal.canvas_bg)
                .inner_margin(egui::Margin::symmetric(16, 9)),
        )
        .show(root_ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for tab in SettingsTab::ALL {
                    if crate::theme::board_tab(ui, pal, state.tab == tab, tab.title(loc)).clicked()
                    {
                        if state.tab == SettingsTab::Passwords && tab != SettingsTab::Passwords {
                            state.passwords.clear_secrets(ui.ctx());
                            state.passwords.pending_wipe_confirm = false;
                            state.passwords.pending_backend_switch = None;
                            state.passwords.form_error = None;
                        }
                        state.tab = tab;
                        state.pending_removal = None;
                    }
                }
            });
        });
    egui::CentralPanel::default()
        .frame(
            egui::Frame::NONE
                .fill(pal.canvas_bg)
                .inner_margin(egui::Margin::symmetric(16, 12)),
        )
        .show(root_ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.set_max_width(ui.available_width().min(760.0));
                ui.vertical(|ui| render_category(ui, state, defaults, view, &mut actions));
            });
        });

    actions
}

fn render_category(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    defaults: &mut LaunchOptions,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
) {
    egui::ScrollArea::vertical()
        .id_salt(state.tab)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.add_space(6.0);
            match state.tab {
                SettingsTab::General => render_general_tab(ui, view, actions),
                SettingsTab::Connection => render_connection_tab(ui, defaults, view, actions),
                SettingsTab::Passwords => render_passwords_tab(ui, state, view, actions),
                SettingsTab::KnownServers => render_known_servers_tab(ui, state, view, actions),
                SettingsTab::System => render_system_tab(ui, view, actions),
            }
        });
}

fn heading(ui: &mut egui::Ui, pal: &AppPalette, title: &str, size: f32) -> egui::Response {
    ui.label(
        egui::RichText::new(title)
            .size(size)
            .strong()
            .color(pal.text_primary),
    )
}

fn description(ui: &mut egui::Ui, pal: &AppPalette, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .size(13.0)
            .color(pal.text_secondary),
    );
}

fn row_divider(ui: &mut egui::Ui, pal: &AppPalette) {
    ui.add_space(8.0);
    paint_hairline(ui, pal.border_subtle);
    ui.add_space(8.0);
}

fn render_general_tab(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let pal = view.palette;

    let mut selected = loc;
    setting_row(
        ui,
        162.0,
        |ui| {
            let label = heading(ui, pal, tr(loc, TextKey::SettingsLanguageLabel), 14.0);
            description(ui, pal, tr(loc, TextKey::SettingsLanguageHint));
            label
        },
        |ui, width| {
            pick_setting(
                ui,
                "settings_language_picker",
                width,
                &mut selected,
                Locale::ALL,
                Locale::native_name,
            )
        },
    );
    if selected != loc {
        actions.set_locale = Some(selected);
    }

    ui.add_space(6.0);
    row_divider(ui, pal);
    heading(ui, pal, tr(loc, TextKey::SettingsThemeLabel), 14.0);
    description(ui, pal, tr(loc, TextKey::SettingsThemeHint));
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        for &pref in ThemePreference::ALL {
            let icon = match pref {
                ThemePreference::System => ToolbarIcon::ThemeAuto,
                ThemePreference::Light => ToolbarIcon::Sun,
                ThemePreference::Dark => ToolbarIcon::Moon,
            };
            let selected = view.theme_pref == pref;
            let label = theme_label(loc, pref);
            let response = ui.add(
                toolbar_toggle(pal, selected, label)
                    .with_icon(icon)
                    .min_size(egui::vec2(96.0, 34.0)),
            );
            response.widget_info(|| {
                egui::WidgetInfo::selected(egui::Role::Button, true, selected, label)
            });
            if response.clicked() && !selected {
                actions.set_theme = Some(pref);
            }
        }
    });
}

fn setting_row(
    ui: &mut egui::Ui,
    control_width: f32,
    label: impl FnOnce(&mut egui::Ui) -> egui::Response,
    control: impl FnOnce(&mut egui::Ui, f32) -> egui::Response,
) -> egui::Response {
    let width = ui.available_width();
    if width >= control_width + 156.0 {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            let label = ui
                .vertical(|ui| {
                    ui.set_width(width - control_width - 16.0);
                    label(ui)
                })
                .inner;
            ui.vertical(|ui| {
                ui.set_width(control_width);
                control(ui, control_width).labelled_by(label.id)
            })
            .inner
        })
        .inner
    } else {
        let label = label(ui);
        control(ui, control_width.min(width)).labelled_by(label.id)
    }
}

fn pick_setting<T: Copy + PartialEq, Label: Into<egui::WidgetText>>(
    ui: &mut egui::Ui,
    id: &str,
    width: f32,
    value: &mut T,
    options: &[T],
    label: impl Fn(T) -> Label,
) -> egui::Response {
    let before = *value;
    let mut response = egui::ComboBox::from_id_salt(id)
        .width(width)
        .selected_text(label(*value))
        .wrap()
        .show_ui(ui, |ui| {
            for &option in options {
                ui.selectable_value(value, option, label(option));
            }
        })
        .response;
    if *value != before {
        response.mark_changed();
    }
    response
}

fn render_connection_tab(
    ui: &mut egui::Ui,
    defaults: &mut LaunchOptions,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    description(ui, pal, tr(loc, TextKey::SettingsDefaultsHint));
    ui.add_space(8.0);

    let mut changed = connection_picker(
        ui,
        view,
        (TextKey::SettingsEncryptionLabel, "settings_def_enc"),
        &mut defaults.encryption,
        &[
            EncryptionLevel::PreferOn,
            EncryptionLevel::AlwaysMaximum,
            EncryptionLevel::PreferOff,
            EncryptionLevel::AlwaysOff,
        ],
        |value| encryption_label(loc, value),
    );
    changed |= connection_picker(
        ui,
        view,
        (TextKey::SettingsEncodingLabel, "settings_def_preset"),
        &mut defaults.encoding,
        &[
            EncodingPreset::Auto,
            EncodingPreset::Tight,
            EncodingPreset::Zrle,
            EncodingPreset::Zlib,
            EncodingPreset::Trle,
            EncodingPreset::Hextile,
            EncodingPreset::Raw,
        ],
        |value| value.label(loc),
    );
    changed |= connection_picker(
        ui,
        view,
        (TextKey::SettingsQualityLabel, "settings_def_quality"),
        &mut defaults.quality_mode,
        &[
            QualityMode::Auto,
            QualityMode::High,
            QualityMode::Medium,
            QualityMode::Low,
        ],
        |value| quality_label(loc, value),
    );
    changed |= connection_picker(
        ui,
        view,
        (TextKey::SettingsScalingLabel, "settings_def_scaling"),
        &mut defaults.scaling,
        &[
            ScalingMode::Fit,
            ScalingMode::Actual100,
            ScalingMode::AspectFill,
        ],
        |value| scaling_label(loc, value),
    );
    changed |= connection_field(
        ui,
        pal,
        tr(loc, TextKey::SettingsProxyLabel),
        |ui, width| {
            ui.add_sized(
                [width, 32.0],
                egui::TextEdit::singleline(&mut defaults.proxy_setting)
                    .align(egui::Align2::LEFT_CENTER)
                    .margin(egui::Margin::symmetric(8, 3))
                    .hint_text("direct | system | socks5://…"),
            )
        },
    );

    for (value, key) in [
        (&mut defaults.shared, TextKey::SettingsSharedLabel),
        (&mut defaults.view_only, TextKey::SettingsViewOnlyLabel),
    ] {
        changed |= ui.checkbox(value, tr(loc, key)).changed();
    }
    actions.connection_defaults_changed = changed;
}

fn connection_picker<T: Copy + PartialEq, Label: Into<egui::WidgetText>>(
    ui: &mut egui::Ui,
    view: &SettingsView<'_>,
    (key, id): (TextKey, &str),
    value: &mut T,
    options: &[T],
    label: impl Fn(T) -> Label,
) -> bool {
    connection_field(ui, view.palette, tr(view.locale, key), |ui, width| {
        pick_setting(ui, id, width, value, options, label)
    })
}

fn connection_field(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    label: &str,
    control: impl FnOnce(&mut egui::Ui, f32) -> egui::Response,
) -> bool {
    // Leave room for the label, then use spare width for long localized presets.
    let control_width = (ui.available_width() - 156.0).clamp(224.0, 340.0);
    let changed = setting_row(
        ui,
        control_width,
        |ui| heading(ui, pal, label, 13.0),
        control,
    )
    .changed();
    row_divider(ui, pal);
    changed
}

fn validate_new_master_password(pw: &str, confirm: &str, locale: Locale) -> Result<(), String> {
    if pw.chars().count() < MIN_MASTER_PASSWORD_CHARS {
        return Err(match locale {
            Locale::Tr => {
                format!("Ana parola en az {MIN_MASTER_PASSWORD_CHARS} karakter olmalıdır.")
            }
            Locale::En => {
                format!("Master password must be at least {MIN_MASTER_PASSWORD_CHARS} characters.")
            }
        });
    }
    if pw != confirm {
        return Err(t(
            locale,
            "Girilen ana parolalar eşleşmiyor.",
            "Master passwords do not match.",
        )
        .to_owned());
    }
    Ok(())
}

fn timeout_option_label(locale: Locale, secs: u64) -> String {
    match secs {
        0 => t(locale, "Hiçbir zaman", "Never").to_owned(),
        60 => t(locale, "1 dakika", "1 minute").to_owned(),
        300 => t(locale, "5 dakika", "5 minutes").to_owned(),
        900 => t(locale, "15 dakika (varsayılan)", "15 minutes (default)").to_owned(),
        1800 => t(locale, "30 dakika", "30 minutes").to_owned(),
        3600 => t(locale, "1 saat", "1 hour").to_owned(),
        other => match locale {
            Locale::Tr => format!("{other} sn"),
            Locale::En => format!("{other} s"),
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

    heading(ui, pal, t(loc, "Parola depolama", "Password storage"), 15.0);
    description(
        ui,
        pal,
        t(
            loc,
            "Kayıtlı sunucu parolaları varsayılan olarak işletim sisteminin anahtarlığında saklanır. İsterseniz yerel şifreli Ana Parola Kasası'na geçebilirsiniz.",
            "Saved server passwords are stored in the OS Keyring by default. You can optionally switch to a local encrypted Master Password Vault.",
        ),
    );
    ui.add_space(8.0);
    render_password_banners(ui, state, ps, loc, pal);
    render_backend_selector(ui, state, ps, loc, pal, actions);
    row_divider(ui, pal);
    render_vault_header_and_timeout(ui, ps, loc, pal, actions);
    row_divider(ui, pal);

    match ps.vault_status {
        VaultStatus::NotCreated => {
            render_vault_create_form(ui, state, ps.vault_busy, loc, pal, actions);
        }
        VaultStatus::Locked => {
            render_vault_unlock_form(ui, state, ps.vault_busy, loc, pal, actions);
            row_divider(ui, pal);
            render_vault_wipe_section(ui, state, ps.vault_busy, loc, pal, actions);
        }
        VaultStatus::Unlocked { .. } => {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !ps.vault_busy,
                        secondary_button(pal, t(loc, "Şimdi kilitle", "Lock now"))
                            .min_size(egui::vec2(110.0, 32.0)),
                    )
                    .clicked()
                {
                    state.passwords.clear_secrets(ui.ctx());
                    actions.vault_action = Some(VaultSettingsAction::LockVault);
                }
            });
            row_divider(ui, pal);
            render_vault_change_password_form(ui, state, ps.vault_busy, loc, pal, actions);
            row_divider(ui, pal);
            render_vault_wipe_section(ui, state, ps.vault_busy, loc, pal, actions);
        }
    }
}

fn render_password_banners(
    ui: &mut egui::Ui,
    state: &SettingsDialogState,
    ps: PasswordStorageView<'_>,
    loc: Locale,
    pal: &AppPalette,
) {
    if !ps.remember_passwords_allowed {
        egui::Frame::NONE
            .fill(pal.warning_soft)
            .stroke(egui::Stroke::new(1.0_f32, pal.warning))
            .corner_radius(egui::CornerRadius::same(5))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new(t(
                        loc,
                        "RememberPasswords ayarı kapalı: yeni parolalar kaydedilmez.",
                        "RememberPasswords is disabled in config.toml: saving new passwords is turned off.",
                    ))
                    .size(12.5)
                    .color(pal.warning),
                );
            });
        ui.add_space(8.0);
    }

    if let Some(err) = state.passwords.form_error.as_deref().or(ps.vault_error) {
        egui::Frame::NONE
            .fill(pal.danger_soft)
            .stroke(egui::Stroke::new(1.0_f32, pal.danger))
            .corner_radius(egui::CornerRadius::same(5))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(egui::RichText::new(err).size(12.5).color(pal.danger));
            });
        ui.add_space(8.0);
    }
    if let Some(note) = ps.vault_notice {
        egui::Frame::NONE
            .fill(pal.accent_soft)
            .stroke(egui::Stroke::new(1.0_f32, pal.accent))
            .corner_radius(egui::CornerRadius::same(5))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    egui::RichText::new(note)
                        .size(12.5)
                        .color(pal.accent_soft_text),
                );
            });
        ui.add_space(8.0);
    }
}

fn render_backend_selector(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    ps: PasswordStorageView<'_>,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    let vault_unlocked = matches!(ps.vault_status, VaultStatus::Unlocked { .. });

    heading(
        ui,
        pal,
        t(loc, "Etkin parola deposu", "Active password backend"),
        14.0,
    );
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        for backend in [SecretBackend::OsKeyring, SecretBackend::MasterVault] {
            let selected = ps.active_backend == backend;
            let label = secret_backend_label(loc, backend);
            if ui
                .add_enabled(
                    !ps.vault_busy,
                    toolbar_toggle(pal, selected, label).min_size(egui::vec2(148.0, 34.0)),
                )
                .clicked()
                && !selected
            {
                state.passwords.form_error = None;
                state.passwords.pending_backend_switch = Some(backend);
            }
        }
    });

    if let Some(target_backend) = state.passwords.pending_backend_switch {
        if target_backend == ps.active_backend {
            state.passwords.pending_backend_switch = None;
        } else {
            render_backend_switch_confirm(ui, state, target_backend, ps, loc, pal, actions);
        }
    }

    if vault_unlocked {
        ui.add_space(8.0);
        let (from, to) = match ps.active_backend {
            SecretBackend::MasterVault => (SecretBackend::OsKeyring, SecretBackend::MasterVault),
            SecretBackend::OsKeyring => (SecretBackend::MasterVault, SecretBackend::OsKeyring),
        };
        let move_lbl = match (loc, to) {
            (Locale::Tr, SecretBackend::MasterVault) => {
                "Bilinen parolaları OS Anahtarlığı'ndan Kasaya taşı"
            }
            (Locale::En, SecretBackend::MasterVault) => {
                "Move known passwords from OS Keyring to Vault"
            }
            (Locale::Tr, SecretBackend::OsKeyring) => {
                "Bilinen parolaları Kasadan OS Anahtarlığı'na taşı"
            }
            (Locale::En, SecretBackend::OsKeyring) => {
                "Move known passwords from Vault to OS Keyring"
            }
        };
        if ui
            .add_enabled(
                !ps.vault_busy,
                secondary_button(pal, move_lbl).min_size(egui::vec2(0.0, 30.0)),
            )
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
            "Kasa henüz oluşturulmadı. Önce aşağıdan bir Ana Parola Kasası oluşturun; ardından kayıtlı parolalarınızı taşıyarak geçebilirsiniz.",
            "No vault exists yet. Create a Master Password Vault below first, then switch and move your saved passwords.",
        )
    } else if !vault_exists {
        t(
            loc,
            "Taşınacak bir kasa yok; doğrudan geçebilirsiniz.",
            "There is no vault to move passwords from; you can switch directly.",
        )
    } else if !vault_unlocked {
        t(
            loc,
            "Kayıtlı parolaları taşımak için önce aşağıdan kasanın kilidini açın veya taşımadan geçiş yapın.",
            "Unlock the vault below first to move saved passwords, or switch without moving them.",
        )
    } else {
        t(
            loc,
            "Adres defterindeki ve son bağlantılardaki bilinen sunucuların kayıtlı parolalarını yeni depoya taşıyıp doğruladıktan sonra eski depodan silebilirsiniz.",
            "You can move saved passwords of known servers (address book and recents) into the new store, verify them, and remove them from the old store.",
        )
    }
}

fn render_backend_switch_confirm(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    target_backend: SecretBackend,
    ps: PasswordStorageView<'_>,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    let vault_exists = !matches!(ps.vault_status, VaultStatus::NotCreated);
    let vault_unlocked = matches!(ps.vault_status, VaultStatus::Unlocked { .. });
    let target_name = secret_backend_label(loc, target_backend);

    ui.add_space(8.0);
    egui::Frame::NONE
        .fill(pal.card_bg)
        .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(match loc {
                    Locale::Tr => format!("{target_name} deposuna geçilsin mi?"),
                    Locale::En => format!("Switch to {target_name}?"),
                })
                .size(13.5)
                .strong()
                .color(pal.text_primary),
            );
            ui.add_space(4.0);
            description(
                ui,
                pal,
                backend_switch_hint(loc, target_backend, vault_exists, vault_unlocked),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if vault_unlocked
                    && ui
                        .add_enabled(
                            !ps.vault_busy,
                            primary_button(
                                pal,
                                t(loc, "Parolaları taşı ve geç", "Move passwords & switch"),
                            )
                            .min_size(egui::vec2(0.0, 30.0)),
                        )
                        .clicked()
                {
                    actions.vault_action = Some(VaultSettingsAction::SwitchBackend {
                        target: target_backend,
                        migrate_passwords: true,
                    });
                    state.passwords.pending_backend_switch = None;
                }
                if (target_backend == SecretBackend::OsKeyring || vault_exists)
                    && ui
                        .add_enabled(
                            !ps.vault_busy,
                            secondary_button(pal, t(loc, "Taşımadan geç", "Switch without moving"))
                                .min_size(egui::vec2(0.0, 30.0)),
                        )
                        .clicked()
                {
                    actions.vault_action = Some(VaultSettingsAction::SwitchBackend {
                        target: target_backend,
                        migrate_passwords: false,
                    });
                    state.passwords.pending_backend_switch = None;
                }
                if ui
                    .add(
                        secondary_button(pal, t(loc, "İptal", "Cancel"))
                            .min_size(egui::vec2(0.0, 30.0)),
                    )
                    .clicked()
                {
                    state.passwords.pending_backend_switch = None;
                }
            });
        });
}

fn render_vault_header_and_timeout(
    ui: &mut egui::Ui,
    ps: PasswordStorageView<'_>,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    ui.horizontal_wrapped(|ui| {
        heading(
            ui,
            pal,
            t(loc, "Ana Parola Kasası", "Master Password Vault"),
            14.5,
        );
        match ps.vault_status {
            VaultStatus::NotCreated => {
                badge_pill(
                    ui,
                    pal.input_bg,
                    pal.text_muted,
                    t(loc, "Oluşturulmadı", "Not created"),
                );
            }
            VaultStatus::Unlocked { entry_count } => {
                let lbl = match loc {
                    Locale::Tr => format!("Açık ({entry_count} kayıt)"),
                    Locale::En => format!("Unlocked ({entry_count} entries)"),
                };
                badge_pill(ui, pal.success_soft, pal.success, &lbl);
            }
            VaultStatus::Locked => {
                badge_pill(
                    ui,
                    pal.warning_soft,
                    pal.warning,
                    t(loc, "Kilitli", "Locked"),
                );
            }
        }
        if ps.vault_busy {
            ui.add(egui::Spinner::new().size(14.0).color(pal.accent));
            description(ui, pal, t(loc, "Anahtar türetiliyor…", "Deriving key…"));
        }
    });
    ui.add_space(6.0);

    let mut selected_timeout = ps.vault_timeout_secs;
    let mut timeout_options = vec![0u64, 60, 300, 900, 1800, 3600];
    if !timeout_options.contains(&selected_timeout) {
        timeout_options.push(selected_timeout);
        timeout_options.sort_unstable();
    }
    setting_row(
        ui,
        220.0,
        |ui| {
            let lbl = heading(
                ui,
                pal,
                t(loc, "Otomatik kilitleme süresi", "Auto-lock timeout"),
                13.0,
            );
            description(
                ui,
                pal,
                t(
                    loc,
                    "Boşta kalındığında kasa kilitlenir ve anahtar bellekten silinir.",
                    "Locks the vault and wipes its key from memory while idle.",
                ),
            );
            lbl
        },
        |ui, width| {
            pick_setting(
                ui,
                "settings_vault_timeout",
                width,
                &mut selected_timeout,
                &timeout_options,
                |secs| timeout_option_label(loc, secs),
            )
        },
    );
    if selected_timeout != ps.vault_timeout_secs {
        actions.vault_action = Some(VaultSettingsAction::SetTimeoutSecs(selected_timeout));
    }
}

fn render_vault_create_form(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    busy: bool,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    heading(
        ui,
        pal,
        t(loc, "Yeni kasa oluştur", "Create new vault"),
        13.5,
    );
    ui.add_space(4.0);
    egui::Frame::NONE
        .fill(pal.warning_soft)
        .stroke(egui::Stroke::new(1.0_f32, pal.warning))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(t(
                    loc,
                    "Unutulan bir ana parola kurtarılamaz. Ana parolayı unutursanız yalnızca kasayı silip sıfırdan yeniden oluşturabilirsiniz.",
                    "A forgotten master password cannot be recovered. If you forget it, you can only wipe the vault and start over.",
                ))
                .size(12.5)
                .color(pal.warning),
            );
        });
    ui.add_space(8.0);

    let show = state.passwords.show_passwords;
    labeled_password_input(
        ui,
        pal,
        t(
            loc,
            "Ana parola (en az 8 karakter):",
            "Master password (at least 8 characters):",
        ),
        VAULT_CREATE_PW_ID,
        &mut state.passwords.create_password,
        show,
        !busy,
    );
    labeled_password_input(
        ui,
        pal,
        t(
            loc,
            "Ana parolayı tekrar girin:",
            "Confirm master password:",
        ),
        VAULT_CREATE_CONFIRM_ID,
        &mut state.passwords.create_confirm,
        show,
        !busy,
    );
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(
            &mut state.passwords.show_passwords,
            t(loc, "Parolaları göster", "Show passwords"),
        );
        if ui
            .add_enabled(
                !busy,
                primary_button(pal, t(loc, "Kasa oluştur", "Create vault"))
                    .min_size(egui::vec2(120.0, 30.0)),
            )
            .clicked()
        {
            match validate_new_master_password(
                &state.passwords.create_password,
                &state.passwords.create_confirm,
                loc,
            ) {
                Ok(()) => {
                    let pw = std::mem::replace(
                        &mut state.passwords.create_password,
                        Zeroizing::new(String::new()),
                    );
                    state.passwords.clear_secrets(ui.ctx());
                    state.passwords.form_error = None;
                    actions.vault_action = Some(VaultSettingsAction::CreateVault {
                        master_password: pw,
                    });
                }
                Err(msg) => {
                    state.passwords.form_error = Some(msg);
                }
            }
        }
    });
}

fn render_vault_unlock_form(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    busy: bool,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    heading(ui, pal, t(loc, "Kasa kilidini aç", "Unlock vault"), 13.5);
    ui.add_space(6.0);
    let field_w = ui.available_width().min(300.0);
    let resp = ui.add_enabled(
        !busy,
        egui::TextEdit::singleline(&mut *state.passwords.unlock_password)
            .id(egui::Id::unique(VAULT_UNLOCK_PW_ID))
            .password(!state.passwords.show_passwords)
            .desired_width(field_w)
            .margin(egui::Margin::symmetric(8, 5))
            .hint_text(t(loc, "Ana parola", "Master password")),
    );
    ui.add_space(6.0);
    let can_unlock = !busy && !state.passwords.unlock_password.is_empty();
    let enter = can_unlock && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(
            &mut state.passwords.show_passwords,
            t(loc, "Göster", "Show"),
        );
        if ui
            .add_enabled(
                can_unlock,
                primary_button(pal, t(loc, "Kilidi aç", "Unlock")).min_size(egui::vec2(96.0, 30.0)),
            )
            .clicked()
            || enter
        {
            let pw = std::mem::replace(
                &mut state.passwords.unlock_password,
                Zeroizing::new(String::new()),
            );
            state.passwords.clear_secrets(ui.ctx());
            state.passwords.form_error = None;
            actions.vault_action = Some(VaultSettingsAction::UnlockVault {
                master_password: pw,
            });
        }
    });
}

fn labeled_password_input(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    label: &str,
    id: &'static str,
    buf: &mut Zeroizing<String>,
    show: bool,
    enabled: bool,
) {
    let field_w = ui.available_width().min(300.0);
    ui.label(
        egui::RichText::new(label)
            .size(12.5)
            .color(pal.text_secondary),
    );
    ui.add_enabled(
        enabled,
        egui::TextEdit::singleline(&mut **buf)
            .id(egui::Id::unique(id))
            .password(!show)
            .desired_width(field_w)
            .margin(egui::Margin::symmetric(8, 5)),
    );
    ui.add_space(6.0);
}

fn render_vault_change_password_form(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    busy: bool,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    heading(
        ui,
        pal,
        t(loc, "Ana parolayı değiştir", "Change master password"),
        13.5,
    );
    ui.add_space(6.0);
    let show = state.passwords.show_passwords;
    labeled_password_input(
        ui,
        pal,
        t(loc, "Mevcut ana parola:", "Current master password:"),
        VAULT_CHANGE_CURR_ID,
        &mut state.passwords.change_current,
        show,
        !busy,
    );
    labeled_password_input(
        ui,
        pal,
        t(
            loc,
            "Yeni ana parola (en az 8 karakter):",
            "New master password (at least 8 characters):",
        ),
        VAULT_CHANGE_NEW_ID,
        &mut state.passwords.change_new,
        show,
        !busy,
    );
    labeled_password_input(
        ui,
        pal,
        t(
            loc,
            "Yeni ana parolayı tekrar girin:",
            "Confirm new master password:",
        ),
        VAULT_CHANGE_CONFIRM_ID,
        &mut state.passwords.change_confirm,
        show,
        !busy,
    );

    ui.horizontal_wrapped(|ui| {
        ui.checkbox(
            &mut state.passwords.show_passwords,
            t(loc, "Parolaları göster", "Show passwords"),
        );
        if ui
            .add_enabled(
                !busy && !state.passwords.change_current.is_empty(),
                secondary_button(
                    pal,
                    t(loc, "Ana parolayı güncelle", "Update master password"),
                )
                .min_size(egui::vec2(0.0, 30.0)),
            )
            .clicked()
        {
            match validate_new_master_password(
                &state.passwords.change_new,
                &state.passwords.change_confirm,
                loc,
            ) {
                Ok(()) => {
                    let current = std::mem::replace(
                        &mut state.passwords.change_current,
                        Zeroizing::new(String::new()),
                    );
                    let new_password = std::mem::replace(
                        &mut state.passwords.change_new,
                        Zeroizing::new(String::new()),
                    );
                    state.passwords.clear_secrets(ui.ctx());
                    state.passwords.form_error = None;
                    actions.vault_action = Some(VaultSettingsAction::ChangeMasterPassword {
                        current,
                        new_password,
                    });
                }
                Err(msg) => {
                    state.passwords.form_error = Some(msg);
                }
            }
        }
    });
}

fn render_vault_wipe_section(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    busy: bool,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    heading(ui, pal, t(loc, "Kasayı sıfırla / sil", "Wipe vault"), 13.5);
    description(
        ui,
        pal,
        t(
            loc,
            "Kasada kayıtlı tüm parolaları kalıcı olarak siler. Ana parolanızı unuttuysanız yeni bir kasa oluşturmak için bu seçeneği kullanabilirsiniz.",
            "Permanently deletes all passwords stored in the vault. Use this if you forgot your master password and need to start over.",
        ),
    );
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        if state.passwords.pending_wipe_confirm {
            if ui
                .add_enabled(
                    !busy,
                    danger_button(pal, t(loc, "Silmeyi onayla", "Confirm wipe"))
                        .min_size(egui::vec2(0.0, 30.0)),
                )
                .clicked()
            {
                state.passwords.pending_wipe_confirm = false;
                state.passwords.clear_secrets(ui.ctx());
                actions.vault_action = Some(VaultSettingsAction::WipeVault);
            }
            if ui
                .add(
                    secondary_button(pal, t(loc, "İptal", "Cancel"))
                        .min_size(egui::vec2(0.0, 30.0)),
                )
                .clicked()
            {
                state.passwords.pending_wipe_confirm = false;
            }
        } else if ui
            .add_enabled(
                !busy,
                danger_button(pal, t(loc, "Kasayı sil", "Wipe vault"))
                    .min_size(egui::vec2(0.0, 30.0)),
            )
            .clicked()
        {
            state.passwords.pending_wipe_confirm = true;
        }
    });
}

fn render_known_servers_tab(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
) {
    let loc = view.locale;
    let pal = view.palette;

    heading(ui, pal, t(loc, "Bilinen sunucular", "Known servers"), 15.0);
    description(
        ui,
        pal,
        t(
            loc,
            "Kayıtlı sunucu kimliklerini ve şifresiz bağlantı onaylarını buradan yönetebilirsiniz. Bir sunucunun kaydını kaldırmak şifreli oturum geçmişini de sıfırlar.",
            "Manage trusted server identities and saved unencrypted connection approvals. Removing a server's records also clears its encrypted session history.",
        ),
    );
    ui.add_space(10.0);

    let total_entries = view.known_identities.len()
        + view.unencrypted_approvals.len()
        + view.encrypted_only_hosts.len();
    if total_entries == 0 {
        render_known_servers_empty(ui, loc, pal);
        return;
    }

    ui.horizontal(|ui| {
        ui.add_sized(
            [ui.available_width().min(320.0), 30.0],
            egui::TextEdit::singleline(&mut state.known_servers_filter)
                .margin(egui::Margin::symmetric(8, 4))
                .hint_text(t(
                    loc,
                    "Sunucu, tür veya parmak izi filtrele…",
                    "Filter by host, kind, or fingerprint…",
                )),
        );
        if !state.known_servers_filter.is_empty()
            && ui
                .add(
                    secondary_button(pal, t(loc, "Temizle", "Clear"))
                        .min_size(egui::vec2(0.0, 30.0)),
                )
                .clicked()
        {
            state.known_servers_filter.clear();
        }
    });
    ui.add_space(10.0);

    let query = state.known_servers_filter.trim().to_ascii_lowercase();
    let matching_ids: Vec<&TofuIdentityRecord> = view
        .known_identities
        .iter()
        .filter(|rec| matches_identity_filter(rec, &query))
        .collect();
    let matching_unenc: Vec<&UnencryptedApprovalRecord> = view
        .unencrypted_approvals
        .iter()
        .filter(|rec| query.is_empty() || rec.host_port.to_ascii_lowercase().contains(&query))
        .collect();
    let matching_enc_only: Vec<&String> = view
        .encrypted_only_hosts
        .iter()
        .filter(|host| query.is_empty() || host.to_ascii_lowercase().contains(&query))
        .collect();

    if matching_ids.is_empty() && matching_unenc.is_empty() && matching_enc_only.is_empty() {
        description(
            ui,
            pal,
            t(
                loc,
                "Filtreyle eşleşen bilinen sunucu kaydı yok.",
                "No known server records match this filter.",
            ),
        );
        return;
    }

    if !matching_ids.is_empty() {
        render_identities_section(ui, &matching_ids, state, loc, pal, actions);
    }
    if !matching_unenc.is_empty() {
        if !matching_ids.is_empty() {
            row_divider(ui, pal);
        }
        render_unencrypted_approvals_section(ui, &matching_unenc, state, loc, pal, actions);
    }
    if !matching_enc_only.is_empty() {
        if !matching_ids.is_empty() || !matching_unenc.is_empty() {
            row_divider(ui, pal);
        }
        render_encrypted_history_section(ui, &matching_enc_only, state, loc, pal, actions);
    }
}

fn matches_identity_filter(rec: &TofuIdentityRecord, query_lower: &str) -> bool {
    query_lower.is_empty()
        || rec.host_port.to_ascii_lowercase().contains(query_lower)
        || rec.kind.to_ascii_lowercase().contains(query_lower)
        || rec.sha256_hex.to_ascii_lowercase().contains(query_lower)
        || rec.words.to_ascii_lowercase().contains(query_lower)
}

fn short_fingerprint(sha256_hex: &str) -> String {
    if sha256_hex.len() <= 29 {
        return sha256_hex.to_owned();
    }
    format!(
        "{}…{}",
        &sha256_hex[..17],
        &sha256_hex[sha256_hex.len() - 11..]
    )
}

fn identity_kind_badge(kind: &str) -> &'static str {
    if kind.eq_ignore_ascii_case("x509") {
        "X.509 TLS"
    } else if kind.eq_ignore_ascii_case("rsa") {
        "RSA"
    } else {
        "KEY"
    }
}

fn render_known_servers_empty(ui: &mut egui::Ui, loc: Locale, pal: &AppPalette) {
    egui::Frame::NONE
        .fill(pal.input_bg)
        .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            heading(
                ui,
                pal,
                t(loc, "Henüz kayıtlı sunucu yok", "No known servers yet"),
                14.0,
            );
            ui.add_space(4.0);
            description(
                ui,
                pal,
                t(
                    loc,
                    "Güvendiğiniz sunucu parmak izleri ve hatırlanan şifresiz bağlantı onayları burada listelenir.",
                    "Trusted server fingerprints and remembered unencrypted connection approvals will appear here.",
                ),
            );
        });
}

fn render_identities_section(
    ui: &mut egui::Ui,
    records: &[&TofuIdentityRecord],
    state: &mut SettingsDialogState,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    ui.horizontal(|ui| {
        heading(
            ui,
            pal,
            t(
                loc,
                "Güvenilen sunucu kimlikleri",
                "Trusted server identities",
            ),
            14.0,
        );
        badge_pill(
            ui,
            pal.accent_soft,
            pal.accent_soft_text,
            &records.len().to_string(),
        );
    });
    ui.add_space(6.0);

    for rec in records {
        let target = KnownServerRemoval::Identity {
            host_port: rec.host_port.clone(),
            kind: rec.kind.clone(),
        };
        ui.push_id(("tofu_row", &rec.host_port, &rec.kind), |ui| {
            egui::Frame::NONE
                .fill(pal.card_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
                .corner_radius(egui::CornerRadius::same(5))
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new(&rec.host_port)
                                .monospace()
                                .size(13.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        badge_pill(
                            ui,
                            pal.accent_soft,
                            pal.accent_soft_text,
                            identity_kind_badge(&rec.kind),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            render_removal_controls(ui, state, &target, loc, pal, actions);
                        });
                    });
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        if !rec.words.is_empty() {
                            ui.label(
                                egui::RichText::new(&rec.words)
                                    .size(12.0)
                                    .color(pal.text_secondary),
                            );
                        }
                        let short = short_fingerprint(&rec.sha256_hex);
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(short)
                                    .monospace()
                                    .size(11.5)
                                    .color(pal.text_muted),
                            )
                            .selectable(true),
                        )
                        .on_hover_text(&rec.sha256_hex);
                        if ui
                            .add(
                                secondary_button(pal, t(loc, "Kopyala", "Copy"))
                                    .min_size(egui::vec2(0.0, 22.0)),
                            )
                            .clicked()
                        {
                            ui.ctx().copy_text(rec.sha256_hex.clone());
                        }
                    });
                });
        });
        ui.add_space(6.0);
    }
}

fn render_unencrypted_approvals_section(
    ui: &mut egui::Ui,
    records: &[&UnencryptedApprovalRecord],
    state: &mut SettingsDialogState,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    ui.horizontal(|ui| {
        heading(
            ui,
            pal,
            t(
                loc,
                "Şifresiz bağlantı onayları",
                "Unencrypted connection approvals",
            ),
            14.0,
        );
        badge_pill(
            ui,
            pal.warning_soft,
            pal.warning,
            &records.len().to_string(),
        );
    });
    ui.add_space(6.0);

    for rec in records {
        let target = KnownServerRemoval::UnencryptedApproval {
            host_port: rec.host_port.clone(),
        };
        ui.push_id(("unenc_row", &rec.host_port), |ui| {
            egui::Frame::NONE
                .fill(pal.card_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
                .corner_radius(egui::CornerRadius::same(5))
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new(&rec.host_port)
                                .monospace()
                                .size(13.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        badge_pill(
                            ui,
                            pal.warning_soft,
                            pal.warning,
                            t(loc, "Şifresiz onaylı", "Unencrypted allowed"),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            render_removal_controls(ui, state, &target, loc, pal, actions);
                        });
                    });
                });
        });
        ui.add_space(6.0);
    }
}

fn render_encrypted_history_section(
    ui: &mut egui::Ui,
    hosts: &[&String],
    state: &mut SettingsDialogState,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    ui.horizontal(|ui| {
        heading(
            ui,
            pal,
            t(loc, "Şifreli oturum geçmişi", "Encrypted session history"),
            14.0,
        );
        badge_pill(
            ui,
            pal.accent_soft,
            pal.accent_soft_text,
            &hosts.len().to_string(),
        );
    });
    ui.add_space(6.0);

    for host in hosts {
        let target = KnownServerRemoval::EncryptedHistory {
            host_port: (*host).clone(),
        };
        ui.push_id(("enc_hist_row", host), |ui| {
            egui::Frame::NONE
                .fill(pal.card_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
                .corner_radius(egui::CornerRadius::same(5))
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new(*host)
                                .monospace()
                                .size(13.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        badge_pill(
                            ui,
                            pal.accent_soft,
                            pal.accent_soft_text,
                            t(loc, "Şifreli görüldü", "Seen encrypted"),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            render_removal_controls(ui, state, &target, loc, pal, actions);
                        });
                    });
                });
        });
        ui.add_space(6.0);
    }
}

fn render_removal_controls(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    target: &KnownServerRemoval,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    let confirming = state.pending_removal.as_ref() == Some(target);
    if confirming {
        if ui
            .add(
                danger_button(pal, t(loc, "Kaldırmayı onayla", "Confirm remove"))
                    .min_size(egui::vec2(0.0, 26.0)),
            )
            .clicked()
        {
            actions.remove_known_server = Some(target.clone());
            state.pending_removal = None;
        }
        if ui
            .add(secondary_button(pal, t(loc, "İptal", "Cancel")).min_size(egui::vec2(0.0, 26.0)))
            .clicked()
        {
            state.pending_removal = None;
        }
    } else if ui
        .add(secondary_button(pal, t(loc, "Kaldır", "Remove")).min_size(egui::vec2(0.0, 26.0)))
        .clicked()
    {
        state.pending_removal = Some(target.clone());
    }
}

#[allow(clippy::too_many_lines)]
fn render_system_tab(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let pal = view.palette;

    ui.horizontal_wrapped(|ui| {
        heading(ui, pal, tr(loc, TextKey::SettingsUpdatesSection), 14.0);
        if let Some(version) = view.update_available_version {
            badge_pill(
                ui,
                pal.accent_soft,
                pal.accent_soft_text,
                &format!("v{version}"),
            );
        }
    });
    let mut startup = view.startup_update_check;
    if ui
        .checkbox(&mut startup, tr(loc, TextKey::SettingsStartupUpdateCheck))
        .changed()
    {
        actions.set_startup_update_check = Some(startup);
    }
    let mut save_thumbs = view.save_thumbnails;
    if ui
        .checkbox(
            &mut save_thumbs,
            t(
                loc,
                "Bağlantı küçük resimlerini yerel veritabanına kaydet",
                "Save remote desktop preview thumbnails locally",
            ),
        )
        .changed()
    {
        actions.set_save_thumbnails = Some(save_thumbs);
    }
    ui.horizontal_wrapped(|ui| {
        actions.check_updates = ui
            .add_enabled(
                !view.update_checking,
                secondary_button(pal, tr(loc, TextKey::SettingsCheckUpdatesNow))
                    .min_size(egui::vec2(0.0, 32.0)),
            )
            .clicked();
        if view.update_checking {
            ui.add(egui::Spinner::new().size(14.0).color(pal.accent));
            description(ui, pal, tr(loc, TextKey::SettingsCheckingUpdates));
        }
    });

    ui.add_space(10.0);
    row_divider(ui, pal);
    heading(ui, pal, tr(loc, TextKey::SettingsUtilitiesSection), 14.0);
    ui.add_space(4.0);

    for (title, hint, action, button, destructive) in [
        (
            TextKey::SettingsUriRegistration,
            TextKey::SettingsUriRegistrationHint,
            &mut actions.export_uri_registration,
            t(loc, "REG dosyası oluştur", "Create REG file"),
            false,
        ),
        (
            TextKey::SettingsDiagnosticsBundle,
            TextKey::SettingsDiagnosticsBundleHint,
            &mut actions.export_diagnostics_zip,
            t(loc, "ZIP dışa aktar", "Export ZIP"),
            false,
        ),
        (
            TextKey::SettingsClearThumbnails,
            TextKey::SettingsClearThumbnailsHint,
            &mut actions.clear_thumbnails,
            t(loc, "Önbelleği temizle", "Clear cache"),
            true,
        ),
    ] {
        *action = setting_row(
            ui,
            150.0,
            |ui| {
                let label = heading(ui, pal, tr(loc, title), 13.0);
                description(ui, pal, tr(loc, hint));
                label
            },
            |ui, width| {
                let button = if destructive {
                    danger_button(pal, button)
                } else {
                    secondary_button(pal, button)
                };
                ui.add(button.min_size(egui::vec2(width, 32.0)))
            },
        )
        .clicked();
        row_divider(ui, pal);
    }

    if let Ok(paths) = AppPaths::resolve_default() {
        heading(ui, pal, tr(loc, TextKey::SettingsStorageSection), 13.0);
        ui.add(
            egui::Label::new(
                egui::RichText::new(paths.data_dir.display().to_string())
                    .monospace()
                    .size(12.0)
                    .color(pal.text_secondary),
            )
            .wrap()
            .selectable(true),
        );
    }
}

/// Renders the standalone About popup window with app details and developer attribution.
#[allow(clippy::too_many_lines)]
pub fn render_about_modal(
    ctx: &egui::Context,
    open: &mut bool,
    app_icon: Option<&egui::TextureHandle>,
    locale: Locale,
    pal: &AppPalette,
) -> AboutActions {
    let mut actions = AboutActions::default();
    if !*open {
        return actions;
    }

    let mut should_close = false;

    let ((), escape) = show_compact_modal(
        ctx,
        "app_about_modal",
        436.0,
        egui::Stroke::new(1.0_f32, pal.card_stroke),
        pal,
        |ui| {
            // Top header with app icon + display name + version pill + close button
            ui.horizontal(|ui| {
                if let Some(tex) = app_icon {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(42.0, 42.0), egui::Sense::hover());
                    if ui.is_rect_visible(rect) {
                        ui.painter().image(
                            tex.id(),
                            rect,
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            egui::Color32::WHITE,
                        );
                    }
                } else {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(42.0, 42.0), egui::Sense::hover());
                    paint_monitor_glyph(
                        ui.painter(),
                        rect.center(),
                        0.72,
                        pal.text_muted,
                        pal.accent,
                    );
                }
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(branding::APP_DISPLAY_NAME)
                                .size(16.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        badge_pill(
                            ui,
                            pal.accent_soft,
                            pal.accent_soft_text,
                            &format!("v{}", branding::APP_VERSION),
                        );
                    });
                    ui.label(
                        egui::RichText::new(tr(locale, TextKey::AboutTitle))
                            .size(11.5)
                            .color(pal.text_muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                    if tiny_icon_button(
                        ui,
                        pal,
                        ToolbarIcon::Disconnect,
                        false,
                        tr(locale, TextKey::Close),
                    )
                    .clicked()
                    {
                        should_close = true;
                    }
                });
            });

            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(tr(locale, TextKey::AboutDescription))
                    .size(12.5)
                    .color(pal.text_secondary),
            );

            ui.add_space(12.0);
            egui::Frame::NONE
                .fill(pal.input_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
                .corner_radius(egui::CornerRadius::same(5))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::Grid::new("about_info_grid")
                        .num_columns(2)
                        .max_col_width(ui.available_width())
                        .spacing([16.0, 7.0])
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutDeveloperLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(DEVELOPER_NAME)
                                    .size(12.5)
                                    .strong()
                                    .color(pal.text_primary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutVersionLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "v{} ({} / {})",
                                    branding::APP_VERSION,
                                    std::env::consts::OS,
                                    std::env::consts::ARCH
                                ))
                                .size(12.0)
                                .monospace()
                                .color(pal.text_primary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutLicenseLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new("MIT OR Apache-2.0")
                                    .size(12.0)
                                    .color(pal.text_secondary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutProtocolLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new("RFB 3.3–3.8 • VeNCrypt TLS 1.3 • RA256 • ARD")
                                    .size(12.0)
                                    .color(pal.text_secondary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutStackLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new("Pure Rust • wgpu • winit • egui • Tokio")
                                    .size(12.0)
                                    .color(pal.text_secondary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutRepoLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(branding::GITHUB_REPO)
                                    .size(12.0)
                                    .monospace()
                                    .color(pal.accent),
                            );
                            ui.end_row();
                        });
                });

            ui.add_space(14.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                if ui
                    .add(secondary_button(pal, tr(locale, TextKey::AboutOpenGithub)))
                    .on_hover_text(GITHUB_REPO_URL)
                    .clicked()
                {
                    actions.open_github = true;
                }
                if ui
                    .add(secondary_button(
                        pal,
                        tr(locale, TextKey::AboutCheckUpdates),
                    ))
                    .clicked()
                {
                    actions.check_updates = true;
                    should_close = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            primary_button(pal, tr(locale, TextKey::Close))
                                .min_size(egui::vec2(76.0, 28.0)),
                        )
                        .clicked()
                    {
                        should_close = true;
                    }
                });
            });
        },
    );

    if should_close || escape {
        *open = false;
    }

    actions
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
                    &SettingsView {
                        locale: Locale::En,
                        theme_pref: ThemePreference::Dark,
                        palette: &palette,
                        startup_update_check: true,
                        save_thumbnails: true,
                        update_checking: false,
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
        assert!(text.contains("Confirm remove"));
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
                    &SettingsView {
                        locale: Locale::En,
                        theme_pref: ThemePreference::Dark,
                        palette: &palette,
                        startup_update_check: true,
                        save_thumbnails: true,
                        update_checking: false,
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
        assert!(text.contains("Master Password Vault"));
        assert!(text.contains("Locked"));
        assert!(text.contains("Confirm wipe"));
    }
}
