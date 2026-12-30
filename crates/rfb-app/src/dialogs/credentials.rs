//! Questions for the password of a server and for the master password.

use std::fmt;

use rfb_config::SecretBackend;
use zeroize::{Zeroize, Zeroizing};

use super::{
    clear_password_edit_state, modal_buttons, modal_text, modal_title, password_field, show_modal,
};
use crate::i18n::{Locale, t};
use crate::theme::{
    AppPalette, Notice, caption, check, ghost_button, notice, primary_button, secondary_button,
    text_field,
};

/// Stable egui widget ID for the Auth dialog's password input (so its undo history can be cleared).
pub const AUTH_PASSWORD_EDIT_ID: &str = "auth_dialog_password_edit";

/// Stable egui widget ID for the Vault unlock dialog's master password input.
pub const VAULT_UNLOCK_PASSWORD_EDIT_ID: &str = "vault_unlock_password_edit";

/// Interactive credentials prompt shown when connecting to a server/bookmark without stored
/// credentials or when retrying after `AuthenticationFailed`.
#[derive(Clone)]
pub struct AuthDialogState {
    /// Target host:port.
    pub target: String,
    /// Username input.
    pub username: String,
    /// Password input (zeroized on drop; redacted in `Debug`).
    pub password: Zeroizing<String>,
    /// Toggle password visibility.
    pub show_password: bool,
    /// Save credentials in the active credential store upon success.
    pub remember_password: bool,
    /// Optional reason banner (e.g. previous auth failed).
    pub hint: Option<String>,
}

impl fmt::Debug for AuthDialogState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthDialogState")
            .field("target", &self.target)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("show_password", &self.show_password)
            .field("remember_password", &self.remember_password)
            .field("hint", &self.hint)
            .finish()
    }
}

/// User response from [`render_auth_dialog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDialogAction {
    /// Dialog still open, no decision yet.
    None,
    /// User submitted credentials.
    Submit,
    /// User cancelled.
    Cancel,
}

/// Reason why the Master Password vault unlock dialog was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultUnlockPurpose {
    /// Unlocking to read a saved password before connecting to `target`.
    Connect {
        /// Human-readable server target.
        target: String,
    },
    /// Unlocking to save a password for `target`.
    Save {
        /// Human-readable server target.
        target: String,
    },
}

/// Interactive Master Password vault unlock dialog state.
#[derive(Clone)]
pub struct VaultUnlockDialogState {
    /// Why the unlock dialog was opened.
    pub purpose: VaultUnlockPurpose,
    /// Entered master password (zeroized on drop; redacted in `Debug`).
    pub master_password: Zeroizing<String>,
    /// Toggle visibility.
    pub show_password: bool,
    /// Optional localized error message (e.g. wrong password).
    pub error: Option<String>,
    /// `true` while Argon2id key derivation is running on a worker thread.
    pub busy: bool,
}

impl fmt::Debug for VaultUnlockDialogState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultUnlockDialogState")
            .field("purpose", &self.purpose)
            .field("master_password", &"[REDACTED]")
            .field("show_password", &self.show_password)
            .field("error", &self.error)
            .field("busy", &self.busy)
            .finish()
    }
}

/// User response from [`render_vault_unlock_dialog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultUnlockDialogAction {
    /// Dialog still open.
    None,
    /// User submitted the master password to unlock and continue.
    Unlock,
    /// User chose to proceed without the saved password (or skip saving).
    ContinueWithout,
    /// User cancelled the pending action.
    Cancel,
}

/// Asks for a user name and password.
pub fn render_auth_dialog(
    ctx: &egui::Context,
    state: &mut AuthDialogState,
    active_backend: SecretBackend,
    remember_passwords_allowed: bool,
    locale: Locale,
    palette: &AppPalette,
) -> AuthDialogAction {
    let password_id = egui::Id::unique(AUTH_PASSWORD_EDIT_ID);
    let (mut action, escape) = show_modal(ctx, "auth_dialog_modal", 380.0, palette, |ui| {
        let mut action = AuthDialogAction::None;
        modal_title(
            ui,
            palette,
            t(locale, "Oturum aç", "Sign in"),
            Some(&state.target),
        );
        if let Some(hint) = &state.hint {
            notice(ui, palette, Notice::Warning, hint, |_| {});
            ui.add_space(6.0);
        }

        let width = ui.available_width();
        ui.label(caption(palette, t(locale, "Kullanıcı adı", "User name")));
        let user = text_field(
            ui,
            width,
            egui::TextEdit::singleline(&mut state.username).hint_text(t(
                locale,
                "Sunucu istemiyorsa boş bırakın",
                "Leave empty if the server does not ask for it",
            )),
        );
        ui.add_space(4.0);
        ui.label(caption(palette, t(locale, "Parola", "Password")));
        let password = password_field(
            ui,
            width,
            password_id,
            &mut state.password,
            &mut state.show_password,
            "",
            locale,
            palette,
        );
        ui.add_space(4.0);
        if remember_passwords_allowed {
            let label = match active_backend {
                SecretBackend::OsKeyring => t(locale, "Parolayı kaydet", "Save password"),
                SecretBackend::MasterVault => t(
                    locale,
                    "Parolayı kasaya kaydet",
                    "Save password in the vault",
                ),
            };
            check(ui, palette, &mut state.remember_password, label);
        } else {
            state.remember_password = false;
            ui.label(caption(
                palette,
                t(
                    locale,
                    "Parola kaydetme yapılandırmada kapatılmış.",
                    "Saving passwords is turned off in the configuration.",
                ),
            ));
        }

        let enter = (user.lost_focus() || password.lost_focus())
            && ui.input(|i| i.key_pressed(egui::Key::Enter));
        modal_buttons(ui, |ui| {
            if ui
                .add(primary_button(palette, t(locale, "Bağlan", "Connect")))
                .clicked()
                || enter
            {
                action = AuthDialogAction::Submit;
            }
            if ui
                .add(secondary_button(palette, t(locale, "İptal", "Cancel")))
                .clicked()
            {
                action = AuthDialogAction::Cancel;
            }
        });
        action
    });

    if action == AuthDialogAction::None && escape {
        action = AuthDialogAction::Cancel;
    }
    if action == AuthDialogAction::Cancel {
        state.password.zeroize();
    }
    if action != AuthDialogAction::None {
        clear_password_edit_state(ctx, password_id);
    }
    action
}

/// Asks for the master password when a saved password is needed while the vault is locked.
pub fn render_vault_unlock_dialog(
    ctx: &egui::Context,
    state: &mut VaultUnlockDialogState,
    locale: Locale,
    palette: &AppPalette,
) -> VaultUnlockDialogAction {
    let password_id = egui::Id::unique(VAULT_UNLOCK_PASSWORD_EDIT_ID);
    let (mut action, escape) = show_modal(ctx, "vault_unlock_modal", 420.0, palette, |ui| {
        let mut action = VaultUnlockDialogAction::None;
        let (target, text, unlock, skip) = match &state.purpose {
            VaultUnlockPurpose::Connect { target } => (
                target,
                t(
                    locale,
                    "Kayıtlı parolayı kullanmak için ana parolayı girin.",
                    "Enter the master password to use the saved password.",
                ),
                t(locale, "Kilidi aç ve bağlan", "Unlock and connect"),
                t(locale, "Parolasız devam et", "Continue without it"),
            ),
            VaultUnlockPurpose::Save { target } => (
                target,
                t(
                    locale,
                    "Parola henüz kaydedilmedi. Kaydetmek için ana parolayı girin.",
                    "The password is not saved yet. Enter the master password to save it.",
                ),
                t(locale, "Kilidi aç ve kaydet", "Unlock and save"),
                t(locale, "Kaydetme", "Don't save"),
            ),
        };
        modal_title(
            ui,
            palette,
            t(locale, "Parola kasası kilitli", "Password vault locked"),
            Some(target),
        );
        modal_text(ui, text);
        ui.add_space(4.0);
        if let Some(error) = &state.error {
            notice(ui, palette, Notice::Error, error, |_| {});
            ui.add_space(4.0);
        }
        ui.label(caption(palette, t(locale, "Ana parola", "Master password")));
        let width = ui.available_width();
        let field = ui
            .add_enabled_ui(!state.busy, |ui| {
                password_field(
                    ui,
                    width,
                    password_id,
                    &mut state.master_password,
                    &mut state.show_password,
                    "",
                    locale,
                    palette,
                )
            })
            .inner;
        if state.busy {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(16.0).color(palette.accent));
                ui.label(caption(
                    palette,
                    t(locale, "Kasa açılıyor…", "Unlocking the vault…"),
                ));
            });
        }

        let can_submit = !state.busy && !state.master_password.is_empty();
        let enter =
            can_submit && field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        modal_buttons(ui, |ui| {
            if ui
                .add_enabled(can_submit, primary_button(palette, unlock))
                .clicked()
                || enter
            {
                action = VaultUnlockDialogAction::Unlock;
            }
            if ui
                .add_enabled(!state.busy, secondary_button(palette, skip))
                .clicked()
            {
                action = VaultUnlockDialogAction::ContinueWithout;
            }
            if ui
                .add(ghost_button(palette, t(locale, "İptal", "Cancel")))
                .clicked()
            {
                action = VaultUnlockDialogAction::Cancel;
            }
        });
        action
    });

    if action == VaultUnlockDialogAction::None && escape {
        action = VaultUnlockDialogAction::Cancel;
    }
    match action {
        VaultUnlockDialogAction::Cancel | VaultUnlockDialogAction::ContinueWithout => {
            state.master_password.zeroize();
            clear_password_edit_state(ctx, password_id);
        }
        VaultUnlockDialogAction::Unlock => clear_password_edit_state(ctx, password_id),
        VaultUnlockDialogAction::None => {}
    }
    action
}
