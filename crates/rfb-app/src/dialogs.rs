//! Modal dialogs: connection progress, credentials, server identity checks and updates.

use std::fmt;

use rfb_config::{SecretBackend, UpdateInstallKind};
use rfb_crypto::{HostFingerprint, HostIdentityKind, TrustDecision, VerificationPrompt};
use rfb_ipc::ConnectStage;
use zeroize::{Zeroize, Zeroizing};

use crate::i18n::{Locale, t};
use crate::theme::{
    AppPalette, CONTROL_HEIGHT, Icon, Notice, caption, check, danger_button, ghost_button,
    icon_button, notice, primary_button, secondary_button, text_field, title,
};
use crate::updater::{AvailableUpdate, StagedUpdate, format_bytes};

/// Stable egui widget ID for the Auth dialog's password input (so its undo history can be cleared).
pub const AUTH_PASSWORD_EDIT_ID: &str = "auth_dialog_password_edit";
/// Stable egui widget ID for the Vault unlock dialog's master password input.
pub const VAULT_UNLOCK_PASSWORD_EDIT_ID: &str = "vault_unlock_password_edit";

/// Drops `egui`'s stored `TextEditState` (including its undo history) for a password field.
pub fn clear_password_edit_state(ctx: &egui::Context, id: egui::Id) {
    ctx.memory_mut(|mem| {
        mem.data.remove::<egui::text_edit::TextEditState>(id);
    });
}

/// Returns the localized display name of the active password storage backend.
#[must_use]
pub const fn secret_backend_label(locale: Locale, backend: SecretBackend) -> &'static str {
    match backend {
        SecretBackend::OsKeyring => t(locale, "Sistem anahtarlığı", "System keyring"),
        SecretBackend::MasterVault => t(locale, "Ana parolalı kasa", "Master password vault"),
    }
}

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

/// Shows a content-sized modal over a dimmed window. Returns the content's result and whether
/// Escape was pressed while it was the topmost modal.
pub fn show_modal<T>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    palette: &AppPalette,
    content: impl FnOnce(&mut egui::Ui) -> T,
) -> (T, bool) {
    let modal_id = egui::Id::unique(id);
    let modal = egui::Modal::new(modal_id)
        .area(egui::Modal::default_area(modal_id).fade_in(false))
        .backdrop_color(egui::Color32::from_black_alpha(120))
        .frame(
            egui::Frame::NONE
                .fill(palette.card_bg)
                .stroke(egui::Stroke::new(1.0, palette.card_stroke))
                .corner_radius(8)
                .inner_margin(20)
                .shadow(ctx.global_style().visuals.window_shadow),
        )
        .show(ctx, |ui| {
            let viewport = ctx.content_rect();
            // A modal remembers its previous size. Measure against the viewport on
            // every pass so opening a longer page or resizing can grow it again.
            ui.set_max_size(egui::vec2(
                width.min((viewport.width() - 64.0).max(1.0)),
                (viewport.height() - 64.0).max(1.0),
            ));
            egui::ScrollArea::vertical()
                .id_salt(id)
                .auto_shrink([false, true])
                .show(ui, content)
                .inner
        });

    let escape = modal.is_top_modal
        && !modal.any_popup_open
        && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    (modal.inner, escape)
}

/// Title of a dialog with an optional second line, usually the server address.
pub fn modal_title(ui: &mut egui::Ui, palette: &AppPalette, text: &str, detail: Option<&str>) {
    ui.add(egui::Label::new(title(text)).wrap());
    if let Some(detail) = detail {
        ui.add(egui::Label::new(egui::RichText::new(detail).color(palette.text_secondary)).wrap());
    }
    ui.add_space(8.0);
}

/// Button row of a dialog, laid out from the right edge. Add the main action first.
pub fn modal_buttons(ui: &mut egui::Ui, add_buttons: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(12.0);
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), CONTROL_HEIGHT),
        egui::Layout::right_to_left(egui::Align::Center).with_main_wrap(true),
        add_buttons,
    );
}

fn modal_text(ui: &mut egui::Ui, text: &str) {
    ui.add(egui::Label::new(text).wrap());
}

/// Password field with a button that reveals the text.
#[allow(clippy::too_many_arguments)]
pub fn password_field(
    ui: &mut egui::Ui,
    width: f32,
    id: egui::Id,
    password: &mut String,
    visible: &mut bool,
    hint: &str,
    locale: Locale,
    palette: &AppPalette,
) -> egui::Response {
    ui.allocate_ui_with_layout(
        egui::vec2(width, CONTROL_HEIGHT),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let field = text_field(
                ui,
                width - 32.0,
                egui::TextEdit::singleline(password)
                    .id(id)
                    .password(!*visible)
                    .hint_text(hint),
            );
            let tooltip = if *visible {
                t(locale, "Parolayı gizle", "Hide password")
            } else {
                t(locale, "Parolayı göster", "Show password")
            };
            if icon_button(ui, palette, Icon::Eye, *visible, tooltip).clicked() {
                *visible = !*visible;
            }
            field
        },
    )
    .inner
}

/// Formats a colon-separated 32-byte SHA-256 hex fingerprint into 2 aligned 16-byte lines
/// so it never wraps awkwardly mid-byte inside modals or info windows.
#[must_use]
pub fn format_sha256_lines(hex: &str) -> String {
    let parts: Vec<&str> = hex.split(':').collect();
    if parts.len() > 16 {
        let (first, second) = parts.split_at(parts.len() / 2);
        format!("{}\n{}", first.join(":"), second.join(":"))
    } else {
        hex.to_owned()
    }
}

/// Short label for a server's cryptographic identity family.
#[must_use]
const fn short_identity_kind(kind: HostIdentityKind) -> &'static str {
    match kind {
        HostIdentityKind::X509Certificate => "X.509 TLS",
        HostIdentityKind::RsaPublicKey => "RSA / RA256",
    }
}

/// Shows a server signature: the six words to compare, the SHA-256 value and a copy button.
pub fn render_signature(
    ui: &mut egui::Ui,
    heading: &str,
    words: Option<&str>,
    sha256_hex: &str,
    locale: Locale,
    palette: &AppPalette,
) {
    egui::Frame::NONE
        .fill(palette.sidebar_bg)
        .corner_radius(5)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 4.0;
            let copied = egui::Id::unique(("signature_copied_until", sha256_hex));
            let now = ui.input(|i| i.time);
            let recently_copied = now < ui.data(|d| d.get_temp(copied)).unwrap_or(0.0);
            if recently_copied {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(200));
            }
            ui.horizontal(|ui| {
                ui.label(caption(palette, heading));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (icon, label) = if recently_copied {
                        (Icon::Check, t(locale, "Kopyalandı", "Copied"))
                    } else {
                        (Icon::Clipboard, t(locale, "Kopyala", "Copy"))
                    };
                    if icon_button(ui, palette, icon, false, label).clicked() {
                        ui.copy_text(sha256_hex.to_owned());
                        ui.data_mut(|d| d.insert_temp(copied, now + 1.6));
                    }
                });
            });
            if let Some(words) = words {
                let words: Vec<&str> = words.split('-').filter(|word| !word.is_empty()).collect();
                ui.add(
                    egui::Label::new(egui::RichText::new(words.join("  ")).monospace().size(14.0))
                        .wrap(),
                );
            }
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format_sha256_lines(sha256_hex))
                        .monospace()
                        .size(11.0)
                        .color(palette.text_secondary),
                )
                .wrap(),
            );
        });
}

/// One connection attempt shown by [`render_connecting_modal`].
#[derive(Debug, Clone, Copy)]
pub struct ConnectingEntry<'a> {
    /// Unique identifier for this connection attempt.
    pub attempt_id: u64,
    /// Target endpoint string (`host:port`).
    pub target: &'a str,
    /// Current handshake stage.
    pub stage: &'a ConnectStage,
}

/// Shows the running connection attempts. Returns the attempt the user cancelled, if any.
pub fn render_connecting_modal(
    ctx: &egui::Context,
    entries: &[ConnectingEntry<'_>],
    locale: Locale,
    palette: &AppPalette,
) -> Option<u64> {
    let primary = entries.first()?;
    let (mut cancelled, escape) = show_modal(ctx, "connecting_modal", 360.0, palette, |ui| {
        let mut cancelled = None;
        modal_title(
            ui,
            palette,
            t(locale, "Bağlanıyor", "Connecting"),
            Some(primary.target),
        );
        let stage = match primary.stage {
            ConnectStage::ConnectingTcp => {
                t(locale, "Sunucuya ulaşılıyor…", "Reaching the server…")
            }
            ConnectStage::HandshakeVersion => t(
                locale,
                "Protokol sürümü seçiliyor…",
                "Agreeing on a version…",
            ),
            ConnectStage::Authenticating => t(locale, "Kimlik doğrulanıyor…", "Authenticating…"),
            ConnectStage::InitializingDesktop => {
                t(locale, "Masaüstü açılıyor…", "Opening the desktop…")
            }
        };
        ui.horizontal(|ui| {
            ui.add(egui::Spinner::new().size(16.0).color(palette.accent));
            ui.label(stage);
        });
        for other in &entries[1..] {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(ghost_button(palette, t(locale, "İptal", "Cancel")))
                        .clicked()
                    {
                        cancelled = Some(other.attempt_id);
                    }
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(other.target).color(palette.text_secondary),
                            )
                            .truncate(),
                        );
                    });
                });
            });
        }
        modal_buttons(ui, |ui| {
            if ui
                .add(secondary_button(palette, t(locale, "İptal", "Cancel")))
                .clicked()
            {
                cancelled = Some(primary.attempt_id);
            }
        });
        cancelled
    });
    if escape {
        cancelled = cancelled.or(Some(primary.attempt_id));
    }
    cancelled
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

/// Asks the user to decide about a server identity or an unencrypted connection.
/// `pending_count` includes this prompt.
pub fn render_security_prompt_modal(
    ctx: &egui::Context,
    prompt: &VerificationPrompt,
    pending_count: usize,
    locale: Locale,
    palette: &AppPalette,
) -> Option<TrustDecision> {
    let (decision, escape) = show_modal(ctx, "security_prompt_modal", 460.0, palette, |ui| {
        if pending_count > 1 {
            let more = pending_count - 1;
            ui.label(caption(
                palette,
                match locale {
                    Locale::Tr => format!("Bundan sonra {more} onay daha var"),
                    Locale::En => format!("{more} more to review after this"),
                },
            ));
        }
        match prompt {
            VerificationPrompt::FirstUse {
                host,
                kind,
                fingerprint,
            } => first_use_body(ui, host, *kind, fingerprint, locale, palette),
            VerificationPrompt::IdentityChanged {
                host,
                kind,
                expected_hex,
                observed,
            } => {
                let text = t(
                    locale,
                    "Sunucunun anahtarı daha önce kaydedilenle aynı değil. Sunucu yeniden kurulmuş olabilir; araya giren biri de olabilir.",
                    "The server's key is not the one you saved. The server may have been reinstalled, or someone may be intercepting the connection.",
                );
                identity_changed_body(
                    ui,
                    &IdentityChange {
                        title: t(locale, "Sunucu imzası değişti", "Server signature changed"),
                        host,
                        text,
                        known: (*kind, expected_hex),
                        observed: (*kind, observed),
                        allow_once: false,
                    },
                    locale,
                    palette,
                )
            }
            VerificationPrompt::IdentityKindChanged {
                host,
                known_kind,
                known_hex,
                observed_kind,
                observed,
            } => {
                let text = t(
                    locale,
                    "Sunucu artık başka türde bir kimlik gösteriyor. Güvenlik ayarları değişmiş olabilir; araya giren biri de olabilir.",
                    "The server now presents a different kind of identity. Its security settings may have changed, or someone may be intercepting the connection.",
                );
                identity_changed_body(
                    ui,
                    &IdentityChange {
                        title: t(
                            locale,
                            "Sunucu kimlik türü değişti",
                            "Server identity type changed",
                        ),
                        host,
                        text,
                        known: (*known_kind, known_hex),
                        observed: (*observed_kind, observed),
                        allow_once: true,
                    },
                    locale,
                    palette,
                )
            }
            VerificationPrompt::UnencryptedConnection {
                host,
                security_type,
            } => unencrypted_body(ui, host, *security_type, false, locale, palette),
            VerificationPrompt::EncryptionDowngrade {
                host,
                security_type,
            } => unencrypted_body(ui, host, *security_type, true, locale, palette),
        }
    });
    decision.or_else(|| escape.then_some(TrustDecision::Reject))
}

fn first_use_body(
    ui: &mut egui::Ui,
    host: &str,
    kind: HostIdentityKind,
    fingerprint: &HostFingerprint,
    locale: Locale,
    palette: &AppPalette,
) -> Option<TrustDecision> {
    let mut decision = None;
    modal_title(
        ui,
        palette,
        t(locale, "Sunucu imzasını doğrulayın", "Verify the server"),
        Some(host),
    );
    modal_text(
        ui,
        t(
            locale,
            "Bu sunucuya ilk kez bağlanıyorsunuz. Aşağıdaki sözcüklerin sunucuda görünenlerle aynı olduğunu kontrol edin.",
            "This is your first connection to this server. Check that these words match the ones shown on the server.",
        ),
    );
    ui.add_space(6.0);
    render_signature(
        ui,
        &format!(
            "{} · {}",
            t(locale, "İmza", "Signature"),
            short_identity_kind(kind)
        ),
        Some(&fingerprint.words),
        &fingerprint.sha256_hex,
        locale,
        palette,
    );
    modal_buttons(ui, |ui| {
        if ui
            .add(primary_button(
                palette,
                t(locale, "Güven ve kaydet", "Trust and save"),
            ))
            .clicked()
        {
            decision = Some(TrustDecision::AcceptAndTrust);
        }
        if ui
            .add(secondary_button(
                palette,
                t(locale, "Bir kez bağlan", "Connect once"),
            ))
            .clicked()
        {
            decision = Some(TrustDecision::AcceptOnce);
        }
        if ui
            .add(ghost_button(palette, t(locale, "İptal", "Cancel")))
            .clicked()
        {
            decision = Some(TrustDecision::Reject);
        }
    });
    decision
}

struct IdentityChange<'a> {
    title: &'a str,
    host: &'a str,
    text: &'a str,
    known: (HostIdentityKind, &'a str),
    observed: (HostIdentityKind, &'a HostFingerprint),
    allow_once: bool,
}

fn identity_changed_body(
    ui: &mut egui::Ui,
    change: &IdentityChange<'_>,
    locale: Locale,
    palette: &AppPalette,
) -> Option<TrustDecision> {
    let mut decision = None;
    modal_title(ui, palette, change.title, Some(change.host));
    notice(ui, palette, Notice::Error, change.text, |_| {});
    ui.add_space(6.0);
    let (observed_kind, observed) = change.observed;
    render_signature(
        ui,
        &format!(
            "{} · {}",
            t(locale, "Şimdi görülen imza", "Signature seen now"),
            short_identity_kind(observed_kind)
        ),
        Some(&observed.words),
        &observed.sha256_hex,
        locale,
        palette,
    );
    let (known_kind, known_hex) = change.known;
    render_signature(
        ui,
        &format!(
            "{} · {}",
            t(locale, "Kayıtlı imza", "Saved signature"),
            short_identity_kind(known_kind)
        ),
        None,
        known_hex,
        locale,
        palette,
    );
    modal_buttons(ui, |ui| {
        if ui
            .add(primary_button(
                palette,
                t(locale, "Reddet (önerilen)", "Reject (recommended)"),
            ))
            .clicked()
        {
            decision = Some(TrustDecision::Reject);
        }
        if change.allow_once
            && ui
                .add(secondary_button(
                    palette,
                    t(locale, "Bir kez bağlan", "Connect once"),
                ))
                .clicked()
        {
            decision = Some(TrustDecision::AcceptOnce);
        }
        if ui
            .add(danger_button(
                palette,
                t(locale, "Yeni imzaya güven", "Trust new signature"),
            ))
            .clicked()
        {
            decision = Some(TrustDecision::AcceptAndTrust);
        }
    });
    decision
}

/// An unencrypted connection. When the server used encryption before (`downgraded`), the
/// answer cannot be remembered.
fn unencrypted_body(
    ui: &mut egui::Ui,
    host: &str,
    security_type: rfb_core::SecurityTypeId,
    downgraded: bool,
    locale: Locale,
    palette: &AppPalette,
) -> Option<TrustDecision> {
    let mut decision = None;
    let (title, kind, text) = if downgraded {
        (
            t(
                locale,
                "Sunucu artık şifreleme kullanmıyor",
                "The server no longer uses encryption",
            ),
            Notice::Error,
            t(
                locale,
                "Bu sunucuya daha önce şifreli bağlanıldı. Şimdi ekran görüntüsü ve tuş vuruşları açık gönderilecek; araya giren biri olabilir. Bu seçim kaydedilmez.",
                "Earlier connections to this server were encrypted. The screen and your keystrokes would now be sent in the clear, and someone may be intercepting the connection. This choice is not saved.",
            ),
        )
    } else {
        (
            t(locale, "Şifresiz bağlantı", "Unencrypted connection"),
            Notice::Warning,
            t(
                locale,
                "Bu sunucu şifreleme desteklemiyor. Ekran görüntüsü ve tuş vuruşları ağda açık olarak gönderilir.",
                "This server does not support encryption. The screen and your keystrokes are sent over the network in the clear.",
            ),
        )
    };
    let detail = format!("{host} · {security_type:?}");
    modal_title(ui, palette, title, Some(&detail));
    notice(ui, palette, kind, text, |_| {});
    modal_buttons(ui, |ui| {
        let reject = if downgraded {
            t(locale, "Reddet (önerilen)", "Reject (recommended)")
        } else {
            t(locale, "İptal", "Cancel")
        };
        if ui.add(primary_button(palette, reject)).clicked() {
            decision = Some(TrustDecision::Reject);
        }
        if ui
            .add(secondary_button(
                palette,
                t(locale, "Bir kez bağlan", "Connect once"),
            ))
            .clicked()
        {
            decision = Some(TrustDecision::AcceptOnce);
        }
        if !downgraded
            && ui
                .add(secondary_button(
                    palette,
                    t(locale, "Her zaman izin ver", "Always allow"),
                ))
                .clicked()
        {
            decision = Some(TrustDecision::AcceptAndTrust);
        }
    });
    decision
}

/// Interactive state for the Software Update modal dialog.
#[derive(Debug, Clone)]
pub enum UpdateDialogState {
    /// Actively querying GitHub Releases over HTTPS.
    Checking,
    /// Already running the latest version (or no release published yet).
    UpToDate {
        /// Installed application version.
        current_version: String,
        /// Latest GitHub release version, if any.
        latest_version: Option<String>,
        /// Releases web page URL.
        release_url: String,
    },
    /// A newer version is available for download.
    Available(Box<AvailableUpdate>),
    /// Streaming the verified update artifact from GitHub Releases.
    Downloading {
        /// Target release info.
        update: Box<AvailableUpdate>,
        /// Bytes received so far.
        downloaded: u64,
        /// Expected total byte count, if known.
        total: Option<u64>,
    },
    /// Artifact downloaded and verified (SHA-256); ready to apply & restart.
    ReadyToInstall {
        /// Verified local staged artifact.
        staged: StagedUpdate,
    },
    /// Network, HTTP, or integrity verification failure.
    Error {
        /// Human-readable error message.
        message: String,
        /// Optional release URL fallback.
        release_url: String,
    },
}

/// User action emitted by [`render_update_dialog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateDialogAction {
    /// Dialog still open, no button pressed.
    None,
    /// Re-run the GitHub Releases check.
    CheckAgain,
    /// Start downloading & verifying the available update artifact.
    Download,
    /// Apply the verified staged update (launch MSI or Windows portable swap & restart).
    ApplyAndRestart,
    /// Open the GitHub release page in the default browser.
    OpenReleasePage(String),
    /// Dismiss the update modal.
    Close,
}

/// Shows the software update dialog.
#[allow(clippy::too_many_lines)]
pub fn render_update_dialog(
    ctx: &egui::Context,
    state: &UpdateDialogState,
    locale: Locale,
    palette: &AppPalette,
) -> UpdateDialogAction {
    let (mut action, escape) =
        show_modal(
            ctx,
            "software_update_modal",
            440.0,
            palette,
            |ui| match state {
                UpdateDialogState::Checking => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(16.0).color(palette.accent));
                        ui.label(t(
                            locale,
                            "Güncellemeler denetleniyor…",
                            "Checking for updates…",
                        ));
                    });
                    update_buttons(
                        ui,
                        palette,
                        None,
                        &[(t(locale, "Kapat", "Close"), UpdateDialogAction::Close)],
                    )
                }
                UpdateDialogState::UpToDate {
                    current_version,
                    latest_version,
                    release_url,
                } => {
                    modal_title(
                        ui,
                        palette,
                        t(locale, "Uygulama güncel", "You're up to date"),
                        None,
                    );
                    let mut text = match locale {
                        Locale::Tr => format!("Kurulu sürüm: {current_version}."),
                        Locale::En => format!("Installed version: {current_version}."),
                    };
                    if latest_version.is_none() {
                        text.push(' ');
                        text.push_str(t(
                            locale,
                            "GitHub'da yayınlanmış bir sürüm yok.",
                            "No release has been published on GitHub.",
                        ));
                    }
                    modal_text(ui, &text);
                    update_buttons(
                        ui,
                        palette,
                        Some((t(locale, "Tamam", "Done"), UpdateDialogAction::Close)),
                        &[
                            (
                                t(locale, "Yeniden denetle", "Check again"),
                                UpdateDialogAction::CheckAgain,
                            ),
                            (
                                t(locale, "GitHub'da aç", "Open on GitHub"),
                                UpdateDialogAction::OpenReleasePage(release_url.clone()),
                            ),
                        ],
                    )
                }
                UpdateDialogState::Available(update) => {
                    render_update_available(ui, update, locale, palette)
                }
                UpdateDialogState::Downloading {
                    update,
                    downloaded,
                    total,
                } => {
                    render_update_progress(ui, update, *downloaded, *total, locale, palette);
                    UpdateDialogAction::None
                }
                UpdateDialogState::ReadyToInstall { staged } => {
                    render_update_ready(ui, staged, locale, palette)
                }
                UpdateDialogState::Error {
                    message,
                    release_url,
                } => {
                    modal_title(
                        ui,
                        palette,
                        t(locale, "Güncelleme başarısız", "Update failed"),
                        None,
                    );
                    notice(ui, palette, Notice::Error, message, |_| {});
                    update_buttons(
                        ui,
                        palette,
                        Some((
                            t(locale, "Yeniden dene", "Try again"),
                            UpdateDialogAction::CheckAgain,
                        )),
                        &[
                            (t(locale, "Kapat", "Close"), UpdateDialogAction::Close),
                            (
                                t(locale, "GitHub'da aç", "Open on GitHub"),
                                UpdateDialogAction::OpenReleasePage(release_url.clone()),
                            ),
                        ],
                    )
                }
            },
        );

    if action == UpdateDialogAction::None
        && escape
        && !matches!(state, UpdateDialogState::Downloading { .. })
    {
        action = UpdateDialogAction::Close;
    }
    action
}

fn update_buttons(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    main: Option<(&str, UpdateDialogAction)>,
    others: &[(&str, UpdateDialogAction)],
) -> UpdateDialogAction {
    let mut chosen = UpdateDialogAction::None;
    modal_buttons(ui, |ui| {
        if let Some((label, action)) = main
            && ui.add(primary_button(palette, label)).clicked()
        {
            chosen = action;
        }
        for (label, action) in others {
            if ui.add(secondary_button(palette, *label)).clicked() {
                chosen = action.clone();
            }
        }
    });
    chosen
}

fn render_update_available(
    ui: &mut egui::Ui,
    update: &AvailableUpdate,
    locale: Locale,
    palette: &AppPalette,
) -> UpdateDialogAction {
    let mut detail = match locale {
        Locale::Tr => format!(
            "Sürüm {} · kurulu {}",
            update.latest_version, update.current_version
        ),
        Locale::En => format!(
            "Version {} · installed {}",
            update.latest_version, update.current_version
        ),
    };
    if let Some(asset) = &update.asset {
        detail.push_str(" · ");
        detail.push_str(&format_bytes(asset.size_bytes));
    }
    modal_title(
        ui,
        palette,
        t(locale, "Yeni sürüm var", "Update available"),
        Some(&detail),
    );
    if let Err(reason) = &update.expected_sha256 {
        ui.scope(|ui| {
            notice(
                ui,
                palette,
                Notice::Warning,
                t(
                    locale,
                    "Bu sürümün doğrulama özeti alınamadı. Kurulumu GitHub'dan indirin.",
                    "The checksum of this release is not available. Download it from GitHub instead.",
                ),
                |_| {},
            );
        })
        .response
        .on_hover_text(reason);
        ui.add_space(4.0);
    }
    let notes = update.release_notes.trim();
    if !notes.is_empty() {
        let text = egui::RichText::new(notes).color(palette.text_secondary);
        // Leave room for the buttons. On short screens scroll only the dialog.
        let height = ui.available_height() - 70.0;
        if height >= 100.0 {
            egui::ScrollArea::vertical()
                .id_salt("release_notes")
                .max_height(height.min(280.0))
                .show(ui, |ui| ui.label(text));
        } else {
            ui.label(text);
        }
    }
    let download = update.expected_sha256.is_ok().then_some((
        t(locale, "İndir ve güncelle", "Download and update"),
        UpdateDialogAction::Download,
    ));
    update_buttons(
        ui,
        palette,
        download,
        &[
            (t(locale, "Sonra", "Later"), UpdateDialogAction::Close),
            (
                t(locale, "GitHub'da aç", "Open on GitHub"),
                UpdateDialogAction::OpenReleasePage(update.html_url.clone()),
            ),
        ],
    )
}

fn render_update_progress(
    ui: &mut egui::Ui,
    update: &AvailableUpdate,
    downloaded: u64,
    total: Option<u64>,
    locale: Locale,
    palette: &AppPalette,
) {
    let version = match locale {
        Locale::Tr => format!("Sürüm {}", update.latest_version),
        Locale::En => format!("Version {}", update.latest_version),
    };
    modal_title(
        ui,
        palette,
        t(locale, "Güncelleme indiriliyor", "Downloading update"),
        Some(&version),
    );
    let total = total.filter(|&total| total > 0);
    if let Some(total) = total {
        #[allow(clippy::cast_precision_loss)]
        progress_bar(ui, palette, downloaded as f32 / total as f32);
    }
    ui.horizontal(|ui| {
        if total.is_none() {
            ui.add(egui::Spinner::new().size(16.0).color(palette.accent));
        }
        ui.label(caption(
            palette,
            match total {
                Some(total) => format!("{} / {}", format_bytes(downloaded), format_bytes(total)),
                None => format_bytes(downloaded),
            },
        ));
    });
    ui.ctx()
        .request_repaint_after(std::time::Duration::from_millis(100));
}

/// Thin progress bar across the available width. `fraction` is clamped to `0..=1`.
pub fn progress_bar(ui: &mut egui::Ui, palette: &AppPalette, fraction: f32) {
    let (track, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 4.0), egui::Sense::hover());
    let mut done = track;
    done.set_width(track.width() * fraction.clamp(0.0, 1.0));
    ui.painter()
        .rect_filled(track, 2.0, palette.control_active_bg);
    ui.painter().rect_filled(done, 2.0, palette.accent_solid);
}

fn render_update_ready(
    ui: &mut egui::Ui,
    staged: &StagedUpdate,
    locale: Locale,
    palette: &AppPalette,
) -> UpdateDialogAction {
    let version = match locale {
        Locale::Tr => format!("Sürüm {}", staged.version),
        Locale::En => format!("Version {}", staged.version),
    };
    modal_title(
        ui,
        palette,
        t(locale, "Güncelleme hazır", "Update ready"),
        Some(&version),
    );
    let (text, label, action) = match staged.install_kind {
        UpdateInstallKind::WindowsMsi => (
            t(
                locale,
                "Paket indirildi ve doğrulandı. Kurulum başlayınca uygulama kapanır.",
                "The package was downloaded and verified. The app closes when the installer starts.",
            ),
            t(locale, "Kurulumu başlat", "Start installer"),
            UpdateDialogAction::ApplyAndRestart,
        ),
        UpdateInstallKind::WindowsPortableExe => (
            t(
                locale,
                "Paket indirildi ve doğrulandı. Uygulama yeni sürümle yeniden açılır.",
                "The package was downloaded and verified. The app reopens with the new version.",
            ),
            t(locale, "Yeniden başlat", "Restart"),
            UpdateDialogAction::ApplyAndRestart,
        ),
        UpdateInstallKind::ManualArchive => (
            t(
                locale,
                "Paket indirildi ve doğrulandı. Önbellek klasöründen kurabilirsiniz.",
                "The package was downloaded and verified. You can install it from the cache folder.",
            ),
            t(locale, "Tamam", "Done"),
            UpdateDialogAction::Close,
        ),
    };
    modal_text(ui, text);
    let later = [(t(locale, "Sonra", "Later"), UpdateDialogAction::Close)];
    let others: &[_] = if action == UpdateDialogAction::Close {
        &[]
    } else {
        &later
    };
    update_buttons(ui, palette, Some((label, action)), others)
}

#[cfg(test)]
mod tests {
    use rfb_core::SecurityTypeId;
    use rfb_crypto::{HostFingerprint, HostIdentityKind, VerificationPrompt};

    use super::{format_sha256_lines, render_security_prompt_modal};
    use crate::i18n::{Locale, t};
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

    fn render_prompt(prompt: &VerificationPrompt, locale: Locale) -> String {
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, true);
        let mut last = String::new();
        // Run two frames so auto-sized modal areas finish measuring on frame 1 and paint on frame 2.
        for _ in 0..2 {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(640.0, 520.0),
                    )),
                    ..Default::default()
                },
                |ui| {
                    let _ = render_security_prompt_modal(ui.ctx(), prompt, 1, locale, &palette);
                },
            );
            output.textures_delta.clear();
            last = collect_texts(&output);
        }
        last
    }

    #[test]
    fn formats_32_byte_sha256_into_two_even_lines() {
        let sample = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:\
                      10:20:30:40:50:60:70:80:90:A0:B0:C0:D0:E0:F0:01";
        let formatted = format_sha256_lines(sample);
        let lines: Vec<&str> = formatted.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF");
        assert_eq!(lines[1], "10:20:30:40:50:60:70:80:90:A0:B0:C0:D0:E0:F0:01");
    }

    #[test]
    fn preserves_short_strings_without_panicking() {
        assert_eq!(format_sha256_lines("AB:CD"), "AB:CD");
    }

    #[test]
    fn identity_kind_changed_dialog_shows_strong_warning_and_both_identities() {
        let known = HostFingerprint::from_bytes(b"known-cert");
        let observed = HostFingerprint::from_bytes(b"new-rsa");
        let prompt = VerificationPrompt::IdentityKindChanged {
            host: "box.lan:5900".to_owned(),
            known_kind: HostIdentityKind::X509Certificate,
            known_hex: known.sha256_hex.clone(),
            observed_kind: HostIdentityKind::RsaPublicKey,
            observed: observed.clone(),
        };
        for locale in [Locale::Tr, Locale::En] {
            let text = render_prompt(&prompt, locale);
            assert!(text.contains(t(
                locale,
                "Sunucu kimlik türü değişti",
                "Server identity type changed"
            )));
            assert!(text.contains("box.lan:5900"));
            assert!(text.contains("X.509 TLS"));
            assert!(text.contains("RSA / RA256"));
            assert!(text.contains(t(locale, "Reddet (önerilen)", "Reject (recommended)")));
        }
    }

    #[test]
    fn downgrade_dialog_hides_remember_while_normal_unencrypted_offers_it() {
        let downgrade = VerificationPrompt::EncryptionDowngrade {
            host: "secure.lan:5900".to_owned(),
            security_type: SecurityTypeId::VncAuth,
        };
        let normal = VerificationPrompt::UnencryptedConnection {
            host: "plain.lan:5900".to_owned(),
            security_type: SecurityTypeId::VncAuth,
        };
        for locale in [Locale::Tr, Locale::En] {
            let down_text = render_prompt(&downgrade, locale);
            assert!(down_text.contains(t(
                locale,
                "Sunucu artık şifreleme kullanmıyor",
                "The server no longer uses encryption"
            )));
            assert!(down_text.contains(t(locale, "Bir kez bağlan", "Connect once")));
            assert!(
                !down_text.contains(t(locale, "Her zaman izin ver", "Always allow")),
                "downgrade dialog must not offer to remember the answer"
            );

            let norm_text = render_prompt(&normal, locale);
            assert!(norm_text.contains(t(locale, "Her zaman izin ver", "Always allow")));
        }
    }
}
