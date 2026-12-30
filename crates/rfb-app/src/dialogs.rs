//! Modal dialogs: connection progress, credentials, server identity checks and updates.

mod credentials;
mod security;
mod update;

#[cfg(test)]
pub use credentials::AUTH_PASSWORD_EDIT_ID;
pub use credentials::{
    AuthDialogAction, AuthDialogState, VaultUnlockDialogAction, VaultUnlockDialogState,
    VaultUnlockPurpose, render_auth_dialog, render_vault_unlock_dialog,
};
use rfb_client::ConnectStage;
use rfb_config::SecretBackend;
pub use security::{render_security_prompt_modal, render_signature};
pub use update::{UpdateDialogAction, UpdateDialogState, render_update_dialog};

use crate::i18n::{Locale, t};
use crate::theme::{
    AppPalette, CONTROL_HEIGHT, Icon, ghost_button, icon_button, secondary_button, text_field,
    title,
};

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
