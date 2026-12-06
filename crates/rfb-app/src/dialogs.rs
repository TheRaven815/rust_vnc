//! Compact modal dialogs for connection progress, interactive authentication credentials,
//! and `SecVerifier` host signature (TOFU / MITM / Unencrypted) verification (P4.1.3).

use rfb_crypto::{HostIdentityKind, TrustDecision, VerificationPrompt};
use rfb_ipc::ConnectStage;

use crate::i18n::{Locale, t};
use crate::theme::{AppPalette, badge_pill, danger_button, primary_button, secondary_button};

/// Interactive credentials prompt shown when connecting to a server/bookmark without stored
/// credentials or when retrying after `AuthenticationFailed`.
#[derive(Debug, Clone)]
pub struct AuthDialogState {
    /// Target host:port.
    pub target: String,
    /// Username input.
    pub username: String,
    /// Password input.
    pub password: String,
    /// Toggle password visibility.
    pub show_password: bool,
    /// Save credentials in OS Keyring upon success.
    pub remember_password: bool,
    /// Optional reason banner (e.g. previous auth failed).
    pub hint: Option<String>,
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

/// Vector icon badge style for modal headers (zero font/emoji dependency).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModalBadgeKind {
    Lock,
    ShieldCheck,
    ShieldAlert,
    WarningTriangle,
}

/// Renders a compact, centered, content-sized `egui::Modal` with a dimmed backdrop,
/// crisp opaque card surface (no first-frame fade-in bleed), and Escape-key detection.
pub fn show_compact_modal<T>(
    ctx: &egui::Context,
    id: &str,
    width: f32,
    border_stroke: egui::Stroke,
    palette: &AppPalette,
    content: impl FnOnce(&mut egui::Ui) -> T,
) -> (T, bool) {
    let modal_id = egui::Id::new(id);
    let modal_resp = egui::Modal::new(modal_id)
        .area(egui::Modal::default_area(modal_id).fade_in(false))
        .backdrop_color(egui::Color32::from_black_alpha(135))
        .frame(
            egui::Frame::NONE
                .fill(palette.card_bg)
                .stroke(border_stroke)
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::same(18))
                .shadow(ctx.style().visuals.window_shadow),
        )
        .show(ctx, |ui| {
            ui.set_width(width);
            content(ui)
        });

    let escape = modal_resp.is_top_modal
        && !modal_resp.any_popup_open
        && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));

    (modal_resp.inner, escape)
}

/// Renders a crisp 1px horizontal divider spanning the full current width.
pub fn paint_hairline(ui: &mut egui::Ui, color: egui::Color32) {
    let w = ui.available_width().min(ui.max_rect().width()).max(1.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 1.0), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().rect_filled(rect, 0.0, color);
    }
}

/// Formats a colon-separated 32-byte SHA-256 hex fingerprint into 2 aligned 16-byte lines
/// so it never wraps awkwardly mid-byte inside modals or info windows.
#[must_use]
pub fn format_sha256_lines(hex: &str) -> String {
    let parts: Vec<&str> = hex.split(':').collect();
    if parts.len() == 32 {
        let first = parts[..16].join(":");
        let second = parts[16..].join(":");
        format!("{first}\n{second}")
    } else if parts.len() > 16 {
        let mid = parts.len() / 2;
        format!("{}\n{}", parts[..mid].join(":"), parts[mid..].join(":"))
    } else {
        hex.to_owned()
    }
}

/// Compact localized label for a server's cryptographic identity family.
#[must_use]
const fn short_identity_kind(kind: HostIdentityKind) -> &'static str {
    match kind {
        HostIdentityKind::X509Certificate => "X.509 TLS",
        HostIdentityKind::RsaPublicKey => "RSA / RA256",
    }
}

/// Renders a compact, scannable host signature card with 3×2 catchphrase word chips,
/// 2-line aligned SHA-256 fingerprint, and a 1-click Copy button.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn render_signature_card(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    id_salt: &str,
    locale: Locale,
    palette: &AppPalette,
    words: Option<&str>,
    sha256_hex: &str,
    words_heading: Option<&str>,
    chip_fill: egui::Color32,
    chip_text: egui::Color32,
) {
    egui::Frame::NONE
        .fill(palette.input_bg)
        .stroke(egui::Stroke::new(1.0_f32, palette.border_subtle))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            let inner_w = ui
                .available_width()
                .min(ui.max_rect().width())
                .clamp(280.0, 440.0);
            ui.set_width(inner_w);

            if let Some(words_str) = words {
                let heading = words_heading.unwrap_or_else(|| {
                    t(
                        locale,
                        "İMZA ÖZETİ (6 KELİME)",
                        "SIGNATURE CATCHPHRASE (6 WORDS)",
                    )
                });
                ui.label(
                    egui::RichText::new(heading)
                        .size(10.5)
                        .strong()
                        .color(palette.text_muted),
                );
                ui.add_space(6.0);

                let tokens: Vec<&str> = words_str.split('-').filter(|s| !s.is_empty()).collect();
                if tokens.len() == 6 {
                    let gap = 6.0_f32;
                    let chip_w = ((inner_w - gap * 2.0) / 3.0).max(70.0);
                    let chip_h = 26.0_f32;
                    for row in tokens.chunks(3) {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            for word in row {
                                let (rect, _) = ui.allocate_exact_size(
                                    egui::vec2(chip_w, chip_h),
                                    egui::Sense::hover(),
                                );
                                if ui.is_rect_visible(rect) {
                                    ui.painter().rect(
                                        rect,
                                        4.0,
                                        chip_fill,
                                        egui::Stroke::new(1.0_f32, palette.border_subtle),
                                        egui::StrokeKind::Inside,
                                    );
                                    ui.painter().text(
                                        rect.center(),
                                        egui::Align2::CENTER_CENTER,
                                        *word,
                                        egui::FontId::monospace(12.5),
                                        chip_text,
                                    );
                                }
                            }
                        });
                        ui.add_space(5.0);
                    }
                } else {
                    ui.label(
                        egui::RichText::new(words_str)
                            .monospace()
                            .strong()
                            .size(13.5)
                            .color(chip_text),
                    );
                    ui.add_space(5.0);
                }

                ui.add_space(3.0);
                paint_hairline(ui, palette.border_subtle);
                ui.add_space(8.0);
            }

            let copy_id = egui::Id::new(("sig_copied_until", id_salt));
            let now = ctx.input(|i| i.time);
            let copied_until: f64 = ctx.data(|d| d.get_temp(copy_id)).unwrap_or(0.0);
            let recently_copied = now < copied_until;
            if recently_copied {
                ctx.request_repaint_after(std::time::Duration::from_millis(200));
            }

            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(t(locale, "SHA-256 PARMAK İZİ", "SHA-256 FINGERPRINT"))
                        .size(10.5)
                        .strong()
                        .color(palette.text_muted),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (btn_lbl, btn_col) = if recently_copied {
                        (t(locale, "Kopyalandı", "Copied"), palette.success)
                    } else {
                        (t(locale, "Kopyala", "Copy"), palette.text_secondary)
                    };
                    let btn =
                        egui::Button::new(egui::RichText::new(btn_lbl).size(11.0).color(btn_col))
                            .fill(palette.control_bg)
                            .stroke(egui::Stroke::new(1.0_f32, palette.border_subtle))
                            .corner_radius(egui::CornerRadius::same(3))
                            .min_size(egui::vec2(58.0, 20.0));
                    if ui.add(btn).clicked() {
                        ctx.copy_text(sha256_hex.to_owned());
                        ctx.data_mut(|d| d.insert_temp(copy_id, now + 1.6));
                    }
                });
            });
            ui.add_space(4.0);
            let formatted = format_sha256_lines(sha256_hex);
            ui.label(
                egui::RichText::new(formatted)
                    .monospace()
                    .size(11.0)
                    .color(palette.text_secondary),
            );
        });
}

fn paint_modal_badge(
    ui: &mut egui::Ui,
    bg: egui::Color32,
    fg: egui::Color32,
    kind: ModalBadgeKind,
) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    painter.rect(
        rect,
        6.0,
        bg,
        egui::Stroke::new(1.0_f32, fg.gamma_multiply(0.45)),
        egui::StrokeKind::Inside,
    );
    let c = rect.center();
    let p = |dx: f32, dy: f32| egui::pos2(c.x + dx, c.y + dy);
    let s = egui::Stroke::new(1.5_f32, fg);

    match kind {
        ModalBadgeKind::Lock => {
            let body = egui::Rect::from_min_max(p(-5.0, -0.5), p(5.0, 6.2));
            painter.rect_stroke(body, 1.5, s, egui::StrokeKind::Inside);
            painter.line_segment([p(-3.0, -0.5), p(-3.0, -4.0)], s);
            painter.line_segment([p(-3.0, -4.0), p(0.0, -6.0)], s);
            painter.line_segment([p(0.0, -6.0), p(3.0, -4.0)], s);
            painter.line_segment([p(3.0, -4.0), p(3.0, -0.5)], s);
            painter.circle_filled(p(0.0, 2.8), 1.2, fg);
        }
        ModalBadgeKind::ShieldCheck => {
            let pts = [
                p(0.0, -6.8),
                p(5.8, -4.2),
                p(5.2, 1.6),
                p(0.0, 6.8),
                p(-5.2, 1.6),
                p(-5.8, -4.2),
            ];
            painter.add(egui::Shape::closed_line(pts.to_vec(), s));
            painter.line_segment([p(-2.5, 0.2), p(-0.5, 2.2)], s);
            painter.line_segment([p(-0.5, 2.2), p(3.0, -1.8)], s);
        }
        ModalBadgeKind::ShieldAlert => {
            let pts = [
                p(0.0, -6.8),
                p(5.8, -4.2),
                p(5.2, 1.6),
                p(0.0, 6.8),
                p(-5.2, 1.6),
                p(-5.8, -4.2),
            ];
            painter.add(egui::Shape::closed_line(pts.to_vec(), s));
            painter.line_segment([p(0.0, -2.6), p(0.0, 1.2)], s);
            painter.circle_filled(p(0.0, 3.6), 1.1, fg);
        }
        ModalBadgeKind::WarningTriangle => {
            let pts = [p(0.0, -6.2), p(6.5, 5.5), p(-6.5, 5.5)];
            painter.add(egui::Shape::closed_line(pts.to_vec(), s));
            painter.line_segment([p(0.0, -1.8), p(0.0, 1.6)], s);
            painter.circle_filled(p(0.0, 3.7), 1.0, fg);
        }
    }
}

/// Renders a sleek, compact Connection Progress modal with staged handshake feedback (P4.1.3).
/// Returns `true` if the user clicked Cancel or pressed `Escape`.
#[allow(clippy::too_many_lines)]
pub fn render_connecting_modal(
    ctx: &egui::Context,
    target: &str,
    stage: &ConnectStage,
    locale: Locale,
    palette: &AppPalette,
) -> bool {
    let (step_idx, stage_text, target_progress) = match stage {
        ConnectStage::ConnectingTcp => (
            1_u8,
            t(
                locale,
                "TCP / Proxy bağlantısı kuruluyor...",
                "Establishing TCP / Proxy transport...",
            ),
            0.25_f32,
        ),
        ConnectStage::HandshakeVersion => (
            2_u8,
            t(
                locale,
                "RFB protokol sürümü anlaşılıyor...",
                "Negotiating RFB protocol version...",
            ),
            0.50_f32,
        ),
        ConnectStage::Authenticating => (
            3_u8,
            t(
                locale,
                "Şifreleme ve kimlik doğrulama...",
                "Negotiating encryption & auth...",
            ),
            0.75_f32,
        ),
        ConnectStage::InitializingDesktop => (
            4_u8,
            t(
                locale,
                "Uzak masaüstü başlatılıyor...",
                "Initializing remote desktop...",
            ),
            0.94_f32,
        ),
    };

    let progress = ctx.animate_value_with_time(
        egui::Id::new("connect_modal_progress"),
        target_progress,
        0.20,
    );
    ctx.request_repaint();

    let (clicked_cancel, escape) = show_compact_modal(
        ctx,
        "connecting_modal",
        356.0,
        egui::Stroke::new(1.0_f32, palette.card_stroke),
        palette,
        |ui| {
            let mut cancel = false;

            // Compact header: spinner + title on left, step badge on right
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(15.0).color(palette.accent));
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(t(locale, "Bağlanıyor", "Connecting"))
                        .size(14.5)
                        .strong()
                        .color(palette.text_primary),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    badge_pill(
                        ui,
                        palette.accent_soft,
                        palette.accent_soft_text,
                        &format!("{step_idx}/4"),
                    );
                });
            });

            ui.add_space(10.0);

            // Recessed target pill
            egui::Frame::NONE
                .fill(palette.input_bg)
                .stroke(egui::Stroke::new(1.0_f32, palette.border_subtle))
                .corner_radius(egui::CornerRadius::same(4))
                .inner_margin(egui::Margin::symmetric(10, 7))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let (dot_r, _) =
                            ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
                        if ui.is_rect_visible(dot_r) {
                            ui.painter()
                                .circle_filled(dot_r.center(), 3.2, palette.accent);
                        }
                        ui.label(
                            egui::RichText::new(target)
                                .size(13.5)
                                .strong()
                                .monospace()
                                .color(palette.text_primary),
                        );
                    });
                });

            ui.add_space(11.0);

            // Sleek custom-painted progress bar (no built-in egui spinner dot artifact)
            let bar_w = ui.available_width().max(100.0);
            let (track_rect, _) =
                ui.allocate_exact_size(egui::vec2(bar_w, 5.0), egui::Sense::hover());
            if ui.is_rect_visible(track_rect) {
                let painter = ui.painter();
                painter.rect(
                    track_rect,
                    2.5,
                    palette.input_bg,
                    egui::Stroke::new(1.0_f32, palette.border_subtle),
                    egui::StrokeKind::Inside,
                );
                let fill_w = (track_rect.width() * progress.clamp(0.08, 1.0)).max(6.0);
                let fill_rect = egui::Rect::from_min_size(
                    track_rect.min,
                    egui::vec2(fill_w, track_rect.height()),
                );
                painter.rect_filled(fill_rect, 2.5, palette.accent_solid);

                // Subtle smooth highlight sweep clipped to the active fill
                let t_sec = ctx.input(|i| i.time);
                #[allow(clippy::cast_possible_truncation)]
                let phase = ((t_sec * 0.85) % 1.0) as f32;
                let sheen_w = (fill_rect.width() * 0.35).clamp(24.0, 72.0);
                let sheen_x = fill_rect.left() - sheen_w + (fill_rect.width() + sheen_w) * phase;
                let sheen_rect = egui::Rect::from_min_size(
                    egui::pos2(sheen_x, fill_rect.top()),
                    egui::vec2(sheen_w, fill_rect.height()),
                );
                painter.with_clip_rect(fill_rect).rect_filled(
                    sheen_rect,
                    2.5,
                    palette.accent.gamma_multiply(0.55),
                );
            }

            ui.add_space(7.0);
            ui.label(
                egui::RichText::new(stage_text)
                    .size(12.5)
                    .color(palette.text_secondary),
            );

            ui.add_space(12.0);
            paint_hairline(ui, palette.border_subtle);
            ui.add_space(10.0);

            // Compact single-row footer: 4 step dots on left, Cancel button on right
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                for idx in 1_u8..=4 {
                    let (seg_r, _) =
                        ui.allocate_exact_size(egui::vec2(16.0, 4.0), egui::Sense::hover());
                    if ui.is_rect_visible(seg_r) {
                        let col = match idx.cmp(&step_idx) {
                            std::cmp::Ordering::Less => palette.accent_solid,
                            std::cmp::Ordering::Equal => palette.accent,
                            std::cmp::Ordering::Greater => palette.border_subtle,
                        };
                        ui.painter().rect_filled(seg_r, 2.0, col);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            secondary_button(palette, t(locale, "İptal", "Cancel"))
                                .min_size(egui::vec2(78.0, 28.0)),
                        )
                        .clicked()
                    {
                        cancel = true;
                    }
                });
            });

            cancel
        },
    );

    clicked_cancel || escape
}

/// Renders the compact interactive Username / Password authentication modal (P4.1.3).
#[allow(clippy::too_many_lines)]
pub fn render_auth_dialog(
    ctx: &egui::Context,
    state: &mut AuthDialogState,
    locale: Locale,
    palette: &AppPalette,
) -> AuthDialogAction {
    let (mut action, escape) = show_compact_modal(
        ctx,
        "auth_dialog_modal",
        384.0,
        egui::Stroke::new(1.0_f32, palette.card_stroke),
        palette,
        |ui| {
            let mut act = AuthDialogAction::None;

            // Header with Lock vector badge + title + target subtitle
            ui.horizontal(|ui| {
                paint_modal_badge(
                    ui,
                    palette.accent_soft,
                    palette.accent,
                    ModalBadgeKind::Lock,
                );
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        egui::RichText::new(t(locale, "Kimlik Doğrulama", "Authentication"))
                            .size(14.5)
                            .strong()
                            .color(palette.text_primary),
                    );
                    ui.label(
                        egui::RichText::new(&state.target)
                            .size(12.0)
                            .monospace()
                            .color(palette.text_secondary),
                    );
                });
            });

            if let Some(hint) = &state.hint {
                ui.add_space(10.0);
                egui::Frame::NONE
                    .fill(palette.warning_soft)
                    .stroke(egui::Stroke::new(1.0_f32, palette.warning))
                    .corner_radius(egui::CornerRadius::same(4))
                    .inner_margin(egui::Margin::symmetric(10, 7))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(egui::RichText::new(hint).size(12.5).color(palette.warning));
                    });
            }

            ui.add_space(12.0);
            paint_hairline(ui, palette.border_subtle);
            ui.add_space(12.0);

            ui.label(
                egui::RichText::new(t(
                    locale,
                    "Kullanıcı Adı (opsiyonel)",
                    "Username (optional)",
                ))
                .size(12.0)
                .color(palette.text_secondary),
            );
            ui.add_space(4.0);
            let user_resp = ui.add_sized(
                [ui.available_width(), 32.0],
                egui::TextEdit::singleline(&mut state.username)
                    .vertical_align(egui::Align::Center)
                    .margin(egui::Margin::symmetric(10, 5))
                    .hint_text(t(
                        locale,
                        "Yalnızca parola gerekiyorsa boş bırakın",
                        "Leave blank for password-only servers",
                    )),
            );
            ui.add_space(10.0);

            ui.label(
                egui::RichText::new(t(locale, "Parola", "Password"))
                    .size(12.0)
                    .color(palette.text_secondary),
            );
            ui.add_space(4.0);
            let pw_resp = ui
                .horizontal(|ui| {
                    let input_w = (ui.available_width() - 78.0).max(180.0);
                    let resp = ui.add_sized(
                        [input_w, 32.0],
                        egui::TextEdit::singleline(&mut state.password)
                            .password(!state.show_password)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(10, 5)),
                    );
                    let lbl = if state.show_password {
                        t(locale, "Gizle", "Hide")
                    } else {
                        t(locale, "Göster", "Show")
                    };
                    if ui
                        .add(secondary_button(palette, lbl).min_size(egui::vec2(70.0, 32.0)))
                        .clicked()
                    {
                        state.show_password = !state.show_password;
                    }
                    resp
                })
                .inner;

            ui.add_space(9.0);
            ui.checkbox(
                &mut state.remember_password,
                egui::RichText::new(t(
                    locale,
                    "Parolayı OS Keyring'de güvenli sakla",
                    "Remember password securely in OS Keyring",
                ))
                .size(12.5)
                .color(palette.text_secondary),
            );

            ui.add_space(12.0);
            paint_hairline(ui, palette.border_subtle);
            ui.add_space(10.0);

            let enter = (user_resp.lost_focus() || pw_resp.lost_focus())
                && ui.input(|i| i.key_pressed(egui::Key::Enter));

            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            primary_button(palette, t(locale, "Bağlan", "Connect"))
                                .min_size(egui::vec2(96.0, 30.0)),
                        )
                        .clicked()
                        || enter
                    {
                        act = AuthDialogAction::Submit;
                    }
                    if ui
                        .add(
                            secondary_button(palette, t(locale, "İptal", "Cancel"))
                                .min_size(egui::vec2(78.0, 30.0)),
                        )
                        .clicked()
                    {
                        act = AuthDialogAction::Cancel;
                    }
                });
            });

            act
        },
    );

    if action == AuthDialogAction::None && escape {
        action = AuthDialogAction::Cancel;
    }
    action
}

/// Renders the compact localized `SecVerifier` Host Signature / MITM / Unencrypted
/// confirmation modal (P4.1.3).
#[allow(clippy::too_many_lines)]
pub fn render_security_prompt_modal(
    ctx: &egui::Context,
    prompt: &VerificationPrompt,
    locale: Locale,
    palette: &AppPalette,
) -> Option<TrustDecision> {
    let border_stroke = match prompt {
        VerificationPrompt::FirstUse { .. } => egui::Stroke::new(1.0_f32, palette.card_stroke),
        VerificationPrompt::IdentityChanged { .. } => egui::Stroke::new(1.5_f32, palette.danger),
        VerificationPrompt::UnencryptedConnection { .. } => {
            egui::Stroke::new(1.0_f32, palette.warning)
        }
    };

    let (mut decision, escape) = show_compact_modal(
        ctx,
        "security_prompt_modal",
        452.0,
        border_stroke,
        palette,
        |ui| match prompt {
            VerificationPrompt::FirstUse {
                host,
                kind,
                fingerprint,
            } => render_first_use_body(ui, ctx, host, *kind, fingerprint, locale, palette),
            VerificationPrompt::IdentityChanged {
                host,
                kind,
                expected_hex,
                observed,
            } => render_identity_changed_body(
                ui,
                ctx,
                host,
                *kind,
                expected_hex,
                observed,
                locale,
                palette,
            ),
            VerificationPrompt::UnencryptedConnection {
                host,
                security_type,
            } => render_unencrypted_body(ui, host, *security_type, locale, palette),
        },
    );

    if decision.is_none() && escape {
        decision = Some(TrustDecision::Reject);
    }
    decision
}

fn render_first_use_body(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    host: &str,
    kind: HostIdentityKind,
    fingerprint: &rfb_crypto::HostFingerprint,
    locale: Locale,
    palette: &AppPalette,
) -> Option<TrustDecision> {
    let mut decision = None;

    ui.horizontal(|ui| {
        paint_modal_badge(
            ui,
            palette.accent_soft,
            palette.accent,
            ModalBadgeKind::ShieldCheck,
        );
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(
                egui::RichText::new(t(
                    locale,
                    "Sunucu İmzasını Doğrula",
                    "Verify Server Signature",
                ))
                .size(14.5)
                .strong()
                .color(palette.text_primary),
            );
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(
                    egui::RichText::new(host)
                        .size(12.0)
                        .monospace()
                        .color(palette.text_secondary),
                );
                badge_pill(
                    ui,
                    palette.accent_soft,
                    palette.accent_soft_text,
                    short_identity_kind(kind),
                );
            });
        });
    });

    ui.add_space(10.0);
    ui.label(
        egui::RichText::new(t(
            locale,
            "Bu sunucuya ilk kez bağlanıyorsunuz. Devam etmeden önce imzayı kontrol edin.",
            "First encrypted connection to this server. Verify its signature before continuing.",
        ))
        .size(12.5)
        .color(palette.text_secondary),
    );

    ui.add_space(10.0);
    render_signature_card(
        ui,
        ctx,
        "first_use",
        locale,
        palette,
        Some(&fingerprint.words),
        &fingerprint.sha256_hex,
        None,
        palette.accent_soft,
        palette.accent_soft_text,
    );

    ui.add_space(12.0);
    paint_hairline(ui, palette.border_subtle);
    ui.add_space(10.0);

    ui.horizontal(|ui| {
        if ui
            .add(
                secondary_button(palette, t(locale, "İptal", "Cancel"))
                    .min_size(egui::vec2(72.0, 30.0)),
            )
            .clicked()
        {
            decision = Some(TrustDecision::Reject);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(
                    primary_button(palette, t(locale, "Güven ve Kaydet", "Trust & Save"))
                        .min_size(egui::vec2(124.0, 30.0)),
                )
                .clicked()
            {
                decision = Some(TrustDecision::AcceptAndTrust);
            }
            if ui
                .add(
                    secondary_button(palette, t(locale, "Tek Sefer", "Once"))
                        .min_size(egui::vec2(82.0, 30.0)),
                )
                .clicked()
            {
                decision = Some(TrustDecision::AcceptOnce);
            }
        });
    });

    decision
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn render_identity_changed_body(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    host: &str,
    kind: HostIdentityKind,
    expected_hex: &str,
    observed: &rfb_crypto::HostFingerprint,
    locale: Locale,
    palette: &AppPalette,
) -> Option<TrustDecision> {
    let mut decision = None;

    ui.horizontal(|ui| {
        paint_modal_badge(
            ui,
            palette.danger_soft,
            palette.danger,
            ModalBadgeKind::ShieldAlert,
        );
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(
                egui::RichText::new(t(
                    locale,
                    "Sunucu İmzası Değişti!",
                    "Server Signature Changed!",
                ))
                .size(14.5)
                .strong()
                .color(palette.danger),
            );
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(
                    egui::RichText::new(host)
                        .size(12.0)
                        .monospace()
                        .color(palette.text_secondary),
                );
                badge_pill(
                    ui,
                    palette.danger_soft,
                    palette.danger,
                    short_identity_kind(kind),
                );
            });
        });
    });

    ui.add_space(10.0);
    egui::Frame::NONE
        .fill(palette.danger_soft)
        .stroke(egui::Stroke::new(1.0_f32, palette.danger))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(t(
                    locale,
                    "Sunucunun kriptografik anahtarı önceden kaydedilenden farklı. Bu bir MITM saldırısı veya sunucu anahtar yenilemesi olabilir.",
                    "The server's cryptographic key differs from the trusted key. This may indicate a MITM attack or server key rotation.",
                ))
                .size(12.5)
                .color(palette.danger),
            );
        });

    ui.add_space(10.0);
    render_signature_card(
        ui,
        ctx,
        "mitm_observed",
        locale,
        palette,
        Some(&observed.words),
        &observed.sha256_hex,
        Some(t(
            locale,
            "YENİ GÖZLENEN İMZA (6 KELİME)",
            "NEW OBSERVED SIGNATURE (6 WORDS)",
        )),
        palette.warning_soft,
        palette.warning,
    );

    ui.add_space(8.0);
    egui::Frame::NONE
        .fill(palette.sidebar_bg)
        .stroke(egui::Stroke::new(1.0_f32, palette.border_subtle))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(t(
                    locale,
                    "KAYITLI İMZA (ÖNCEKİ SHA-256)",
                    "TRUSTED SIGNATURE (PREVIOUS SHA-256)",
                ))
                .size(10.5)
                .strong()
                .color(palette.text_muted),
            );
            ui.add_space(3.0);
            ui.label(
                egui::RichText::new(format_sha256_lines(expected_hex))
                    .monospace()
                    .size(11.0)
                    .color(palette.text_muted),
            );
        });

    ui.add_space(12.0);
    paint_hairline(ui, palette.border_subtle);
    ui.add_space(10.0);

    ui.horizontal(|ui| {
        if ui
            .add(
                danger_button(palette, t(locale, "Anahtarı Güncelle", "Update Key"))
                    .min_size(egui::vec2(126.0, 30.0)),
            )
            .clicked()
        {
            decision = Some(TrustDecision::AcceptAndTrust);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(
                    primary_button(
                        palette,
                        t(locale, "Reddet (Önerilen)", "Reject (Recommended)"),
                    )
                    .min_size(egui::vec2(146.0, 30.0)),
                )
                .clicked()
            {
                decision = Some(TrustDecision::Reject);
            }
        });
    });

    decision
}

fn render_unencrypted_body(
    ui: &mut egui::Ui,
    host: &str,
    security_type: rfb_core::SecurityTypeId,
    locale: Locale,
    palette: &AppPalette,
) -> Option<TrustDecision> {
    let mut decision = None;

    ui.horizontal(|ui| {
        paint_modal_badge(
            ui,
            palette.warning_soft,
            palette.warning,
            ModalBadgeKind::WarningTriangle,
        );
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(
                egui::RichText::new(t(locale, "Şifresiz Bağlantı", "Unencrypted Connection"))
                    .size(14.5)
                    .strong()
                    .color(palette.warning),
            );
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(
                    egui::RichText::new(host)
                        .size(12.0)
                        .monospace()
                        .color(palette.text_secondary),
                );
                badge_pill(
                    ui,
                    palette.warning_soft,
                    palette.warning,
                    &format!("{security_type:?}"),
                );
            });
        });
    });

    ui.add_space(10.0);
    egui::Frame::NONE
        .fill(palette.warning_soft)
        .stroke(egui::Stroke::new(1.0_f32, palette.warning))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(t(
                    locale,
                    "Bu sunucu şifreleme desteklemiyor. Ekran görüntüsü ve klavye girdileri ağda açık metin olarak iletilecektir.",
                    "This server does not support encryption. Screen imagery and keystrokes will be sent unencrypted over the network.",
                ))
                .size(12.5)
                .color(palette.warning),
            );
        });

    ui.add_space(12.0);
    paint_hairline(ui, palette.border_subtle);
    ui.add_space(10.0);

    ui.horizontal(|ui| {
        if ui
            .add(
                secondary_button(palette, t(locale, "Tek Sefer", "Once"))
                    .min_size(egui::vec2(76.0, 30.0)),
            )
            .clicked()
        {
            decision = Some(TrustDecision::AcceptOnce);
        }
        if ui
            .add(
                secondary_button(palette, t(locale, "Hatırla", "Remember"))
                    .min_size(egui::vec2(76.0, 30.0)),
            )
            .clicked()
        {
            decision = Some(TrustDecision::AcceptAndTrust);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(
                    primary_button(
                        palette,
                        t(locale, "İptal (Önerilen)", "Cancel (Recommended)"),
                    )
                    .min_size(egui::vec2(138.0, 30.0)),
                )
                .clicked()
            {
                decision = Some(TrustDecision::Reject);
            }
        });
    });

    decision
}

#[cfg(test)]
mod tests {
    use super::format_sha256_lines;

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
}
