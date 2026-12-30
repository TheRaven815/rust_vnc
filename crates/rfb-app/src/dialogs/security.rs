//! Questions about the identity of a server and about connections without encryption.

use rfb_crypto::{HostFingerprint, HostIdentityKind, TrustDecision, VerificationPrompt};

use super::{modal_buttons, modal_text, modal_title, show_modal};
use crate::i18n::{Locale, t};
use crate::theme::{
    AppPalette, Icon, Notice, caption, danger_button, ghost_button, icon_button, notice,
    primary_button, secondary_button,
};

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

pub(super) struct IdentityChange<'a> {
    pub(super) title: &'a str,
    pub(super) host: &'a str,
    pub(super) text: &'a str,
    pub(super) known: (HostIdentityKind, &'a str),
    pub(super) observed: (HostIdentityKind, &'a HostFingerprint),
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
