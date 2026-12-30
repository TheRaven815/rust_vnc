//! Annotation bar and the windows for session details and chat.

use rfb_client::SessionInput;
use rfb_core::{TextChatPayload, led_state};

use super::SessionUiActions;
use super::toolbar::floating_frame;
use crate::annotation::AnnotationTool;
use crate::dialogs::render_signature;
use crate::i18n::{Locale, t};
use crate::session_state::{ChatMessage, SessionTab, current_hms_string};
use crate::theme::{
    AppPalette, Icon, caption, check, ghost_button, hint, icon_button, primary_button, strong,
    text_field, toggle_button,
};

pub(super) fn render_annotation_bar(
    ctx: &egui::Context,
    session: &mut SessionTab,
    locale: Locale,
    palette: &AppPalette,
) {
    egui::Area::new(egui::Id::unique(("annot_bar", session.id)))
        .anchor(egui::Align2::CENTER_BOTTOM, egui::vec2(0.0, -20.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            floating_frame(ui, palette).show(ui, |ui| {
                ui.set_max_width((ctx.content_rect().width() - 38.0).max(1.0));
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    for (tool, label) in [
                        (AnnotationTool::Pen, t(locale, "Kalem", "Pen")),
                        (
                            AnnotationTool::Highlighter,
                            t(locale, "Fosforlu", "Highlighter"),
                        ),
                        (AnnotationTool::Arrow, t(locale, "Ok", "Arrow")),
                        (AnnotationTool::Laser, t(locale, "Lazer", "Laser")),
                    ] {
                        let selected = session.annotation.tool == tool;
                        if ui.add(toggle_button(palette, selected, label)).clicked() {
                            session.annotation.tool = tool;
                        }
                    }
                    ui.add_space(8.0);
                    for (color, name) in [
                        (
                            egui::Color32::from_rgb(239, 68, 68),
                            t(locale, "Kırmızı", "Red"),
                        ),
                        (
                            egui::Color32::from_rgb(245, 194, 36),
                            t(locale, "Sarı", "Yellow"),
                        ),
                        (
                            egui::Color32::from_rgb(34, 197, 94),
                            t(locale, "Yeşil", "Green"),
                        ),
                        (
                            egui::Color32::from_rgb(59, 130, 246),
                            t(locale, "Mavi", "Blue"),
                        ),
                    ] {
                        let selected = session.annotation.color == color;
                        if color_button(ui, palette, color, selected, name).clicked() {
                            session.annotation.color = color;
                        }
                    }
                    ui.add_space(8.0);
                    let label = t(locale, "Geri al", "Undo");
                    if ui.add(ghost_button(palette, label)).clicked() {
                        session.annotation.undo();
                    }
                    let label = t(locale, "Temizle", "Clear");
                    if ui.add(ghost_button(palette, label)).clicked() {
                        session.annotation.clear();
                    }
                    let label = t(locale, "Çizimi bitir", "Finish drawing");
                    if icon_button(ui, palette, Icon::Close, false, label).clicked() {
                        session.annotation.tool = AnnotationTool::Off;
                    }
                });
            });
        });
}

fn color_button(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    color: egui::Color32,
    selected: bool,
    name: &str,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24.0, 28.0), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::RadioButton, ui.is_enabled(), selected, name)
    });
    ui.painter().circle_filled(rect.center(), 6.5, color);
    if selected || response.has_focus() {
        ui.painter().circle_stroke(
            rect.center(),
            9.5,
            egui::Stroke::new(1.5, palette.text_primary),
        );
    }
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(name)
}

/// Movable window over the remote screen. `viewport` keeps it clear of the tabs and toolbar.
pub(super) struct ToolWindow<'a> {
    pub(super) id: egui::Id,
    pub(super) title: &'a str,
    pub(super) viewport: egui::Rect,
    pub(super) size: egui::Vec2,
    pub(super) min_size: egui::Vec2,
    pub(super) resizable: bool,
}

impl ToolWindow<'_> {
    pub(super) fn show(
        self,
        ctx: &egui::Context,
        open: &mut bool,
        locale: Locale,
        palette: &AppPalette,
        content: impl FnOnce(&mut egui::Ui),
    ) {
        let room = (self.viewport.size() - egui::vec2(36.0, 36.0)).max(egui::vec2(1.0, 1.0));
        let size = self.size.min(room);
        let left = (self.viewport.right() - size.x - 48.0).max(self.viewport.left() + 6.0);
        egui::Window::new(self.title)
            .id(self.id)
            .title_bar(false)
            .collapsible(false)
            .fade_in(false)
            .resizable(self.resizable)
            .default_pos([left, self.viewport.top() + 12.0])
            .default_size(size)
            .min_size(self.min_size.min(room))
            .max_size(room)
            .constrain_to(self.viewport)
            .frame(
                egui::Frame::window(&ctx.global_style()).inner_margin(egui::Margin {
                    left: 14,
                    right: 14,
                    top: 6,
                    bottom: 14,
                }),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(strong(self.title));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let label = t(locale, "Kapat", "Close");
                        if icon_button(ui, palette, Icon::Close, false, label).clicked() {
                            *open = false;
                        }
                    });
                });
                let line = ui.min_rect().expand2(egui::vec2(14.0, 0.0));
                ui.painter().hline(
                    line.x_range(),
                    ui.min_rect().bottom() + 4.0,
                    egui::Stroke::new(1.0, palette.border_subtle),
                );
                ui.add_space(8.0);
                content(ui);
            });
    }
}

pub(super) fn render_session_info_window(
    ctx: &egui::Context,
    session: &mut SessionTab,
    viewport: egui::Rect,
    locale: Locale,
    palette: &AppPalette,
) {
    let mut open = session.info_panel_open;
    let window = ToolWindow {
        id: egui::Id::unique(("session_info_win", session.id)),
        title: t(locale, "Oturum bilgisi", "Session information"),
        viewport,
        size: egui::vec2(400.0, 520.0),
        min_size: egui::vec2(240.0, 120.0),
        resizable: false,
    };
    window.show(ctx, &mut open, locale, palette, |ui| {
        egui::ScrollArea::vertical()
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (label, value) in session_details(session, locale) {
                    ui.horizontal_top(|ui| {
                        ui.allocate_ui_with_layout(
                            egui::vec2(118.0, 18.0),
                            egui::Layout::left_to_right(egui::Align::Min),
                            |ui| {
                                ui.set_width(118.0);
                                ui.label(caption(palette, label));
                            },
                        );
                        let value = caption(palette, value).color(palette.text_primary);
                        ui.add(egui::Label::new(value).wrap());
                    });
                }
                if let Some(fingerprint) = &session.info.host_fingerprint {
                    ui.add_space(6.0);
                    render_signature(
                        ui,
                        t(locale, "Sunucu imzası", "Server signature"),
                        Some(&fingerprint.words),
                        &fingerprint.sha256_hex,
                        locale,
                        palette,
                    );
                }
                if let Some(note) = &session.status_note {
                    ui.add_space(4.0);
                    hint(ui, palette, note);
                }
            });
    });
    session.info_panel_open = open;
}

fn session_details(session: &SessionTab, locale: Locale) -> Vec<(&'static str, String)> {
    let mut rows = vec![
        (t(locale, "Adres", "Address"), session.target.clone()),
        (
            t(locale, "Güvenlik", "Security"),
            session.info.security_detail.clone(),
        ),
        (
            t(locale, "Protokol", "Protocol"),
            session.info.version.to_string(),
        ),
        (
            t(locale, "Çözünürlük", "Resolution"),
            match session.screens.len() {
                0 | 1 => format!("{} × {}", session.info.width, session.info.height),
                screens => format!(
                    "{} × {} · {screens} {}",
                    session.info.width,
                    session.info.height,
                    t(locale, "monitör", "monitors")
                ),
            },
        ),
    ];
    if let Some(stats) = &session.stats {
        rows.extend([
            (
                t(locale, "Kodlama", "Encoding"),
                stats
                    .last_encoding
                    .map_or_else(|| "—".to_owned(), |encoding| format!("{encoding:?}")),
            ),
            (
                t(locale, "Kare hızı", "Frame rate"),
                format!("{:.1} fps", f32::from(stats.fps_tenths) / 10.0),
            ),
            (
                t(locale, "Veri hızı", "Data rate"),
                format!("{} kbit/s", stats.bandwidth_kbps),
            ),
            (
                t(locale, "Gecikme", "Latency"),
                stats
                    .rtt_ms
                    .map_or_else(|| "—".to_owned(), |ms| format!("{ms} ms")),
            ),
        ]);
        let extensions: Vec<&str> = [
            (stats.continuous_updates, "ContinuousUpdates"),
            (stats.extended_desktop_size, "ExtendedDesktopSize"),
            (stats.extended_clipboard, "ExtendedClipboard"),
            (stats.qemu_extended_keys, "QEMU keys"),
            (stats.xvp_supported, "XVP"),
            (stats.audio_active, "Audio"),
            (stats.file_transfer_supported, "File transfer"),
        ]
        .into_iter()
        .filter_map(|(active, name)| active.then_some(name))
        .collect();
        if !extensions.is_empty() {
            rows.push((t(locale, "Uzantılar", "Extensions"), extensions.join(", ")));
        }
    }
    let locks: Vec<&str> = [
        (led_state::CAPS_LOCK, "Caps Lock"),
        (led_state::NUM_LOCK, "Num Lock"),
        (led_state::SCROLL_LOCK, "Scroll Lock"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (session.led_state & bit != 0).then_some(name))
    .collect();
    if !locks.is_empty() {
        rows.push((t(locale, "Açık kilitler", "Active locks"), locks.join(", ")));
    }
    rows
}

pub(super) fn render_chat_window(
    ctx: &egui::Context,
    session: &mut SessionTab,
    viewport: egui::Rect,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    let mut open = session.chat_open;
    let window = ToolWindow {
        id: egui::Id::unique(("session_chat_win", session.id)),
        title: t(locale, "Sohbet", "Chat"),
        viewport,
        size: egui::vec2(340.0, 380.0),
        min_size: egui::vec2(280.0, 220.0),
        resizable: true,
    };
    window.show(ctx, &mut open, locale, palette, |ui| {
        egui::ScrollArea::vertical()
            .max_height((ui.available_height() - 76.0).max(60.0))
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                if session.chat_messages.is_empty() {
                    hint(
                        ui,
                        palette,
                        t(locale, "Henüz mesaj yok.", "No messages yet."),
                    );
                }
                for message in &session.chat_messages {
                    ui.scope(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.horizontal(|ui| {
                            ui.spacing_mut().interact_size.y = 18.0;
                            ui.label(strong(if message.from_local {
                                t(locale, "Siz", "You")
                            } else {
                                t(locale, "Uzak", "Remote")
                            }));
                            ui.label(caption(palette, &message.timestamp));
                        });
                        ui.add(egui::Label::new(&message.text).wrap());
                    });
                    ui.add_space(6.0);
                }
            });
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let send = ui.add(primary_button(palette, t(locale, "Gönder", "Send")));
                let width = ui.available_width();
                let field = text_field(
                    ui,
                    width,
                    egui::TextEdit::singleline(&mut session.chat_draft).hint_text(t(
                        locale,
                        "Mesaj yazın",
                        "Type a message",
                    )),
                );
                let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (send.clicked() || enter) && !session.chat_draft.trim().is_empty() {
                    let text = session.chat_draft.trim().to_owned();
                    session.chat_draft.clear();
                    field.request_focus();
                    session.chat_messages.push(ChatMessage {
                        from_local: true,
                        text: text.clone(),
                        timestamp: current_hms_string(),
                    });
                    actions
                        .extra_inputs
                        .push(SessionInput::SendChat(TextChatPayload::Text(text)));
                }
            });
        });
        let label = t(
            locale,
            "Yeni mesaj gelince aç",
            "Open when a message arrives",
        );
        check(ui, palette, &mut session.auto_launch_chat, label);
    });
    session.chat_open = open;
}
