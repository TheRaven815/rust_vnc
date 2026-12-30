//! Toolbar of a session, docked or floating.

use super::menus::{render_input_menu, render_tools_menu, render_view_menu, stop_recording};
use super::{SessionUiActions, connection_state};
use crate::i18n::{Locale, t};
use crate::recorder::ScreenRecorder;
use crate::session_state::SessionTab;
use crate::theme::{
    AppPalette, Icon, danger_button, ghost_button, icon_button, menu_button, paint_icon_sized,
    paint_status_dot, strong,
};
use crate::updater::format_bytes;

pub(super) fn render_docked_toolbar(
    root_ui: &mut egui::Ui,
    session: &mut SessionTab,
    is_detached: bool,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    egui::Panel::top(format!("docked_tb_{}", session.id))
        .show_separator_line(false)
        .frame(
            egui::Frame::NONE
                .fill(palette.canvas_bg)
                .inner_margin(egui::Margin::symmetric(6, 4)),
        )
        .show(root_ui, |ui| {
            let edge = ui.max_rect().expand2(egui::vec2(6.0, 4.0));
            ui.painter().hline(
                edge.x_range(),
                edge.bottom() - 0.5,
                egui::Stroke::new(1.0, palette.border_subtle),
            );
            render_toolbar_row(ui, session, is_detached, false, locale, palette, actions);
        });
}

pub(super) fn render_floating_toolbar(
    ctx: &egui::Context,
    session: &mut SessionTab,
    is_detached: bool,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    let area = egui::Area::new(egui::Id::unique(("floating_tb", session.id)))
        .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 6.0))
        .order(egui::Order::Foreground)
        .show(ctx, |ui| {
            floating_frame(ui, palette).show(ui, |ui| {
                render_toolbar_row(ui, session, is_detached, true, locale, palette, actions);
            });
        });
    if area.response.hovered() {
        session.reveal_toolbar();
    }
}

pub(super) fn floating_frame(ui: &egui::Ui, palette: &AppPalette) -> egui::Frame {
    egui::Frame::NONE
        .fill(palette.card_bg)
        .stroke(egui::Stroke::new(1.0, palette.card_stroke))
        .corner_radius(8)
        .shadow(ui.visuals().popup_shadow)
        .inner_margin(egui::Margin::symmetric(8, 5))
}

fn render_toolbar_row(
    ui: &mut egui::Ui,
    session: &mut SessionTab,
    is_detached: bool,
    is_floating: bool,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    let compact = ui.available_width() < 600.0;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        if is_floating {
            let (icon, color, status) = connection_state(session, locale, palette);
            let (rect, state) =
                ui.allocate_exact_size(egui::vec2(24.0, 26.0), egui::Sense::hover());
            paint_icon_sized(ui.painter(), rect.center(), icon, color, 14.0);
            state.on_hover_text(format!("{status} · {}", session.info.security_detail));
            ui.scope(|ui| {
                ui.set_max_width(160.0);
                ui.add(egui::Label::new(strong(session.display_title())).truncate());
            });
            ui.add_space(6.0);
        }
        menu_button(ui, palette, t(locale, "Görünüm", "View"), |ui| {
            render_view_menu(ui, session, locale, palette, actions);
        });
        menu_button(ui, palette, t(locale, "Klavye", "Keyboard"), |ui| {
            render_input_menu(ui, session, locale, palette, actions);
        });
        let tools = menu_button(ui, palette, t(locale, "Araçlar", "Tools"), |ui| {
            render_tools_menu(ui, session, is_detached, locale, palette, actions);
        });
        if session.chat_unread > 0 {
            let dot = tools.rect.right_top() + egui::vec2(-6.0, 6.0);
            ui.painter().circle_filled(dot, 3.5, palette.accent);
        }

        let mut trailing: Vec<ToolbarEnd> = vec![ToolbarEnd::Fullscreen, ToolbarEnd::Info];
        if session.recorder.is_some() {
            trailing.push(ToolbarEnd::Recording);
        }
        if session.bell_flash_active() {
            trailing.push(ToolbarEnd::Bell);
        }
        let mut show = |ui: &mut egui::Ui, item: ToolbarEnd| {
            render_trailing_item(
                ui,
                session,
                item,
                is_floating,
                compact,
                locale,
                palette,
                actions,
            );
        };
        if is_floating {
            for item in trailing {
                show(ui, item);
            }
            show(ui, ToolbarEnd::Collapse);
            show(ui, ToolbarEnd::Disconnect);
        } else {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                show(ui, ToolbarEnd::Collapse);
                show(ui, ToolbarEnd::Disconnect);
                for item in trailing {
                    show(ui, item);
                }
            });
        }
    });
}

/// Controls at the right end of the toolbar.
#[derive(Clone, Copy)]
pub(super) enum ToolbarEnd {
    Fullscreen,
    Info,
    Recording,
    Bell,
    Disconnect,
    Collapse,
}

#[allow(clippy::too_many_arguments)]
fn render_trailing_item(
    ui: &mut egui::Ui,
    session: &mut SessionTab,
    item: ToolbarEnd,
    is_floating: bool,
    compact: bool,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    match item {
        ToolbarEnd::Fullscreen => {
            let label = t(locale, "Tam ekran (F11)", "Full screen (F11)");
            let active = session.fullscreen;
            if icon_button(ui, palette, Icon::Fullscreen, active, label).clicked() {
                actions.toggle_fullscreen = true;
            }
        }
        ToolbarEnd::Info => {
            let label = t(locale, "Oturum bilgisi", "Session information");
            let active = session.info_panel_open;
            if icon_button(ui, palette, Icon::Info, active, label).clicked() {
                session.info_panel_open = !session.info_panel_open;
            }
        }
        ToolbarEnd::Recording => {
            let Some(stats) = session.recorder.as_ref().map(ScreenRecorder::stats) else {
                return;
            };
            let seconds = stats.elapsed.as_secs();
            let details = format!(
                "{} {} · {}",
                stats.frames_written,
                t(locale, "kare", "frames"),
                format_bytes(stats.bytes_written)
            );
            let label = format!(
                "{} {}:{:02}",
                t(locale, "Kaydı durdur", "Stop recording"),
                seconds / 60,
                seconds % 60
            );
            if ui
                .add(danger_button(palette, label).min_size(egui::vec2(0.0, 26.0)))
                .on_hover_text(details)
                .clicked()
            {
                stop_recording(session, locale);
            }
        }
        ToolbarEnd::Bell => paint_status_dot(
            ui,
            palette.warning,
            t(locale, "Uzak oturum zili", "Remote session bell"),
        ),
        ToolbarEnd::Disconnect => {
            let label = if session.closed_reason.is_some() {
                t(locale, "Oturumu kapat", "Close session")
            } else {
                t(locale, "Bağlantıyı kes", "Disconnect")
            };
            let clicked = if compact || is_floating {
                icon_button(ui, palette, Icon::Close, false, label).clicked()
            } else {
                ui.add(ghost_button(palette, label).min_size(egui::vec2(0.0, 26.0)))
                    .clicked()
            };
            if clicked {
                actions.disconnect = true;
            }
        }
        ToolbarEnd::Collapse => {
            let (icon, label) = if is_floating {
                (
                    Icon::Pin,
                    t(locale, "Araç çubuğunu sabitle", "Keep toolbar visible"),
                )
            } else {
                (
                    Icon::ChevronUp,
                    t(locale, "Araç çubuğunu gizle", "Hide toolbar"),
                )
            };
            let active = is_floating && session.toolbar_pinned;
            if icon_button(ui, palette, icon, active, label).clicked() {
                session.toolbar_pinned = !session.toolbar_pinned;
            }
        }
    }
}
