//! Title bar drawn by the application, with the session tabs and window buttons in one line.
//!
//! macOS keeps its native title bar; there the strip only appears to hold the session tabs.

use super::{MainTab, SessionTab, WindowRole};
use crate::i18n::{Locale, t};
use crate::theme::{AppPalette, Icon, paint_icon_sized};
use winit::window::{ResizeDirection, Window};

/// Whether the application draws the title bar and window edges itself.
pub(super) const CUSTOM_FRAME: bool = !cfg!(target_os = "macos");
/// Height of the title bar.
pub(super) const TITLE_BAR_HEIGHT: f32 = 36.0;
const BUTTON_WIDTH: f32 = 46.0;
const BUTTONS_WIDTH: f32 = BUTTON_WIDTH * 3.0;

/// What the user asked for with the title bar.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum FrameAction {
    Drag,
    Minimize,
    ToggleMaximize,
    Close,
    /// Open the window menu of the operating system at this position.
    SystemMenu(egui::Pos2),
}

/// Whether windows with this role have the application's own title bar. The monitor windows show
/// nothing but the remote picture, so they keep the native one.
pub(super) const fn has_custom_frame(role: WindowRole) -> bool {
    CUSTOM_FRAME && !matches!(role, WindowRole::MultiSurfaceMonitor { .. })
}

/// Edge or corner of the window under `pos`, for windows without a native border.
pub(super) fn resize_direction(pos: egui::Pos2, size: egui::Vec2) -> Option<ResizeDirection> {
    const EDGE: f32 = 5.0;
    const CORNER: f32 = 12.0;
    let near = |distance: f32, limit: f32| distance < limit;
    let (left, right) = (pos.x, size.x - pos.x);
    let (top, bottom) = (pos.y, size.y - pos.y);
    if ![left, right, top, bottom]
        .into_iter()
        .any(|distance| near(distance, EDGE))
    {
        return None;
    }
    let vertical = (near(top, CORNER), near(bottom, CORNER));
    let horizontal = (near(left, CORNER), near(right, CORNER));
    Some(match (vertical, horizontal) {
        ((true, _), (true, _)) => ResizeDirection::NorthWest,
        ((true, _), (_, true)) => ResizeDirection::NorthEast,
        ((_, true), (true, _)) => ResizeDirection::SouthWest,
        ((_, true), (_, true)) => ResizeDirection::SouthEast,
        ((true, _), _) => ResizeDirection::North,
        ((_, true), _) => ResizeDirection::South,
        (_, (true, _)) => ResizeDirection::West,
        _ => ResizeDirection::East,
    })
}

pub(super) const fn resize_cursor(direction: ResizeDirection) -> egui::CursorIcon {
    match direction {
        ResizeDirection::North | ResizeDirection::South => egui::CursorIcon::ResizeVertical,
        ResizeDirection::East | ResizeDirection::West => egui::CursorIcon::ResizeHorizontal,
        ResizeDirection::NorthEast | ResizeDirection::SouthWest => egui::CursorIcon::ResizeNeSw,
        ResizeDirection::NorthWest | ResizeDirection::SouthEast => egui::CursorIcon::ResizeNwSe,
    }
}

/// Carries out everything except closing, which depends on the role of the window.
pub(super) fn apply(window: &Window, action: FrameAction) {
    match action {
        FrameAction::Drag => {
            let _ = window.drag_window();
        }
        FrameAction::Minimize => window.set_minimized(true),
        FrameAction::ToggleMaximize => window.set_maximized(!window.is_maximized()),
        FrameAction::SystemMenu(pos) => {
            window.show_window_menu(winit::dpi::LogicalPosition::new(pos.x, pos.y));
        }
        FrameAction::Close => {}
    }
}

/// Draws the strip and lays `content` out from its left end.
fn strip(
    root_ui: &mut egui::Ui,
    palette: &AppPalette,
    app_icon: Option<&egui::TextureHandle>,
    content: impl FnOnce(&mut egui::Ui),
) -> Option<FrameAction> {
    let mut action = None;
    egui::Panel::top("title_bar")
        .exact_size(TITLE_BAR_HEIGHT)
        .show_separator_line(false)
        .frame(egui::Frame::NONE.fill(palette.sidebar_bg))
        .show(root_ui, |ui| {
            let strip = ui.max_rect();
            ui.painter().hline(
                strip.x_range(),
                strip.bottom() - 0.5,
                egui::Stroke::new(1.0, palette.border_subtle),
            );
            let mut room = strip;
            if CUSTOM_FRAME {
                let id = ui.scope_id().with("drag");
                let bar = ui.interact(strip, id, egui::Sense::click_and_drag());
                if bar.drag_started_by(egui::PointerButton::Primary) {
                    action = Some(FrameAction::Drag);
                } else if bar.double_clicked() {
                    action = Some(FrameAction::ToggleMaximize);
                } else if bar.secondary_clicked()
                    && let Some(pos) = bar.interact_pointer_pos()
                {
                    action = Some(FrameAction::SystemMenu(pos));
                }
                if let Some(icon) = app_icon {
                    let area = egui::Rect::from_center_size(
                        egui::pos2(strip.left() + 20.0, strip.center().y),
                        egui::Vec2::splat(16.0),
                    );
                    egui::Image::new((icon.id(), area.size())).paint_at(ui, area);
                }
                room.min.x += 40.0;
                room.max.x -= BUTTONS_WIDTH;
            }
            ui.scope_builder(
                egui::UiBuilder::new()
                    .max_rect(room)
                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    content(ui);
                },
            );
        });
    action
}

/// Title bar of a window that has no tabs.
pub(super) fn plain_title_bar(
    root_ui: &mut egui::Ui,
    palette: &AppPalette,
    app_icon: Option<&egui::TextureHandle>,
    title: &str,
) -> Option<FrameAction> {
    if !CUSTOM_FRAME {
        return None;
    }
    strip(root_ui, palette, app_icon, |ui| {
        let title = egui::RichText::new(title).color(palette.text_secondary);
        ui.add(egui::Label::new(title).selectable(false).truncate());
    })
}

/// Title bar of the main window. Returns the tab whose close button was clicked as well.
pub(super) fn main_title_bar(
    root_ui: &mut egui::Ui,
    sessions: &[SessionTab],
    active_tab: &mut MainTab,
    app_icon: Option<&egui::TextureHandle>,
    locale: Locale,
    palette: &AppPalette,
) -> (Option<u64>, Option<FrameAction>) {
    let fullscreen = sessions
        .iter()
        .any(|session| *active_tab == MainTab::Session(session.id) && session.fullscreen);
    let has_tabs = sessions
        .iter()
        .any(|session| session.detached_window.is_none());
    if fullscreen || (!has_tabs && !CUSTOM_FRAME) {
        return (None, None);
    }
    if !has_tabs {
        let name = rfb_core::branding::APP_DISPLAY_NAME;
        return (None, plain_title_bar(root_ui, palette, app_icon, name));
    }

    let mut close_tab = None;
    let action = strip(root_ui, palette, app_icon, |ui| {
        let selected = *active_tab == MainTab::AddressBook;
        let home = t(locale, "Cihazlar", "Devices");
        if window_tab(ui, palette, selected, home, None).0.clicked() {
            *active_tab = MainTab::AddressBook;
        }
        let selection_key = ui.make_persistent_id("visible_session_tab");
        let previous_tab = ui.ctx().data_mut(|data| {
            let previous = data.get_temp::<MainTab>(selection_key);
            data.insert_temp(selection_key, *active_tab);
            previous
        });
        egui::ScrollArea::horizontal()
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
            .show(ui, |ui| {
                for session in sessions.iter().filter(|s| s.detached_window.is_none()) {
                    let tab = MainTab::Session(session.id);
                    let selected = *active_tab == tab;
                    let title = if session.chat_unread > 0 {
                        format!("{} ({})", session.display_title(), session.chat_unread)
                    } else {
                        session.display_title().to_owned()
                    };
                    let session_part = SessionPart {
                        closed: session.closed_reason.is_some().then_some(t(
                            locale,
                            "Bağlantı kesildi",
                            "Disconnected",
                        )),
                        close_label: t(locale, "Oturumu kapat", "Close session"),
                    };
                    ui.push_id(session.id, |ui| {
                        let (label, close) =
                            window_tab(ui, palette, selected, &title, Some(session_part));
                        if label.clicked() {
                            *active_tab = tab;
                        }
                        if selected && previous_tab != Some(tab) {
                            label.scroll_to_me(None);
                        }
                        if close || label.middle_clicked() {
                            close_tab = Some(session.id);
                        }
                    });
                }
            });
    });
    (close_tab, action)
}

/// What only session tabs have.
struct SessionPart<'a> {
    /// Status text when the connection ended.
    closed: Option<&'a str>,
    close_label: &'a str,
}

/// One tab. Returns it and whether its close button was clicked.
fn window_tab(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    selected: bool,
    title: &str,
    session: Option<SessionPart<'_>>,
) -> (egui::Response, bool) {
    const PADDING: f32 = 12.0;
    const ICON: f32 = 22.0;
    let closed = session.as_ref().and_then(|part| part.closed);
    let galley = egui::WidgetText::from(title).into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        170.0,
        egui::TextStyle::Body,
    );
    let elided = galley.elided;
    let close_width = if session.is_some() { 24.0 } else { PADDING };
    let size = egui::vec2(
        PADDING + ICON + galley.size().x + close_width + if session.is_some() { 4.0 } else { 0.0 },
        TITLE_BAR_HEIGHT,
    );
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Tab, ui.is_enabled(), selected, title)
    });
    let hovered = ui.rect_contains_pointer(rect);
    let color = if selected || hovered {
        palette.text_primary
    } else {
        palette.text_secondary
    };
    let painter = ui.painter();
    if selected {
        painter.rect_filled(rect, 0.0, palette.canvas_bg);
        painter.hline(
            rect.x_range(),
            rect.top() + 0.5,
            egui::Stroke::new(1.0, palette.accent_solid),
        );
    } else if response.has_focus() {
        painter.rect_filled(rect.shrink2(egui::vec2(0.0, 1.0)), 0.0, palette.row_hover);
    }
    painter.vline(
        rect.right() - 0.5,
        rect.y_range(),
        egui::Stroke::new(1.0, palette.border_subtle),
    );
    let (icon, icon_color) = match (&session, closed) {
        (_, Some(_)) => (Icon::Disconnected, palette.danger),
        (Some(_), None) => (Icon::Monitor, color),
        (None, None) => (Icon::List, color),
    };
    let center = egui::pos2(rect.left() + PADDING + 7.0, rect.center().y);
    paint_icon_sized(painter, center, icon, icon_color, 14.0);
    let pos = egui::pos2(
        rect.left() + PADDING + ICON,
        rect.center().y - galley.size().y * 0.5,
    );
    painter.galley_with_override_text_color(pos, galley, color);

    let clicked = session.is_some_and(|part| {
        let area = egui::Rect::from_center_size(
            egui::pos2(rect.right() - 16.0, rect.center().y),
            egui::Vec2::splat(20.0),
        );
        let close = ui.interact(area, response.id.with("close"), egui::Sense::click());
        close.widget_info(|| {
            egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), part.close_label)
        });
        if close.hovered() || close.has_focus() {
            ui.painter().rect_filled(area, 4.0, palette.control_bg);
        }
        if selected || hovered || close.has_focus() {
            paint_icon_sized(ui.painter(), area.center(), Icon::Close, color, 14.0);
        }
        close.clicked()
    });
    let response = match closed {
        Some(status) => response.on_hover_text(format!("{title} · {status}")),
        None if elided => response.on_hover_text(title),
        None => response,
    };
    (response, clicked)
}

/// Minimize, maximize and close. Drawn above dialogs, so a window can always be closed.
pub(super) fn window_buttons(
    ctx: &egui::Context,
    palette: &AppPalette,
    maximized: bool,
    locale: Locale,
) -> Option<FrameAction> {
    let mut action = None;
    let screen = ctx.content_rect();
    let area = egui::Rect::from_min_size(
        egui::pos2(screen.right() - BUTTONS_WIDTH, screen.top()),
        egui::vec2(BUTTONS_WIDTH, TITLE_BAR_HEIGHT - 1.0),
    );
    egui::Area::new(egui::Id::unique("window_buttons"))
        .order(egui::Order::Tooltip)
        .fixed_pos(area.min)
        .constrain(false)
        .fade_in(false)
        .show(ctx, |ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            ui.horizontal(|ui| {
                for (button, label) in [
                    (
                        FrameAction::Minimize,
                        t(locale, "Simge durumuna küçült", "Minimize"),
                    ),
                    (
                        FrameAction::ToggleMaximize,
                        if maximized {
                            t(locale, "Önceki boyut", "Restore")
                        } else {
                            t(locale, "Ekranı kapla", "Maximize")
                        },
                    ),
                    (FrameAction::Close, t(locale, "Kapat", "Close")),
                ] {
                    let size = egui::vec2(BUTTON_WIDTH, area.height());
                    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
                    response
                        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label));
                    paint_window_button(ui.painter(), palette, rect, button, maximized, &response);
                    if response.clicked() {
                        action = Some(button);
                    }
                }
            });
        });
    if action.is_some() {
        return action;
    }
    // A dialog covers the title bar, but the window must stay movable.
    let modal_open = ctx.memory(|memory| memory.top_modal_layer().is_some());
    let pressed = ctx.input(|input| {
        input
            .pointer
            .interact_pos()
            .filter(|_| input.pointer.primary_pressed())
    });
    pressed
        .filter(|pos| modal_open && pos.y < area.bottom() && pos.x < area.left())
        .map(|_| FrameAction::Drag)
}

fn paint_window_button(
    painter: &egui::Painter,
    palette: &AppPalette,
    rect: egui::Rect,
    button: FrameAction,
    maximized: bool,
    response: &egui::Response,
) {
    let closes = button == FrameAction::Close;
    let hot = response.hovered() || response.has_focus();
    if hot {
        let fill = if closes {
            egui::Color32::from_rgb(196, 43, 28)
        } else {
            palette.row_selected
        };
        painter.rect_filled(rect, 0.0, fill);
    }
    let color = match (hot, closes) {
        (true, true) => egui::Color32::WHITE,
        (true, false) => palette.text_primary,
        (false, _) => palette.text_secondary,
    };
    // Half-pixel positions keep one-pixel lines sharp.
    let center = rect.center().floor() + egui::vec2(0.5, 0.5);
    let stroke = egui::Stroke::new(1.0, color);
    let square = |offset: egui::Vec2, size: f32| {
        egui::Rect::from_center_size(center + offset, egui::Vec2::splat(size))
    };
    match button {
        FrameAction::Minimize => {
            painter.hline(center.x - 5.0..=center.x + 5.0, center.y, stroke);
        }
        FrameAction::ToggleMaximize if maximized => {
            let front = square(egui::vec2(-1.0, 1.0), 8.0);
            painter.rect_stroke(front, 1.0, stroke, egui::StrokeKind::Middle);
            painter.line(
                [
                    [-3.0, -3.0],
                    [-3.0, -5.0],
                    [5.0, -5.0],
                    [5.0, 3.0],
                    [3.0, 3.0],
                ]
                .map(|[x, y]| center + egui::vec2(x, y))
                .to_vec(),
                stroke,
            );
        }
        FrameAction::ToggleMaximize => {
            let outline = square(egui::Vec2::ZERO, 10.0);
            painter.rect_stroke(outline, 1.0, stroke, egui::StrokeKind::Middle);
        }
        _ => {
            for end in [egui::vec2(5.0, 5.0), egui::vec2(5.0, -5.0)] {
                painter.line_segment([center - end, center + end], stroke);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_edges_and_corners_resize_in_their_direction() {
        let size = egui::vec2(800.0, 600.0);
        for (x, y, expected) in [
            (400.0, 300.0, None),
            (400.0, 20.0, None),
            (2.0, 300.0, Some(ResizeDirection::West)),
            (798.0, 300.0, Some(ResizeDirection::East)),
            (400.0, 1.0, Some(ResizeDirection::North)),
            (400.0, 599.0, Some(ResizeDirection::South)),
            (1.0, 8.0, Some(ResizeDirection::NorthWest)),
            (792.0, 1.0, Some(ResizeDirection::NorthEast)),
            (8.0, 599.0, Some(ResizeDirection::SouthWest)),
            (799.0, 592.0, Some(ResizeDirection::SouthEast)),
        ] {
            assert_eq!(
                resize_direction(egui::pos2(x, y), size),
                expected,
                "{x},{y}"
            );
        }
    }

    /// One frame per event, as in a real window: move, press, release and a frame to settle.
    #[test]
    fn title_bar_clicks_work_and_close_an_open_menu() {
        const MENU: egui::Pos2 = egui::pos2(20.0, 54.0);
        const HOME_TAB: egui::Pos2 = egui::pos2(90.0, 18.0);
        const SESSION_TAB: egui::Pos2 = egui::pos2(200.0, 18.0);
        const EMPTY: egui::Pos2 = egui::pos2(500.0, 18.0);
        const MAXIMIZE: egui::Pos2 = egui::pos2(800.0 - 69.0, 18.0);

        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = crate::theme::apply_theme(&ctx, true);
        let sessions = [super::super::icon_tests::headless_session(7)];
        let mut tab = MainTab::Session(7);
        let mut time = 0.0;
        let mut click = |pos: egui::Pos2, tab: &mut MainTab| {
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let mut action = None;
            for events in [
                vec![egui::Event::PointerMoved(pos)],
                vec![button(true)],
                vec![button(false)],
                vec![],
            ] {
                // Far enough apart that two clicks are never a double click.
                time += 0.2;
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(800.0, 600.0),
                    )),
                    time: Some(time),
                    events,
                    ..Default::default()
                };
                let mut frame_action = None;
                let mut output = ctx.run_ui(input, |ui| {
                    let (_, bar) = main_title_bar(ui, &sessions, tab, None, Locale::Tr, &palette);
                    crate::theme::menu_button(ui, &palette, "Menu", |ui| {
                        ui.label("Entry");
                    });
                    let buttons = window_buttons(ui.ctx(), &palette, false, Locale::Tr);
                    frame_action = buttons.or(bar);
                });
                output.textures_delta.clear();
                action = action.or(frame_action);
            }
            (egui::Popup::is_any_open(&ctx), action)
        };

        for (target, expected_tab, expected_action) in [
            (EMPTY, MainTab::Session(7), None),
            (HOME_TAB, MainTab::AddressBook, None),
            (SESSION_TAB, MainTab::Session(7), None),
            (
                MAXIMIZE,
                MainTab::Session(7),
                Some(FrameAction::ToggleMaximize),
            ),
        ] {
            assert!(click(MENU, &mut tab).0, "the menu opens before {target:?}");
            let (open, action) = click(target, &mut tab);
            assert!(!open, "the menu closes after a click at {target:?}");
            if CUSTOM_FRAME {
                assert_eq!(action, expected_action, "{target:?}");
                assert!(tab == expected_tab, "{target:?}");
            }
        }
    }
}
