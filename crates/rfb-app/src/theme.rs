//! System-aware Light/Dark theme controller, neutral architectural palette (charcoal dark /
//! studio light), crisp lightly-squared (`4px`) geometry, and custom vector icon kit.

use winit::window::Theme as WinitTheme;

/// User theme selection with automatic OS system theme tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemePreference {
    /// Follow operating system Light / Dark mode dynamically.
    #[default]
    System,
    /// Force Dark theme.
    Dark,
    /// Force Light theme.
    Light,
}

impl ThemePreference {
    /// Resolves whether the effective UI should render in dark mode.
    #[must_use]
    pub const fn is_dark(self, system_theme: Option<WinitTheme>) -> bool {
        match self {
            Self::Dark => true,
            Self::Light => false,
            Self::System => !matches!(system_theme, Some(WinitTheme::Light)),
        }
    }

    /// Cycles `System -> Dark -> Light -> System`.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::System => Self::Dark,
            Self::Dark => Self::Light,
            Self::Light => Self::System,
        }
    }
}

/// Complete semantic color palette shared across the address book, session toolbar,
/// drawers, and modal dialogs in both Dark and Light modes.
#[derive(Debug, Clone, Copy)]
pub struct AppPalette {
    /// Main workspace canvas background.
    pub canvas_bg: egui::Color32,
    /// Left sidebar and secondary chrome surface.
    pub sidebar_bg: egui::Color32,
    /// Top tab strip and header bar surface.
    pub topbar_bg: egui::Color32,
    /// Elevated card, modal, and panel surface.
    pub card_bg: egui::Color32,
    /// Recessed text input background.
    pub input_bg: egui::Color32,
    /// Secondary button / control surface.
    pub control_bg: egui::Color32,
    /// Secondary control hover / selected neutral surface.
    pub control_hover_bg: egui::Color32,
    /// Secondary control pressed surface.
    pub control_active_bg: egui::Color32,
    /// Subtle divider / panel hairline border.
    pub border_subtle: egui::Color32,
    /// Standard card and control hairline border.
    pub card_stroke: egui::Color32,
    /// Primary high-contrast body & heading text.
    pub text_primary: egui::Color32,
    /// Secondary descriptive text (WCAG AA compliant).
    pub text_secondary: egui::Color32,
    /// Muted metadata, captions, and section labels.
    pub text_muted: egui::Color32,
    /// Restrained accent color (focus rings, links, active indicator).
    pub accent: egui::Color32,
    /// Solid primary CTA button fill (contrast-safe for white text).
    pub accent_solid: egui::Color32,
    /// Primary CTA button border/hover tint.
    pub accent_solid_hover: egui::Color32,
    /// Subtle tinted surface for active tags and selected controls.
    pub accent_soft: egui::Color32,
    /// High-contrast text placed inside `accent_soft` surfaces.
    pub accent_soft_text: egui::Color32,
    /// Text placed on top of `accent_solid` / `danger` buttons.
    pub on_accent: egui::Color32,
    /// Positive / encrypted status green.
    pub success: egui::Color32,
    /// Soft tinted green surface for encrypted badges and banners.
    pub success_soft: egui::Color32,
    /// Warning amber.
    pub warning: egui::Color32,
    /// Soft tinted amber surface for warning banners.
    pub warning_soft: egui::Color32,
    /// Critical / destructive red.
    pub danger: egui::Color32,
    /// Soft tinted red surface for error banners and MITM warnings.
    pub danger_soft: egui::Color32,
    /// Translucent floating session toolbar surface (fullscreen).
    pub toolbar_bg: egui::Color32,
}

impl AppPalette {
    /// Returns semantic palette tokens for Neutral Graphite Dark or Architectural Light mode.
    #[must_use]
    pub const fn for_mode(dark: bool) -> Self {
        if dark {
            Self {
                canvas_bg: egui::Color32::from_rgb(17, 18, 21),
                sidebar_bg: egui::Color32::from_rgb(22, 23, 27),
                topbar_bg: egui::Color32::from_rgb(19, 20, 24),
                card_bg: egui::Color32::from_rgb(27, 29, 34),
                input_bg: egui::Color32::from_rgb(15, 16, 19),
                control_bg: egui::Color32::from_rgb(33, 36, 42),
                control_hover_bg: egui::Color32::from_rgb(42, 46, 54),
                control_active_bg: egui::Color32::from_rgb(51, 56, 65),
                border_subtle: egui::Color32::from_rgb(36, 39, 46),
                card_stroke: egui::Color32::from_rgb(48, 52, 61),
                text_primary: egui::Color32::from_rgb(236, 238, 242),
                text_secondary: egui::Color32::from_rgb(158, 164, 176),
                text_muted: egui::Color32::from_rgb(112, 118, 130),
                accent: egui::Color32::from_rgb(76, 139, 245),
                accent_solid: egui::Color32::from_rgb(43, 108, 216),
                accent_solid_hover: egui::Color32::from_rgb(59, 125, 232),
                accent_soft: egui::Color32::from_rgb(36, 44, 58),
                accent_soft_text: egui::Color32::from_rgb(196, 218, 250),
                on_accent: egui::Color32::from_rgb(255, 255, 255),
                success: egui::Color32::from_rgb(63, 185, 125),
                success_soft: egui::Color32::from_rgb(23, 44, 34),
                warning: egui::Color32::from_rgb(224, 164, 48),
                warning_soft: egui::Color32::from_rgb(48, 37, 17),
                danger: egui::Color32::from_rgb(228, 92, 92),
                danger_soft: egui::Color32::from_rgb(54, 24, 27),
                toolbar_bg: egui::Color32::from_rgba_premultiplied(22, 23, 27, 244),
            }
        } else {
            Self {
                canvas_bg: egui::Color32::from_rgb(246, 246, 248),
                sidebar_bg: egui::Color32::from_rgb(238, 239, 242),
                topbar_bg: egui::Color32::from_rgb(232, 233, 237),
                card_bg: egui::Color32::from_rgb(255, 255, 255),
                input_bg: egui::Color32::from_rgb(255, 255, 255),
                control_bg: egui::Color32::from_rgb(255, 255, 255),
                control_hover_bg: egui::Color32::from_rgb(236, 238, 242),
                control_active_bg: egui::Color32::from_rgb(225, 228, 234),
                border_subtle: egui::Color32::from_rgb(221, 223, 229),
                card_stroke: egui::Color32::from_rgb(206, 209, 217),
                text_primary: egui::Color32::from_rgb(22, 24, 29),
                text_secondary: egui::Color32::from_rgb(84, 89, 102),
                text_muted: egui::Color32::from_rgb(120, 126, 140),
                accent: egui::Color32::from_rgb(36, 95, 214),
                accent_solid: egui::Color32::from_rgb(36, 95, 214),
                accent_solid_hover: egui::Color32::from_rgb(28, 80, 190),
                accent_soft: egui::Color32::from_rgb(228, 236, 248),
                accent_soft_text: egui::Color32::from_rgb(26, 68, 158),
                on_accent: egui::Color32::from_rgb(255, 255, 255),
                success: egui::Color32::from_rgb(26, 127, 78),
                success_soft: egui::Color32::from_rgb(226, 244, 234),
                warning: egui::Color32::from_rgb(166, 106, 8),
                warning_soft: egui::Color32::from_rgb(252, 241, 214),
                danger: egui::Color32::from_rgb(201, 48, 48),
                danger_soft: egui::Color32::from_rgb(252, 229, 229),
                toolbar_bg: egui::Color32::from_rgba_premultiplied(255, 255, 255, 246),
            }
        }
    }
}

/// Applies the resolved Dark or Light theme visuals, readable desktop typography scale,
/// and crisp lightly-squared (`4px`) control geometry to an `egui::Context`.
pub fn apply_theme(ctx: &egui::Context, dark: bool) -> AppPalette {
    let palette = AppPalette::for_mode(dark);
    let mut style = (*ctx.style()).clone();

    // 1. Balanced desktop typography scale
    style.text_styles = [
        (
            egui::TextStyle::Small,
            egui::FontId::new(12.0, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Body,
            egui::FontId::new(13.5, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Button,
            egui::FontId::new(13.5, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Monospace,
            egui::FontId::new(12.5, egui::FontFamily::Monospace),
        ),
        (
            egui::TextStyle::Heading,
            egui::FontId::new(19.0, egui::FontFamily::Proportional),
        ),
    ]
    .into();

    // 2. Disciplined desktop spacing & hit targets
    style.spacing.interact_size = egui::vec2(42.0, 28.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.menu_margin = egui::Margin::same(6);
    style.spacing.window_margin = egui::Margin::same(16);
    style.spacing.combo_height = 240.0;
    style.spacing.indent = 16.0;
    style.spacing.icon_width = 15.0;
    style.spacing.icon_spacing = 6.0;

    // 3. Complete Visuals — pure neutral surfaces, crisp 4px corners, high contrast
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.override_text_color = Some(palette.text_primary);
    visuals.hyperlink_color = palette.accent;
    visuals.warn_fg_color = palette.warning;
    visuals.error_fg_color = palette.danger;

    visuals.panel_fill = palette.canvas_bg;
    visuals.window_fill = palette.card_bg;
    visuals.window_stroke = egui::Stroke::new(1.0_f32, palette.card_stroke);
    visuals.extreme_bg_color = palette.input_bg;
    visuals.faint_bg_color = palette.sidebar_bg;
    visuals.code_bg_color = palette.input_bg;

    visuals.selection.bg_fill = palette.accent_soft;
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, palette.accent_soft_text);

    // Soft restrained architectural shadows
    let shadow_alpha = if dark { 95 } else { 26 };
    visuals.window_shadow = egui::Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: egui::Color32::from_black_alpha(shadow_alpha),
    };
    visuals.popup_shadow = egui::Shadow {
        offset: [0, 4],
        blur: 12,
        spread: 0,
        color: egui::Color32::from_black_alpha(shadow_alpha),
    };

    visuals.window_corner_radius = egui::CornerRadius::same(6);
    visuals.menu_corner_radius = egui::CornerRadius::same(5);

    let radius = egui::CornerRadius::same(4);

    visuals.widgets.noninteractive.bg_fill = palette.sidebar_bg;
    visuals.widgets.noninteractive.weak_bg_fill = palette.sidebar_bg;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, palette.border_subtle);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, palette.text_primary);
    visuals.widgets.noninteractive.corner_radius = radius;

    visuals.widgets.inactive.bg_fill = palette.control_bg;
    visuals.widgets.inactive.weak_bg_fill = palette.control_bg;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, palette.card_stroke);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, palette.text_primary);
    visuals.widgets.inactive.corner_radius = radius;

    visuals.widgets.hovered.bg_fill = palette.control_hover_bg;
    visuals.widgets.hovered.weak_bg_fill = palette.control_hover_bg;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, palette.card_stroke);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.2_f32, palette.text_primary);
    visuals.widgets.hovered.corner_radius = radius;
    visuals.widgets.hovered.expansion = 0.0;

    visuals.widgets.active.bg_fill = palette.control_active_bg;
    visuals.widgets.active.weak_bg_fill = palette.control_active_bg;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, palette.accent);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.2_f32, palette.text_primary);
    visuals.widgets.active.corner_radius = radius;
    visuals.widgets.active.expansion = 0.0;

    visuals.widgets.open.bg_fill = palette.control_hover_bg;
    visuals.widgets.open.weak_bg_fill = palette.control_hover_bg;
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0_f32, palette.accent);
    visuals.widgets.open.fg_stroke = egui::Stroke::new(1.0_f32, palette.text_primary);
    visuals.widgets.open.corner_radius = radius;

    style.visuals = visuals;
    ctx.set_style(style);
    palette
}

/// Primary accent CTA button — use sparingly (1 main CTA per screen/dialog).
pub fn primary_button<'a>(palette: &AppPalette, text: impl Into<String>) -> egui::Button<'a> {
    egui::Button::new(
        egui::RichText::new(text.into())
            .size(13.5)
            .strong()
            .color(palette.on_accent),
    )
    .fill(palette.accent_solid)
    .stroke(egui::Stroke::new(1.0_f32, palette.accent_solid_hover))
    .corner_radius(egui::CornerRadius::same(4))
    .min_size(egui::vec2(0.0, 32.0))
}

/// Crisp secondary button with subtle hairline border (`4px` corner radius).
pub fn secondary_button<'a>(palette: &AppPalette, text: impl Into<String>) -> egui::Button<'a> {
    egui::Button::new(
        egui::RichText::new(text.into())
            .size(13.0)
            .color(palette.text_primary),
    )
    .fill(palette.control_bg)
    .stroke(egui::Stroke::new(1.0_f32, palette.card_stroke))
    .corner_radius(egui::CornerRadius::same(4))
    .min_size(egui::vec2(0.0, 30.0))
}

/// Quiet borderless utility button (theme switcher, locale, secondary card actions).
pub fn ghost_button<'a>(palette: &AppPalette, text: impl Into<String>) -> egui::Button<'a> {
    egui::Button::new(
        egui::RichText::new(text.into())
            .size(13.0)
            .color(palette.text_secondary),
    )
    .fill(egui::Color32::TRANSPARENT)
    .stroke(egui::Stroke::NONE)
    .corner_radius(egui::CornerRadius::same(4))
    .min_size(egui::vec2(0.0, 30.0))
}

/// Destructive / danger button (Delete, Reject, Disconnect, Shutdown).
pub fn danger_button<'a>(palette: &AppPalette, text: impl Into<String>) -> egui::Button<'a> {
    egui::Button::new(
        egui::RichText::new(text.into())
            .size(13.0)
            .strong()
            .color(palette.danger),
    )
    .fill(palette.danger_soft)
    .stroke(egui::Stroke::new(1.0_f32, palette.danger))
    .corner_radius(egui::CornerRadius::same(4))
    .min_size(egui::vec2(0.0, 30.0))
}

/// Neutral architectural segmented toggle (tabs, view switchers, quick options toggle).
pub fn pill_toggle<'a>(
    palette: &AppPalette,
    selected: bool,
    text: impl Into<String>,
) -> egui::Button<'a> {
    let (fill, stroke, text_col) = if selected {
        (
            palette.control_hover_bg,
            egui::Stroke::new(1.0_f32, palette.card_stroke),
            palette.text_primary,
        )
    } else {
        (
            egui::Color32::TRANSPARENT,
            egui::Stroke::NONE,
            palette.text_secondary,
        )
    };
    let mut rt = egui::RichText::new(text.into()).size(13.0).color(text_col);
    if selected {
        rt = rt.strong();
    }
    egui::Button::new(rt)
        .fill(fill)
        .stroke(stroke)
        .corner_radius(egui::CornerRadius::same(4))
        .min_size(egui::vec2(0.0, 28.0))
}

/// Compact toggle for the annotation mini-bar (`4px` corner radius).
pub fn toolbar_toggle<'a>(
    palette: &AppPalette,
    selected: bool,
    text: impl Into<String>,
) -> egui::Button<'a> {
    let (fill, stroke, text_col) = if selected {
        (
            palette.accent_soft,
            egui::Stroke::new(1.0_f32, palette.accent),
            palette.accent_soft_text,
        )
    } else {
        (
            palette.control_bg,
            egui::Stroke::new(1.0_f32, palette.border_subtle),
            palette.text_primary,
        )
    };
    let mut rt = egui::RichText::new(text.into()).size(12.5).color(text_col);
    if selected {
        rt = rt.strong();
    }
    egui::Button::new(rt)
        .fill(fill)
        .stroke(stroke)
        .corner_radius(egui::CornerRadius::same(4))
        .min_size(egui::vec2(0.0, 28.0))
}

/// Renders a clean, understated full-width sidebar navigation row (`4px` radius, neutral active
/// surface, tabular right-aligned count — no neon border or round bubble badges).
pub fn sidebar_nav_item(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    selected: bool,
    label: &str,
    count: usize,
) -> egui::Response {
    let avail_w = ui.available_width().max(120.0);
    let desired = egui::vec2(avail_w, 32.0);
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::click());

    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let (bg, border, text_col, count_col) = if selected {
            (
                palette.control_hover_bg,
                egui::Stroke::new(1.0_f32, palette.card_stroke),
                palette.text_primary,
                palette.text_primary,
            )
        } else if hovered {
            (
                palette.control_bg,
                egui::Stroke::NONE,
                palette.text_primary,
                palette.text_secondary,
            )
        } else {
            (
                egui::Color32::TRANSPARENT,
                egui::Stroke::NONE,
                palette.text_secondary,
                palette.text_muted,
            )
        };

        let painter = ui.painter();
        painter.rect(rect, 4.0, bg, border, egui::StrokeKind::Inside);

        let text_pos = egui::pos2(rect.left() + 10.0, rect.center().y);
        painter.text(
            text_pos,
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(13.0),
            text_col,
        );

        painter.text(
            egui::pos2(rect.right() - 10.0, rect.center().y),
            egui::Align2::RIGHT_CENTER,
            count.to_string(),
            egui::FontId::monospace(12.0),
            count_col,
        );
    }

    response
}

/// Renders a restrained uppercase section label inside sidebars and panels.
pub fn section_header(ui: &mut egui::Ui, palette: &AppPalette, title: &str) {
    ui.label(
        egui::RichText::new(title)
            .size(11.0)
            .strong()
            .color(palette.text_muted),
    );
}

/// Renders a compact lightly-squared (`3px`) status/tag chip (never wraps mid-word).
pub fn badge_pill(ui: &mut egui::Ui, bg: egui::Color32, fg: egui::Color32, text: &str) {
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(egui::CornerRadius::same(3))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.add(egui::Label::new(egui::RichText::new(text).size(11.5).color(fg)).extend());
        });
}

/// Paints a crisp minimalist monitor vector icon inside `rect` (used for empty states
/// and bookmark cards without cached screenshots).
pub fn paint_monitor_glyph(
    painter: &egui::Painter,
    center: egui::Pos2,
    scale: f32,
    stroke_col: egui::Color32,
    accent_col: egui::Color32,
) {
    let w = 42.0 * scale;
    let h = 28.0 * scale;
    let screen = egui::Rect::from_center_size(
        egui::pos2(center.x, center.y - 4.0 * scale),
        egui::vec2(w, h),
    );
    painter.rect_stroke(
        screen,
        3.0 * scale,
        egui::Stroke::new(1.6_f32 * scale, stroke_col),
        egui::StrokeKind::Inside,
    );
    let inner_top = screen.top() + 6.5 * scale;
    for i in 0_u8..3 {
        let dx = screen.left() + (7.5 + f32::from(i) * 4.5) * scale;
        painter.circle_filled(
            egui::pos2(dx, inner_top),
            1.2 * scale,
            if i == 0 { accent_col } else { stroke_col },
        );
    }
    let stem_top = screen.bottom();
    let stem_bot = stem_top + 5.5 * scale;
    painter.line_segment(
        [
            egui::pos2(center.x, stem_top),
            egui::pos2(center.x, stem_bot),
        ],
        egui::Stroke::new(1.6_f32 * scale, stroke_col),
    );
    painter.line_segment(
        [
            egui::pos2(center.x - 10.0 * scale, stem_bot),
            egui::pos2(center.x + 10.0 * scale, stem_bot),
        ],
        egui::Stroke::new(1.6_f32 * scale, stroke_col),
    );
}

/// Crisp vector icon identifiers painted via `egui::Painter` (zero font/glyph dependency).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolbarIcon {
    /// Pushpin (pin / auto-hide toolbar).
    Pin,
    /// Upward chevron (collapse bar).
    ChevronUp,
    /// Downward chevron (expand bar / dropdown).
    ChevronDown,
    /// Four corner expand arrows (fullscreen).
    Fullscreen,
    /// Keyboard outline (keyboard shortcut grab).
    KeyboardGrab,
    /// Magnifier / framing box (scaling & zoom).
    Scale,
    /// Signal bars (quality tier).
    Quality,
    /// Keycap with shortcut dot (special key combos).
    SpecialKeys,
    /// Eye (view-only mode).
    ViewOnly,
    /// Dual monitor screens (monitor selector / `MultiSurface`).
    Monitors,
    /// Clipboard board (clipboard sync).
    Clipboard,
    /// Pointer arrow (cursor mode).
    Cursor,
    /// Pencil nib (on-screen annotation).
    Annotate,
    /// Record circle / active dot (screen recorder).
    Record,
    /// Folder outline (dual-pane file manager).
    Files,
    /// Chat speech bubble (in-session chat).
    Chat,
    /// Speaker with sound wave (audio active).
    AudioOn,
    /// Speaker with mute slash (audio off/muted).
    AudioOff,
    /// IEC power symbol (XVP remote power).
    Power,
    /// Circle `i` (session telemetry & info).
    Info,
    /// Pop-out window arrow (detach into OS window).
    Detach,
    /// Dock-in window arrow (re-attach into tab).
    Attach,
    /// Crisp X cross (disconnect / close).
    Disconnect,
}

/// Paints a crisp 16×16 vector icon centered at `center`.
#[allow(clippy::too_many_lines)]
pub fn paint_toolbar_icon(
    painter: &egui::Painter,
    center: egui::Pos2,
    icon: ToolbarIcon,
    color: egui::Color32,
) {
    let s = egui::Stroke::new(1.5_f32, color);
    let thin = egui::Stroke::new(1.25_f32, color);
    let p = |dx: f32, dy: f32| egui::pos2(center.x + dx, center.y + dy);

    match icon {
        ToolbarIcon::Pin => {
            painter.line_segment([p(-4.0, -5.5), p(4.0, -5.5)], s);
            painter.line_segment([p(-2.5, -5.5), p(-3.5, 0.5)], s);
            painter.line_segment([p(2.5, -5.5), p(3.5, 0.5)], s);
            painter.line_segment([p(-5.0, 0.5), p(5.0, 0.5)], s);
            painter.line_segment([p(0.0, 0.5), p(0.0, 6.0)], s);
        }
        ToolbarIcon::ChevronUp => {
            painter.line_segment([p(-4.5, 2.0), p(0.0, -2.5)], s);
            painter.line_segment([p(0.0, -2.5), p(4.5, 2.0)], s);
        }
        ToolbarIcon::ChevronDown => {
            painter.line_segment([p(-4.5, -2.0), p(0.0, 2.5)], s);
            painter.line_segment([p(0.0, 2.5), p(4.5, -2.0)], s);
        }
        ToolbarIcon::Fullscreen => {
            painter.line_segment([p(-6.0, -2.5), p(-6.0, -6.0)], s);
            painter.line_segment([p(-6.0, -6.0), p(-2.5, -6.0)], s);
            painter.line_segment([p(2.5, -6.0), p(6.0, -6.0)], s);
            painter.line_segment([p(6.0, -6.0), p(6.0, -2.5)], s);
            painter.line_segment([p(-6.0, 2.5), p(-6.0, 6.0)], s);
            painter.line_segment([p(-6.0, 6.0), p(-2.5, 6.0)], s);
            painter.line_segment([p(2.5, 6.0), p(6.0, 6.0)], s);
            painter.line_segment([p(6.0, 6.0), p(6.0, 2.5)], s);
        }
        ToolbarIcon::KeyboardGrab => {
            let r = egui::Rect::from_center_size(center, egui::vec2(14.0, 9.5));
            painter.rect_stroke(r, 1.5, s, egui::StrokeKind::Inside);
            for dx in [-4.0_f32, -1.3, 1.3, 4.0] {
                painter.circle_filled(p(dx, -1.6), 0.9, color);
            }
            painter.line_segment([p(-3.5, 1.8), p(3.5, 1.8)], thin);
        }
        ToolbarIcon::Scale => {
            let c = p(-1.2, -1.2);
            painter.circle_stroke(c, 4.4, s);
            painter.line_segment([p(2.0, 2.0), p(5.8, 5.8)], s);
        }
        ToolbarIcon::Quality => {
            painter.line_segment([p(-4.5, 5.0), p(-4.5, 1.5)], s);
            painter.line_segment([p(0.0, 5.0), p(0.0, -1.5)], s);
            painter.line_segment([p(4.5, 5.0), p(4.5, -5.0)], s);
        }
        ToolbarIcon::SpecialKeys => {
            let r = egui::Rect::from_center_size(center, egui::vec2(13.0, 12.0));
            painter.rect_stroke(r, 2.0, s, egui::StrokeKind::Inside);
            painter.line_segment([p(-3.0, -1.5), p(3.0, -1.5)], thin);
            painter.line_segment([p(0.0, -4.0), p(0.0, 2.5)], thin);
            painter.line_segment([p(-3.0, 3.0), p(3.0, 3.0)], thin);
        }
        ToolbarIcon::ViewOnly => {
            painter.line_segment([p(-6.5, 0.0), p(-2.5, -3.8)], s);
            painter.line_segment([p(-2.5, -3.8), p(2.5, -3.8)], s);
            painter.line_segment([p(2.5, -3.8), p(6.5, 0.0)], s);
            painter.line_segment([p(-6.5, 0.0), p(-2.5, 3.8)], s);
            painter.line_segment([p(-2.5, 3.8), p(2.5, 3.8)], s);
            painter.line_segment([p(2.5, 3.8), p(6.5, 0.0)], s);
            painter.circle_filled(center, 2.1, color);
        }
        ToolbarIcon::Monitors => {
            let r1 = egui::Rect::from_min_max(p(-6.5, -5.0), p(2.0, 2.0));
            let r2 = egui::Rect::from_min_max(p(-1.5, -2.0), p(6.5, 4.5));
            painter.rect_stroke(r1, 1.5, thin, egui::StrokeKind::Inside);
            painter.rect_stroke(r2, 1.5, s, egui::StrokeKind::Inside);
        }
        ToolbarIcon::Clipboard => {
            let body = egui::Rect::from_min_max(p(-5.0, -4.0), p(5.0, 6.2));
            painter.rect_stroke(body, 1.5, s, egui::StrokeKind::Inside);
            let clip = egui::Rect::from_min_max(p(-2.5, -6.2), p(2.5, -2.6));
            painter.rect_stroke(clip, 1.0, thin, egui::StrokeKind::Inside);
            painter.line_segment([p(-2.5, 0.5), p(2.5, 0.5)], thin);
            painter.line_segment([p(-2.5, 3.2), p(1.8, 3.2)], thin);
        }
        ToolbarIcon::Cursor => {
            let pts = [
                p(-3.5, -6.0),
                p(-3.5, 4.5),
                p(-0.5, 2.0),
                p(2.0, 6.0),
                p(3.8, 5.0),
                p(1.4, 1.0),
                p(4.8, 1.0),
            ];
            painter.add(egui::Shape::closed_line(pts.to_vec(), thin));
        }
        ToolbarIcon::Annotate => {
            painter.line_segment([p(-5.0, 5.0), p(3.0, -5.0)], s);
            painter.line_segment([p(3.0, -5.0), p(5.5, -2.5)], s);
            painter.line_segment([p(5.5, -2.5), p(-2.5, 5.5)], s);
            painter.line_segment([p(-5.0, 5.0), p(-2.5, 5.5)], s);
        }
        ToolbarIcon::Record => {
            painter.circle_stroke(center, 5.6, s);
            painter.circle_filled(center, 2.8, color);
        }
        ToolbarIcon::Files => {
            let pts = [
                p(-6.0, -4.5),
                p(-1.5, -4.5),
                p(0.0, -2.5),
                p(6.0, -2.5),
                p(6.0, 5.0),
                p(-6.0, 5.0),
            ];
            painter.add(egui::Shape::closed_line(pts.to_vec(), s));
        }
        ToolbarIcon::Chat => {
            let r = egui::Rect::from_min_max(p(-6.0, -5.0), p(6.0, 2.8));
            painter.rect_stroke(r, 2.0, s, egui::StrokeKind::Inside);
            painter.line_segment([p(-3.0, 2.8), p(-4.5, 6.0)], s);
            painter.line_segment([p(-4.5, 6.0), p(0.5, 2.8)], s);
        }
        ToolbarIcon::AudioOn => {
            let cone = [
                p(-5.8, -2.2),
                p(-2.8, -2.2),
                p(0.8, -5.2),
                p(0.8, 5.2),
                p(-2.8, 2.2),
                p(-5.8, 2.2),
            ];
            painter.add(egui::Shape::closed_line(cone.to_vec(), thin));
            painter.line_segment([p(3.2, -2.5), p(4.4, 0.0)], s);
            painter.line_segment([p(4.4, 0.0), p(3.2, 2.5)], s);
            painter.line_segment([p(5.2, -4.2), p(6.5, 0.0)], thin);
            painter.line_segment([p(6.5, 0.0), p(5.2, 4.2)], thin);
        }
        ToolbarIcon::AudioOff => {
            let cone = [
                p(-5.8, -2.2),
                p(-2.8, -2.2),
                p(0.8, -5.2),
                p(0.8, 5.2),
                p(-2.8, 2.2),
                p(-5.8, 2.2),
            ];
            painter.add(egui::Shape::closed_line(cone.to_vec(), thin));
            painter.line_segment([p(2.6, -2.6), p(6.2, 2.6)], s);
            painter.line_segment([p(6.2, -2.6), p(2.6, 2.6)], s);
        }
        ToolbarIcon::Power => {
            painter.circle_stroke(p(0.0, 1.0), 4.8, s);
            painter.line_segment([p(0.0, -6.0), p(0.0, 0.5)], s);
        }
        ToolbarIcon::Info => {
            painter.circle_stroke(center, 5.8, s);
            painter.circle_filled(p(0.0, -2.4), 1.0, color);
            painter.line_segment([p(0.0, -0.2), p(0.0, 3.4)], s);
        }
        ToolbarIcon::Detach => {
            let box_r = egui::Rect::from_min_max(p(-5.5, -2.5), p(2.5, 5.5));
            painter.rect_stroke(box_r, 1.5, thin, egui::StrokeKind::Inside);
            painter.line_segment([p(0.0, 0.0), p(5.5, -5.5)], s);
            painter.line_segment([p(1.5, -5.5), p(5.5, -5.5)], s);
            painter.line_segment([p(5.5, -5.5), p(5.5, -1.5)], s);
        }
        ToolbarIcon::Attach => {
            let box_r = egui::Rect::from_min_max(p(-5.5, -2.5), p(2.5, 5.5));
            painter.rect_stroke(box_r, 1.5, thin, egui::StrokeKind::Inside);
            painter.line_segment([p(5.5, -5.5), p(0.0, 0.0)], s);
            painter.line_segment([p(0.0, -3.5), p(0.0, 0.0)], s);
            painter.line_segment([p(0.0, 0.0), p(3.5, 0.0)], s);
        }
        ToolbarIcon::Disconnect => {
            painter.line_segment([p(-4.5, -4.5), p(4.5, 4.5)], s);
            painter.line_segment([p(4.5, -4.5), p(-4.5, 4.5)], s);
        }
    }
}

/// Paints a crisp circular connection/status dot (replaces Unicode `●`).
pub fn paint_status_dot(ui: &mut egui::Ui, color: egui::Color32, tooltip: &str) {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(10.0, 14.0), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().circle_filled(rect.center(), 3.4, color);
    }
    if !tooltip.is_empty() {
        resp.on_hover_text(tooltip);
    }
}

/// Compact vector icon toggle button for the session toolbar (`30×28`, `4px` radius).
pub fn icon_toolbar_button(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    icon: ToolbarIcon,
    active: bool,
    danger: bool,
    badge_dot: Option<egui::Color32>,
    tooltip: &str,
) -> egui::Response {
    icon_toolbar_button_inner(ui, palette, icon, active, danger, false, badge_dot, tooltip)
}

/// Compact vector icon button with a tiny painted dropdown caret, opening a popup menu below.
#[allow(clippy::too_many_arguments)]
pub fn icon_menu_button(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash,
    palette: &AppPalette,
    icon: ToolbarIcon,
    active: bool,
    danger: bool,
    tooltip: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let popup_id = ui.make_persistent_id(id_salt);
    let is_open = ui.memory(|m| m.is_popup_open(popup_id));
    let resp = icon_toolbar_button_inner(
        ui,
        palette,
        icon,
        active || is_open,
        danger,
        true,
        None,
        tooltip,
    );
    if resp.clicked() {
        ui.memory_mut(|m| m.toggle_popup(popup_id));
    }
    egui::popup_below_widget(
        ui,
        popup_id,
        &resp,
        egui::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            ui.set_min_width(195.0);
            add_contents(ui);
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn icon_toolbar_button_inner(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    icon: ToolbarIcon,
    active: bool,
    danger: bool,
    has_caret: bool,
    badge_dot: Option<egui::Color32>,
    tooltip: &str,
) -> egui::Response {
    let w = if has_caret { 36.0 } else { 29.0 };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 27.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let (bg, stroke, fg) = if danger {
            (
                if hovered {
                    palette.danger
                } else {
                    palette.danger_soft
                },
                egui::Stroke::new(1.0_f32, palette.danger),
                if hovered {
                    palette.on_accent
                } else {
                    palette.danger
                },
            )
        } else if active {
            (
                palette.control_hover_bg,
                egui::Stroke::new(1.0_f32, palette.accent),
                palette.text_primary,
            )
        } else if hovered {
            (
                palette.control_hover_bg,
                egui::Stroke::new(1.0_f32, palette.border_subtle),
                palette.text_primary,
            )
        } else {
            (
                egui::Color32::TRANSPARENT,
                egui::Stroke::NONE,
                palette.text_secondary,
            )
        };

        let painter = ui.painter();
        painter.rect(rect, 4.0, bg, stroke, egui::StrokeKind::Inside);

        let icon_center = if has_caret {
            egui::pos2(rect.center().x - 4.0, rect.center().y)
        } else {
            rect.center()
        };
        paint_toolbar_icon(painter, icon_center, icon, fg);

        if has_caret {
            let cx = rect.right() - 7.0;
            let cy = rect.center().y + 1.0;
            let cs = egui::Stroke::new(1.25_f32, fg);
            painter.line_segment(
                [egui::pos2(cx - 2.6, cy - 1.4), egui::pos2(cx, cy + 1.4)],
                cs,
            );
            painter.line_segment(
                [egui::pos2(cx, cy + 1.4), egui::pos2(cx + 2.6, cy - 1.4)],
                cs,
            );
        }

        if let Some(dot_col) = badge_dot {
            painter.circle_filled(
                egui::pos2(rect.right() - 4.5, rect.top() + 4.5),
                3.0,
                dot_col,
            );
        }
    }
    resp.on_hover_text(tooltip)
}

/// Tiny borderless vector icon button (for tab strip Detach / Close controls).
pub fn tiny_icon_button(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    icon: ToolbarIcon,
    danger_hover: bool,
    tooltip: &str,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(22.0, 22.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let (bg, fg) = if hovered && danger_hover {
            (palette.danger_soft, palette.danger)
        } else if hovered {
            (palette.control_hover_bg, palette.text_primary)
        } else {
            (egui::Color32::TRANSPARENT, palette.text_muted)
        };
        if hovered {
            ui.painter().rect_filled(rect, 3.0, bg);
        }
        paint_toolbar_icon(ui.painter(), rect.center(), icon, fg);
    }
    resp.on_hover_text(tooltip)
}
