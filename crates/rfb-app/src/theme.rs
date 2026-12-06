//! System-aware Light/Dark theme controller, neutral architectural palette (charcoal dark /
//! studio light), crisp lightly-squared (`4px`) geometry, hover-aware button widgets,
//! and custom vector icon kit.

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
    /// Ordered list of all theme options for the Settings selector.
    pub const ALL: &'static [Self] = &[Self::System, Self::Light, Self::Dark];

    /// Resolves whether the effective UI should render in dark mode.
    #[must_use]
    pub const fn is_dark(self, system_theme: Option<WinitTheme>) -> bool {
        match self {
            Self::Dark => true,
            Self::Light => false,
            Self::System => !matches!(system_theme, Some(WinitTheme::Light)),
        }
    }

    /// Converts this preference to the corresponding `winit` OS window theme override
    /// (`None` follows the OS theme automatically).
    #[must_use]
    pub const fn winit_theme(self) -> Option<WinitTheme> {
        match self {
            Self::System => None,
            Self::Dark => Some(WinitTheme::Dark),
            Self::Light => Some(WinitTheme::Light),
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

    /// Canonical storage key value persisted in SQLite `app_settings`.
    #[must_use]
    pub const fn as_storage_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    /// Parses a persisted storage key value back into [`ThemePreference`].
    #[must_use]
    pub fn from_storage_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dark" => Self::Dark,
            "light" => Self::Light,
            _ => Self::System,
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
    /// Crisp border color when hovering interactive controls.
    pub border_hover: egui::Color32,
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
    /// Primary CTA button hover fill.
    pub accent_solid_hover: egui::Color32,
    /// Primary CTA button pressed fill.
    pub accent_solid_active: egui::Color32,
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
                control_hover_bg: egui::Color32::from_rgb(47, 52, 62),
                control_active_bg: egui::Color32::from_rgb(58, 64, 76),
                border_subtle: egui::Color32::from_rgb(36, 39, 46),
                card_stroke: egui::Color32::from_rgb(50, 55, 65),
                border_hover: egui::Color32::from_rgb(82, 90, 108),
                text_primary: egui::Color32::from_rgb(236, 238, 242),
                text_secondary: egui::Color32::from_rgb(158, 164, 176),
                text_muted: egui::Color32::from_rgb(112, 118, 130),
                accent: egui::Color32::from_rgb(76, 139, 245),
                accent_solid: egui::Color32::from_rgb(43, 108, 216),
                accent_solid_hover: egui::Color32::from_rgb(63, 128, 236),
                accent_solid_active: egui::Color32::from_rgb(34, 92, 190),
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
                control_hover_bg: egui::Color32::from_rgb(230, 234, 242),
                control_active_bg: egui::Color32::from_rgb(215, 221, 233),
                border_subtle: egui::Color32::from_rgb(221, 223, 229),
                card_stroke: egui::Color32::from_rgb(204, 208, 217),
                border_hover: egui::Color32::from_rgb(160, 168, 186),
                text_primary: egui::Color32::from_rgb(22, 24, 29),
                text_secondary: egui::Color32::from_rgb(84, 89, 102),
                text_muted: egui::Color32::from_rgb(120, 126, 140),
                accent: egui::Color32::from_rgb(36, 95, 214),
                accent_solid: egui::Color32::from_rgb(36, 95, 214),
                accent_solid_hover: egui::Color32::from_rgb(25, 79, 192),
                accent_solid_active: egui::Color32::from_rgb(19, 64, 164),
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

/// Applies the resolved Dark or Light theme visuals, crisp desktop typography scale,
/// and compact lightly-squared (`4px`) control geometry to an `egui::Context`.
pub fn apply_theme(ctx: &egui::Context, dark: bool) -> AppPalette {
    let palette = AppPalette::for_mode(dark);
    let mut style = (*ctx.style()).clone();

    // 1. Crisp, balanced desktop typography scale
    style.text_styles = [
        (
            egui::TextStyle::Small,
            egui::FontId::new(11.5, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Body,
            egui::FontId::new(13.0, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Button,
            egui::FontId::new(12.5, egui::FontFamily::Proportional),
        ),
        (
            egui::TextStyle::Monospace,
            egui::FontId::new(12.0, egui::FontFamily::Monospace),
        ),
        (
            egui::TextStyle::Heading,
            egui::FontId::new(18.0, egui::FontFamily::Proportional),
        ),
    ]
    .into();

    // 2. Refined compact desktop spacing & hit targets
    style.spacing.interact_size = egui::vec2(36.0, 26.0);
    style.spacing.button_padding = egui::vec2(9.0, 4.0);
    style.spacing.item_spacing = egui::vec2(7.0, 5.0);
    style.spacing.menu_margin = egui::Margin::same(6);
    style.spacing.window_margin = egui::Margin::same(14);
    style.spacing.combo_height = 240.0;
    style.spacing.indent = 16.0;
    style.spacing.icon_width = 14.0;
    style.spacing.icon_spacing = 6.0;

    // 3. Complete Visuals — pure neutral surfaces, crisp 4px corners, clear hover states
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
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, palette.border_hover);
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

/// Custom hover-aware desktop button widget (`egui::Button::fill` disables hover effects,
/// so `StyledButton` paints explicit inactive / hover / active states + pointing-hand cursor).
#[derive(Debug, Clone)]
pub struct StyledButton {
    text: String,
    font_size: f32,
    strong: bool,
    icon: Option<ToolbarIcon>,
    min_size: egui::Vec2,
    padding: egui::Vec2,
    radius: f32,
    fill_inactive: egui::Color32,
    fill_hovered: egui::Color32,
    fill_active: egui::Color32,
    stroke_inactive: egui::Stroke,
    stroke_hovered: egui::Stroke,
    stroke_active: egui::Stroke,
    text_inactive: egui::Color32,
    text_hovered: egui::Color32,
    text_active: egui::Color32,
}

impl StyledButton {
    /// Overrides the minimum button size `(width, height)`.
    #[must_use]
    pub const fn min_size(mut self, min_size: egui::Vec2) -> Self {
        self.min_size = min_size;
        self
    }

    /// Adds a crisp leading vector icon to this button.
    #[must_use]
    pub const fn with_icon(mut self, icon: ToolbarIcon) -> Self {
        self.icon = Some(icon);
        self
    }
}

impl egui::Widget for StyledButton {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let enabled = ui.is_enabled();
        let mut rich = egui::RichText::new(&self.text).size(self.font_size);
        if self.strong {
            rich = rich.strong();
        }
        let galley = egui::WidgetText::from(rich).into_galley(
            ui,
            Some(egui::TextWrapMode::Extend),
            f32::INFINITY,
            egui::TextStyle::Button,
        );

        let icon_extra = if self.icon.is_some() { 18.0 } else { 0.0 };
        let content_w = galley.size().x + icon_extra;
        let desired_w = (content_w + self.padding.x * 2.0).max(self.min_size.x);
        let desired_h = (galley.size().y + self.padding.y * 2.0).max(self.min_size.y);

        let (rect, mut response) =
            ui.allocate_exact_size(egui::vec2(desired_w, desired_h), egui::Sense::click());
        if enabled {
            response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
        }

        if ui.is_rect_visible(rect) {
            let (bg, stroke, fg) = if !enabled {
                (
                    self.fill_inactive.gamma_multiply(0.55),
                    egui::Stroke::new(
                        self.stroke_inactive.width,
                        self.stroke_inactive.color.gamma_multiply(0.5),
                    ),
                    self.text_inactive.gamma_multiply(0.5),
                )
            } else if response.is_pointer_button_down_on() {
                (self.fill_active, self.stroke_active, self.text_active)
            } else if response.hovered() || response.has_focus() {
                (self.fill_hovered, self.stroke_hovered, self.text_hovered)
            } else {
                (self.fill_inactive, self.stroke_inactive, self.text_inactive)
            };

            let painter = ui.painter();
            painter.rect(rect, self.radius, bg, stroke, egui::StrokeKind::Inside);

            let start_x = rect.center().x - content_w * 0.5;
            let text_x = if let Some(ic) = self.icon {
                let ic_center = egui::pos2(start_x + 7.0, rect.center().y);
                paint_toolbar_icon(painter, ic_center, ic, fg);
                start_x + 18.0
            } else {
                start_x
            };

            let text_pos = egui::pos2(text_x, rect.center().y - galley.size().y * 0.5);
            painter.galley(text_pos, galley, fg);
        }

        response
    }
}

/// Primary accent CTA button — use sparingly (1 main CTA per screen/dialog).
#[must_use]
pub fn primary_button(palette: &AppPalette, text: impl Into<String>) -> StyledButton {
    StyledButton {
        text: text.into(),
        font_size: 12.5,
        strong: true,
        icon: None,
        min_size: egui::vec2(0.0, 28.0),
        padding: egui::vec2(11.0, 4.0),
        radius: 4.0,
        fill_inactive: palette.accent_solid,
        fill_hovered: palette.accent_solid_hover,
        fill_active: palette.accent_solid_active,
        stroke_inactive: egui::Stroke::new(1.0_f32, palette.accent_solid),
        stroke_hovered: egui::Stroke::new(1.0_f32, palette.accent),
        stroke_active: egui::Stroke::new(1.0_f32, palette.accent_solid_active),
        text_inactive: palette.on_accent,
        text_hovered: palette.on_accent,
        text_active: palette.on_accent,
    }
}

/// Crisp secondary button with subtle hairline border (`4px` corner radius) and clear hover state.
#[must_use]
pub fn secondary_button(palette: &AppPalette, text: impl Into<String>) -> StyledButton {
    StyledButton {
        text: text.into(),
        font_size: 12.5,
        strong: false,
        icon: None,
        min_size: egui::vec2(0.0, 26.0),
        padding: egui::vec2(10.0, 4.0),
        radius: 4.0,
        fill_inactive: palette.control_bg,
        fill_hovered: palette.control_hover_bg,
        fill_active: palette.control_active_bg,
        stroke_inactive: egui::Stroke::new(1.0_f32, palette.card_stroke),
        stroke_hovered: egui::Stroke::new(1.0_f32, palette.border_hover),
        stroke_active: egui::Stroke::new(1.0_f32, palette.accent),
        text_inactive: palette.text_primary,
        text_hovered: palette.text_primary,
        text_active: palette.text_primary,
    }
}

/// Quiet borderless utility button (secondary card actions, inline links) with soft hover pill.
#[must_use]
pub fn ghost_button(palette: &AppPalette, text: impl Into<String>) -> StyledButton {
    StyledButton {
        text: text.into(),
        font_size: 12.5,
        strong: false,
        icon: None,
        min_size: egui::vec2(0.0, 26.0),
        padding: egui::vec2(9.0, 4.0),
        radius: 4.0,
        fill_inactive: egui::Color32::TRANSPARENT,
        fill_hovered: palette.control_hover_bg,
        fill_active: palette.control_active_bg,
        stroke_inactive: egui::Stroke::NONE,
        stroke_hovered: egui::Stroke::new(1.0_f32, palette.border_subtle),
        stroke_active: egui::Stroke::new(1.0_f32, palette.card_stroke),
        text_inactive: palette.text_secondary,
        text_hovered: palette.text_primary,
        text_active: palette.text_primary,
    }
}

/// Destructive / danger button (Delete, Reject, Disconnect, Shutdown) with solid-red hover.
#[must_use]
pub fn danger_button(palette: &AppPalette, text: impl Into<String>) -> StyledButton {
    StyledButton {
        text: text.into(),
        font_size: 12.5,
        strong: true,
        icon: None,
        min_size: egui::vec2(0.0, 26.0),
        padding: egui::vec2(10.0, 4.0),
        radius: 4.0,
        fill_inactive: palette.danger_soft,
        fill_hovered: palette.danger,
        fill_active: palette.danger.gamma_multiply(0.85),
        stroke_inactive: egui::Stroke::new(1.0_f32, palette.danger),
        stroke_hovered: egui::Stroke::new(1.0_f32, palette.danger),
        stroke_active: egui::Stroke::new(1.0_f32, palette.danger),
        text_inactive: palette.danger,
        text_hovered: palette.on_accent,
        text_active: palette.on_accent,
    }
}

/// Neutral architectural segmented toggle (tabs, view switchers, quick options toggle).
#[must_use]
pub fn pill_toggle(palette: &AppPalette, selected: bool, text: impl Into<String>) -> StyledButton {
    if selected {
        StyledButton {
            text: text.into(),
            font_size: 12.5,
            strong: true,
            icon: None,
            min_size: egui::vec2(0.0, 26.0),
            padding: egui::vec2(9.0, 4.0),
            radius: 4.0,
            fill_inactive: palette.control_hover_bg,
            fill_hovered: palette.control_active_bg,
            fill_active: palette.control_active_bg,
            stroke_inactive: egui::Stroke::new(1.0_f32, palette.card_stroke),
            stroke_hovered: egui::Stroke::new(1.0_f32, palette.border_hover),
            stroke_active: egui::Stroke::new(1.0_f32, palette.accent),
            text_inactive: palette.text_primary,
            text_hovered: palette.text_primary,
            text_active: palette.text_primary,
        }
    } else {
        StyledButton {
            text: text.into(),
            font_size: 12.5,
            strong: false,
            icon: None,
            min_size: egui::vec2(0.0, 26.0),
            padding: egui::vec2(9.0, 4.0),
            radius: 4.0,
            fill_inactive: egui::Color32::TRANSPARENT,
            fill_hovered: palette.control_hover_bg,
            fill_active: palette.control_active_bg,
            stroke_inactive: egui::Stroke::NONE,
            stroke_hovered: egui::Stroke::new(1.0_f32, palette.border_subtle),
            stroke_active: egui::Stroke::new(1.0_f32, palette.card_stroke),
            text_inactive: palette.text_secondary,
            text_hovered: palette.text_primary,
            text_active: palette.text_primary,
        }
    }
}

/// Compact toggle for the annotation mini-bar (`4px` corner radius).
#[must_use]
pub fn toolbar_toggle(
    palette: &AppPalette,
    selected: bool,
    text: impl Into<String>,
) -> StyledButton {
    if selected {
        StyledButton {
            text: text.into(),
            font_size: 12.0,
            strong: true,
            icon: None,
            min_size: egui::vec2(0.0, 25.0),
            padding: egui::vec2(8.0, 3.0),
            radius: 4.0,
            fill_inactive: palette.accent_soft,
            fill_hovered: palette.accent_soft,
            fill_active: palette.accent_soft,
            stroke_inactive: egui::Stroke::new(1.0_f32, palette.accent),
            stroke_hovered: egui::Stroke::new(1.0_f32, palette.accent),
            stroke_active: egui::Stroke::new(1.0_f32, palette.accent),
            text_inactive: palette.accent_soft_text,
            text_hovered: palette.accent_soft_text,
            text_active: palette.accent_soft_text,
        }
    } else {
        StyledButton {
            text: text.into(),
            font_size: 12.0,
            strong: false,
            icon: None,
            min_size: egui::vec2(0.0, 25.0),
            padding: egui::vec2(8.0, 3.0),
            radius: 4.0,
            fill_inactive: palette.control_bg,
            fill_hovered: palette.control_hover_bg,
            fill_active: palette.control_active_bg,
            stroke_inactive: egui::Stroke::new(1.0_f32, palette.border_subtle),
            stroke_hovered: egui::Stroke::new(1.0_f32, palette.border_hover),
            stroke_active: egui::Stroke::new(1.0_f32, palette.accent),
            text_inactive: palette.text_primary,
            text_hovered: palette.text_primary,
            text_active: palette.text_primary,
        }
    }
}

/// Compact square icon button (`28×28`, `4px` radius) for header utility controls
/// (Theme toggle, Settings, About).
pub fn header_icon_button(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    icon: ToolbarIcon,
    active: bool,
    badge_dot: Option<egui::Color32>,
    tooltip: &str,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let pressed = resp.is_pointer_button_down_on();
        let (bg, stroke, fg) = if pressed {
            (
                palette.control_active_bg,
                egui::Stroke::new(1.0_f32, palette.accent),
                palette.text_primary,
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
                egui::Stroke::new(1.0_f32, palette.border_hover),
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
        paint_toolbar_icon(painter, rect.center(), icon, fg);
        if let Some(dot) = badge_dot {
            painter.circle_filled(egui::pos2(rect.right() - 4.5, rect.top() + 4.5), 3.0, dot);
        }
    }
    resp.on_hover_text(tooltip)
}

/// Renders a clean, understated full-width sidebar navigation row (`4px` radius, neutral active
/// surface, crisp hover highlight, tabular right-aligned count).
pub fn sidebar_nav_item(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    selected: bool,
    label: &str,
    count: usize,
) -> egui::Response {
    let avail_w = ui.available_width().max(120.0);
    let desired = egui::vec2(avail_w, 29.0);
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::click());
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);

    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let pressed = response.is_pointer_button_down_on();
        let (bg, border, text_col, count_col) = if selected {
            (
                palette.control_hover_bg,
                egui::Stroke::new(1.0_f32, palette.card_stroke),
                palette.text_primary,
                palette.text_primary,
            )
        } else if pressed {
            (
                palette.control_active_bg,
                egui::Stroke::new(1.0_f32, palette.border_subtle),
                palette.text_primary,
                palette.text_primary,
            )
        } else if hovered {
            (
                palette.control_hover_bg,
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
            egui::FontId::proportional(12.5),
            text_col,
        );

        painter.text(
            egui::pos2(rect.right() - 10.0, rect.center().y),
            egui::Align2::RIGHT_CENTER,
            count.to_string(),
            egui::FontId::monospace(11.5),
            count_col,
        );
    }

    response
}

/// Renders a clickable collapsible section disclosure row inside the left sidebar
/// (e.g. collapsed-by-default "Tools" accordion with vector chevron and optional active dot).
pub fn sidebar_disclosure_row(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    expanded: bool,
    label: &str,
    active_dot: Option<egui::Color32>,
) -> egui::Response {
    let avail_w = ui.available_width().max(120.0);
    let desired = egui::vec2(avail_w, 28.0);
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::click());
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);

    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let (bg, fg) = if hovered {
            (palette.control_hover_bg, palette.text_primary)
        } else if expanded {
            (egui::Color32::TRANSPARENT, palette.text_primary)
        } else {
            (egui::Color32::TRANSPARENT, palette.text_secondary)
        };

        let painter = ui.painter();
        if hovered {
            painter.rect_filled(rect, 4.0, bg);
        }

        let icon = if expanded {
            ToolbarIcon::ChevronDown
        } else {
            ToolbarIcon::ChevronRight
        };
        paint_toolbar_icon(
            painter,
            egui::pos2(rect.left() + 12.0, rect.center().y),
            icon,
            fg,
        );

        painter.text(
            egui::pos2(rect.left() + 24.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            egui::FontId::proportional(12.0),
            fg,
        );

        if let Some(dot) = active_dot {
            painter.circle_filled(egui::pos2(rect.right() - 12.0, rect.center().y), 3.5, dot);
        }
    }

    response
}

/// Renders a restrained uppercase section label inside sidebars and panels.
pub fn section_header(ui: &mut egui::Ui, palette: &AppPalette, title: &str) {
    ui.label(
        egui::RichText::new(title)
            .size(10.5)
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
            ui.add(egui::Label::new(egui::RichText::new(text).size(11.0).color(fg)).extend());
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
    /// Rightward chevron (collapsed disclosure header).
    ChevronRight,
    /// Sun icon (Light theme).
    Sun,
    /// Crescent moon icon (Dark theme).
    Moon,
    /// Half-filled contrast circle (System / Auto theme).
    ThemeAuto,
    /// Gear / cog icon (Application Settings).
    Settings,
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
    /// Circle `i` (session telemetry & About).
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
            painter.line_segment([p(-4.0, 1.8), p(0.0, -2.2)], s);
            painter.line_segment([p(0.0, -2.2), p(4.0, 1.8)], s);
        }
        ToolbarIcon::ChevronDown => {
            painter.line_segment([p(-4.0, -1.8), p(0.0, 2.2)], s);
            painter.line_segment([p(0.0, 2.2), p(4.0, -1.8)], s);
        }
        ToolbarIcon::ChevronRight => {
            painter.line_segment([p(-1.8, -4.0), p(2.2, 0.0)], s);
            painter.line_segment([p(2.2, 0.0), p(-1.8, 4.0)], s);
        }
        ToolbarIcon::Sun => {
            painter.circle_stroke(center, 3.2, s);
            for i in 0_u8..8 {
                let angle = f32::from(i) * std::f32::consts::FRAC_PI_4;
                let (sin, cos) = angle.sin_cos();
                painter.line_segment([p(cos * 5.0, sin * 5.0), p(cos * 6.8, sin * 6.8)], thin);
            }
        }
        ToolbarIcon::Moon => {
            // Crisp crescent moon polygon
            let outer_r = 5.8_f32;
            let mut pts = Vec::with_capacity(18);
            // Outer arc from -55 deg to +155 deg
            for step in 0_u8..=10 {
                let t = f32::from(step) / 10.0;
                let a = -0.95 + t * 3.65;
                let (sin, cos) = a.sin_cos();
                pts.push(p(cos * outer_r, sin * outer_r));
            }
            // Inner cutout arc returning back
            let offset_x = 2.4_f32;
            let offset_y = -1.6_f32;
            let cut_r = 4.6_f32;
            for step in (0_u8..=8).rev() {
                let t = f32::from(step) / 8.0;
                let a = -0.35 + t * 2.55;
                let (sin, cos) = a.sin_cos();
                pts.push(p(offset_x + cos * cut_r, offset_y + sin * cut_r));
            }
            painter.add(egui::Shape::closed_line(pts, s));
        }
        ToolbarIcon::ThemeAuto => {
            painter.circle_stroke(center, 5.6, s);
            // Fill left semicircle to represent Auto Light/Dark
            let mut semi = Vec::with_capacity(14);
            for step in 0_u8..=12 {
                let t = f32::from(step) / 12.0;
                let a = std::f32::consts::FRAC_PI_2 + t * std::f32::consts::PI;
                let (sin, cos) = a.sin_cos();
                semi.push(p(cos * 5.0, sin * 5.0));
            }
            painter.add(egui::Shape::convex_polygon(semi, color, egui::Stroke::NONE));
        }
        ToolbarIcon::Settings => {
            painter.circle_stroke(center, 2.3, s);
            painter.circle_stroke(center, 4.7, thin);
            for i in 0_u8..8 {
                let angle = f32::from(i) * std::f32::consts::FRAC_PI_4;
                let (sin, cos) = angle.sin_cos();
                painter.line_segment([p(cos * 4.8, sin * 4.8), p(cos * 6.8, sin * 6.8)], s);
            }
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

/// Compact vector icon toggle button for the session toolbar (`28×26`, `4px` radius).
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
    let w = if has_caret { 34.0 } else { 27.0 };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 25.0), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let pressed = resp.is_pointer_button_down_on();
        let (bg, stroke, fg) = if danger {
            (
                if hovered || pressed {
                    palette.danger
                } else {
                    palette.danger_soft
                },
                egui::Stroke::new(1.0_f32, palette.danger),
                if hovered || pressed {
                    palette.on_accent
                } else {
                    palette.danger
                },
            )
        } else if pressed {
            (
                palette.control_active_bg,
                egui::Stroke::new(1.0_f32, palette.accent),
                palette.text_primary,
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
                egui::Stroke::new(1.0_f32, palette.border_hover),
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
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(21.0, 21.0), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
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
