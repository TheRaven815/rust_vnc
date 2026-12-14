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
    /// Solid primary action fill, always paired with `on_accent`.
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
    /// Floating session toolbar surface (fullscreen).
    pub toolbar_bg: egui::Color32,
}

impl AppPalette {
    /// Terminal board surfaces and amber actions, tuned separately for each mode.
    #[must_use]
    pub const fn for_mode(dark: bool) -> Self {
        if dark {
            Self {
                canvas_bg: egui::Color32::from_rgb(23, 23, 25),
                sidebar_bg: egui::Color32::from_rgb(30, 30, 33),
                topbar_bg: egui::Color32::from_rgb(37, 37, 40),
                card_bg: egui::Color32::from_rgb(35, 35, 38),
                input_bg: egui::Color32::from_rgb(19, 19, 21),
                control_bg: egui::Color32::from_rgb(48, 48, 52),
                control_hover_bg: egui::Color32::from_rgb(61, 61, 66),
                control_active_bg: egui::Color32::from_rgb(72, 72, 78),
                border_subtle: egui::Color32::from_rgb(55, 55, 60),
                card_stroke: egui::Color32::from_rgb(77, 77, 83),
                border_hover: egui::Color32::from_rgb(125, 125, 133),
                text_primary: egui::Color32::from_rgb(250, 249, 244),
                text_secondary: egui::Color32::from_rgb(203, 202, 207),
                text_muted: egui::Color32::from_rgb(172, 171, 180),
                accent: egui::Color32::from_rgb(255, 188, 89),
                accent_solid: egui::Color32::from_rgb(255, 176, 67),
                accent_solid_hover: egui::Color32::from_rgb(255, 198, 113),
                accent_solid_active: egui::Color32::from_rgb(231, 149, 36),
                accent_soft: egui::Color32::from_rgb(68, 50, 30),
                accent_soft_text: egui::Color32::from_rgb(255, 207, 139),
                on_accent: egui::Color32::from_rgb(36, 25, 0),
                success: egui::Color32::from_rgb(98, 212, 163),
                success_soft: egui::Color32::from_rgb(23, 44, 34),
                warning: egui::Color32::from_rgb(255, 205, 110),
                warning_soft: egui::Color32::from_rgb(48, 37, 17),
                danger: egui::Color32::from_rgb(255, 125, 125),
                danger_soft: egui::Color32::from_rgb(54, 24, 27),
                toolbar_bg: egui::Color32::from_rgb(37, 37, 40),
            }
        } else {
            Self {
                canvas_bg: egui::Color32::from_rgb(250, 249, 246),
                sidebar_bg: egui::Color32::from_rgb(243, 242, 239),
                topbar_bg: egui::Color32::from_rgb(238, 236, 232),
                card_bg: egui::Color32::from_rgb(255, 255, 255),
                input_bg: egui::Color32::from_rgb(255, 255, 255),
                control_bg: egui::Color32::WHITE,
                control_hover_bg: egui::Color32::from_rgb(231, 229, 225),
                control_active_bg: egui::Color32::from_rgb(218, 216, 211),
                border_subtle: egui::Color32::from_rgb(222, 220, 215),
                card_stroke: egui::Color32::from_rgb(194, 192, 187),
                border_hover: egui::Color32::from_rgb(127, 124, 119),
                text_primary: egui::Color32::from_rgb(22, 24, 29),
                text_secondary: egui::Color32::from_rgb(84, 89, 102),
                text_muted: egui::Color32::from_rgb(98, 96, 93),
                accent: egui::Color32::from_rgb(138, 71, 0),
                accent_solid: egui::Color32::from_rgb(153, 74, 0),
                accent_solid_hover: egui::Color32::from_rgb(128, 60, 0),
                accent_solid_active: egui::Color32::from_rgb(107, 49, 0),
                accent_soft: egui::Color32::from_rgb(255, 231, 190),
                accent_soft_text: egui::Color32::from_rgb(112, 55, 0),
                on_accent: egui::Color32::from_rgb(255, 255, 255),
                success: egui::Color32::from_rgb(26, 127, 78),
                success_soft: egui::Color32::from_rgb(226, 244, 234),
                warning: egui::Color32::from_rgb(136, 86, 7),
                warning_soft: egui::Color32::from_rgb(252, 241, 214),
                danger: egui::Color32::from_rgb(201, 48, 48),
                danger_soft: egui::Color32::from_rgb(252, 229, 229),
                toolbar_bg: egui::Color32::from_rgb(255, 255, 255),
            }
        }
    }
}

/// Installs the desktop typography, geometry, and resolved palette in each window.
pub fn apply_theme(ctx: &egui::Context, dark: bool) -> AppPalette {
    let palette = AppPalette::for_mode(dark);
    let mut style = (*ctx.global_style()).clone();

    // 1. Crisp, balanced desktop typography scale
    style.text_styles = [
        (egui::TextStyle::Small, egui::FontId::proportional(12.5)),
        (egui::TextStyle::Body, egui::FontId::proportional(14.0)),
        (egui::TextStyle::Button, egui::FontId::proportional(14.0)),
        (egui::TextStyle::Monospace, egui::FontId::monospace(14.0)),
        (egui::TextStyle::Heading, egui::FontId::proportional(18.0)),
    ]
    .into();

    // 2. Refined compact desktop spacing & hit targets
    style.spacing.interact_size = egui::vec2(32.0, 24.0);
    style.spacing.button_padding = egui::vec2(8.0, 3.0);
    style.spacing.item_spacing = egui::vec2(6.0, 4.0);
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
    visuals.weak_text_color = Some(palette.text_muted);
    visuals.hyperlink_color = palette.accent;
    visuals.warn_fg_color = palette.warning;
    visuals.error_fg_color = palette.danger;

    visuals.panel_fill = palette.canvas_bg;
    visuals.window_fill = palette.card_bg;
    visuals.window_stroke = egui::Stroke::new(1.0_f32, palette.card_stroke);
    visuals.extreme_bg_color = palette.input_bg;
    visuals.faint_bg_color = palette.sidebar_bg;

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

    visuals.window_corner_radius = egui::CornerRadius::same(10);
    visuals.menu_corner_radius = egui::CornerRadius::same(7);

    let radius = egui::CornerRadius::same(5);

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
    ctx.set_global_style(style);
    palette
}

/// Share font bytes across windows and retain egui's fallback glyphs.
pub fn configure_fonts(ctx: &egui::Context) {
    use egui::FontFamily::{Monospace, Proportional};
    use std::sync::{Arc, OnceLock};

    static FONTS: OnceLock<egui::FontDefinitions> = OnceLock::new();
    let fonts = FONTS.get_or_init(|| {
        let mut fonts = egui::FontDefinitions::default();
        let mut install = |family, paths: &[&str], weight| {
            for &path in paths {
                let Ok(bytes) = std::fs::read(path) else {
                    continue;
                };
                let mut font = egui::FontData::from_owned(bytes);
                // Static faces already carry their own weight. Variable faces use wght.
                font.tweak.coords.push(b"wght", weight);
                fonts.font_data.insert(path.to_owned(), Arc::new(font));
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .insert(0, path.to_owned());
                break;
            }
        };
        #[cfg(windows)]
        if let Some(windows) = std::env::var_os("WINDIR") {
            let dir = std::path::PathBuf::from(windows).join("Fonts");
            let file = |name: &str| dir.join(name).to_string_lossy().into_owned();
            install(
                Proportional,
                &[&file("seguisb.ttf"), &file("segoeui.ttf")],
                600.0,
            );
            install(
                Monospace,
                &[&file("CascadiaMono.ttf"), &file("consolab.ttf")],
                520.0,
            );
        }
        #[cfg(target_os = "macos")]
        {
            install(Proportional, &["/System/Library/Fonts/SFNS.ttf"], 550.0);
            install(Monospace, &["/System/Library/Fonts/SFNSMono.ttf"], 520.0);
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            install(
                Proportional,
                &[
                    "/usr/share/fonts/truetype/noto/NotoSans-Medium.ttf",
                    "/usr/share/fonts/noto/NotoSans-Medium.ttf",
                    "/usr/share/fonts/truetype/ubuntu/Ubuntu-M.ttf",
                ],
                550.0,
            );
            install(
                Monospace,
                &[
                    "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Medium.ttf",
                    "/usr/share/fonts/TTF/JetBrainsMono-Medium.ttf",
                ],
                520.0,
            );
        }
        fonts
    });
    ctx.set_fonts(fonts.clone());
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
            let stroke = if response.has_focus() {
                egui::Stroke::new(1.0, ui.visuals().selection.stroke.color)
            } else {
                stroke
            };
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
            painter.galley_with_override_text_color(text_pos, galley, fg);
        }

        response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, &self.text));
        response
    }
}

/// Primary accent CTA button — use sparingly (1 main CTA per screen/dialog).
#[must_use]
pub fn primary_button(palette: &AppPalette, text: impl Into<String>) -> StyledButton {
    StyledButton {
        text: text.into(),
        font_size: 14.0,
        strong: true,
        icon: None,
        min_size: egui::vec2(0.0, 30.0),
        padding: egui::vec2(11.0, 4.0),
        radius: 6.0,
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
        font_size: 13.0,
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
        font_size: 13.0,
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
        font_size: 13.0,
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
            font_size: 13.0,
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
            font_size: 13.0,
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
            font_size: 13.0,
            strong: true,
            icon: None,
            min_size: egui::vec2(0.0, 25.0),
            padding: egui::vec2(8.0, 3.0),
            radius: 4.0,
            fill_inactive: palette.accent_soft,
            fill_hovered: palette.accent_soft,
            fill_active: palette.accent_soft,
            stroke_inactive: egui::Stroke::NONE,
            stroke_hovered: egui::Stroke::NONE,
            stroke_active: egui::Stroke::NONE,
            text_inactive: palette.accent_soft_text,
            text_hovered: palette.accent_soft_text,
            text_active: palette.accent_soft_text,
        }
    } else {
        StyledButton {
            text: text.into(),
            font_size: 13.0,
            strong: false,
            icon: None,
            min_size: egui::vec2(0.0, 25.0),
            padding: egui::vec2(8.0, 3.0),
            radius: 4.0,
            fill_inactive: egui::Color32::TRANSPARENT,
            fill_hovered: palette.control_hover_bg,
            fill_active: palette.control_active_bg,
            stroke_inactive: egui::Stroke::NONE,
            stroke_hovered: egui::Stroke::NONE,
            stroke_active: egui::Stroke::NONE,
            text_inactive: palette.text_primary,
            text_hovered: palette.text_primary,
            text_active: palette.text_primary,
        }
    }
}

/// A shared tab with a persistent baseline, including in keyboard navigation.
pub fn board_tab(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    selected: bool,
    label: &str,
) -> egui::Response {
    let color = if selected {
        pal.accent
    } else {
        pal.text_secondary
    };
    let response = ui
        .add(
            egui::Button::selectable(selected, egui::RichText::new(label).color(color))
                .frame_when_inactive(false)
                .fill(egui::Color32::TRANSPARENT)
                .min_size(egui::vec2(0.0, 26.0))
                .truncate(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if selected || response.hovered() || response.has_focus() {
        let r = response.rect.shrink2(egui::vec2(4.0, 1.0));
        ui.painter()
            .hline(r.x_range(), r.bottom(), egui::Stroke::new(2.0, color));
    }
    response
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
    icon_toolbar_button(ui, palette, icon, active, false, badge_dot, tooltip)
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
    navigation_row(ui, palette, selected, label, Some(count))
}

/// A flat navigation row, with optional right-aligned count.
pub fn navigation_row(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    selected: bool,
    label: &str,
    count: Option<usize>,
) -> egui::Response {
    let avail_w = ui.available_width().max(120.0);
    let desired = egui::vec2(avail_w, 25.0);
    let (rect, response) = ui.allocate_exact_size(desired, egui::Sense::click());
    let response = response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(label);
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, label)
    });

    if ui.is_rect_visible(rect) {
        let hovered = response.hovered();
        let pressed = response.is_pointer_button_down_on();
        let (bg, text_col, count_col) = if selected {
            (
                palette.accent_soft,
                palette.text_primary,
                palette.text_primary,
            )
        } else if pressed {
            (
                palette.control_active_bg,
                palette.text_primary,
                palette.text_primary,
            )
        } else if hovered {
            (
                palette.control_hover_bg,
                palette.text_primary,
                palette.text_secondary,
            )
        } else {
            (
                egui::Color32::TRANSPARENT,
                palette.text_secondary,
                palette.text_muted,
            )
        };

        let painter = ui.painter();
        let border = if response.has_focus() {
            egui::Stroke::new(1.5, palette.accent)
        } else {
            egui::Stroke::NONE
        };
        painter.rect(rect, 2.0, bg, border, egui::StrokeKind::Inside);

        let count = count.map(|count| {
            painter.layout_no_wrap(count.to_string(), egui::FontId::monospace(12.0), count_col)
        });
        let text_width =
            (rect.width() - 22.0 - count.as_ref().map_or(0.0, |count| count.size().x)).max(1.0);
        let mut label = egui::RichText::new(label).size(13.0);
        if selected {
            label = label.strong();
        }
        let label = egui::WidgetText::from(label).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            text_width,
            egui::TextStyle::Button,
        );
        let text_pos = egui::pos2(rect.left() + 8.0, rect.center().y - label.size().y * 0.5);
        painter.galley_with_override_text_color(text_pos, label, text_col);

        if let Some(count) = count {
            let pos = egui::pos2(
                rect.right() - 8.0 - count.size().x,
                rect.center().y - count.size().y * 0.5,
            );
            painter.galley(pos, count, count_col);
        }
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
    let desired = egui::vec2(avail_w, 25.0);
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
            egui::FontId::proportional(13.0),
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
            .small()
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
            ui.add(egui::Label::new(egui::RichText::new(text).small().color(fg)).extend());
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
    /// Launch a connection.
    Launch,
    /// Quick connection parameters.
    Sliders,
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
    /// Record circle / active dot (screen recorder).
    Record,
    /// Speaker with sound wave (audio active).
    AudioOn,
    /// Speaker with mute slash (audio off/muted).
    AudioOff,
    /// IEC power symbol (XVP remote power).
    Power,
    /// Circle `i` (session telemetry & About).
    Info,
    /// Horizontal ellipsis (additional tools).
    More,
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
    let stroke = egui::Stroke::new(1.5, color);
    let p = |dx: f32, dy: f32| egui::pos2(center.x + dx, center.y + dy);
    let line = |[x1, y1]: [f32; 2], [x2, y2]: [f32; 2]| {
        painter.line_segment([p(x1, y1), p(x2, y2)], stroke)
    };
    let path = |points: &[[f32; 2]]| {
        painter.add(egui::Shape::line(
            points.iter().map(|&[x, y]| p(x, y)).collect(),
            stroke,
        ));
    };
    let outline = |points: &[[f32; 2]]| {
        painter.add(egui::Shape::closed_line(
            points.iter().map(|&[x, y]| p(x, y)).collect(),
            stroke,
        ));
    };
    let curve = |points: [[f32; 2]; 4]| {
        painter.add(egui::epaint::CubicBezierShape::from_points_stroke(
            points.map(|[x, y]| p(x, y)),
            false,
            egui::Color32::TRANSPARENT,
            stroke,
        ));
    };

    match icon {
        ToolbarIcon::Launch => {
            line([-5.0, 5.0], [5.0, -5.0]);
            path(&[[-4.0, -5.0], [5.0, -5.0], [5.0, 4.0]]);
        }
        ToolbarIcon::Sliders => {
            for (x, y) in [(-2.5, -3.5), (2.5, 3.5)] {
                line([-6.0, y], [x - 2.0, y]);
                line([x + 2.0, y], [6.0, y]);
                painter.circle_stroke(p(x, y), 2.0, stroke);
            }
        }
        ToolbarIcon::Pin => {
            outline(&[
                [-3.5, -6.0],
                [3.5, -6.0],
                [2.5, -2.0],
                [4.5, 0.5],
                [4.5, 1.5],
                [-4.5, 1.5],
                [-4.5, 0.5],
                [-2.5, -2.0],
            ]);
            line([0.0, 1.5], [0.0, 6.5]);
        }
        ToolbarIcon::ChevronUp => path(&[[-4.0, 2.0], [0.0, -2.0], [4.0, 2.0]]),
        ToolbarIcon::ChevronDown => path(&[[-4.0, -2.0], [0.0, 2.0], [4.0, -2.0]]),
        ToolbarIcon::ChevronRight => path(&[[-2.0, -4.0], [2.0, 0.0], [-2.0, 4.0]]),
        ToolbarIcon::More => {
            for x in [-5.0, 0.0, 5.0] {
                painter.circle_filled(p(x, 0.0), 1.1, color);
            }
        }
        ToolbarIcon::Sun => {
            painter.circle_stroke(center, 3.0, stroke);
            for i in 0_u8..8 {
                let angle = f32::from(i) * std::f32::consts::FRAC_PI_4;
                let (sin, cos) = angle.sin_cos();
                line([cos * 5.2, sin * 5.2], [cos * 6.7, sin * 6.7]);
            }
        }
        ToolbarIcon::Moon => {
            let top = [0.5, -6.0];
            let bottom_left = [-4.0, 5.0];
            let right = [6.0, 1.0];
            curve([top, [-5.5, -6.5], [-8.5, 1.3], bottom_left]);
            curve([bottom_left, [0.0, 8.0], [5.5, 5.7], right]);
            curve([right, [1.6, 3.0], [-2.0, -1.6], top]);
        }
        ToolbarIcon::ThemeAuto => {
            painter.circle_stroke(center, 6.0, stroke);
            // Fill left semicircle to represent Auto Light/Dark
            let mut semi = Vec::with_capacity(14);
            for step in 0_u8..=12 {
                let t = f32::from(step) / 12.0;
                let a = std::f32::consts::FRAC_PI_2 + t * std::f32::consts::PI;
                let (sin, cos) = a.sin_cos();
                semi.push(p(cos * 6.0, sin * 6.0));
            }
            painter.add(egui::Shape::convex_polygon(semi, color, egui::Stroke::NONE));
        }
        ToolbarIcon::Settings => {
            painter.circle_stroke(center, 2.1, stroke);
            let mut teeth = Vec::with_capacity(24);
            for tooth in 0_u8..6 {
                let angle = f32::from(tooth) * std::f32::consts::TAU / 6.0;
                for (offset, radius) in [(-0.52, 5.1), (-0.21, 6.6), (0.21, 6.6), (0.52, 5.1)] {
                    let (sin, cos) = (angle + offset).sin_cos();
                    teeth.push(p(sin * radius, -cos * radius));
                }
            }
            painter.add(egui::Shape::closed_line(teeth, stroke));
        }
        ToolbarIcon::Fullscreen => {
            for x in [-1.0, 1.0] {
                for y in [-1.0, 1.0] {
                    path(&[[x * 2.0, y * 6.5], [x * 6.5, y * 6.5], [x * 6.5, y * 2.0]]);
                }
            }
        }
        ToolbarIcon::Scale => {
            painter.circle_stroke(p(-1.7, -1.7), 4.6, stroke);
            line([1.7, 1.7], [6.4, 6.4]);
        }
        ToolbarIcon::Quality => {
            for (x, top) in [(-5.0, 2.0), (0.0, -1.5), (5.0, -5.5)] {
                line([x, 5.5], [x, top]);
            }
        }
        ToolbarIcon::SpecialKeys => {
            let r = egui::Rect::from_center_size(center, egui::vec2(13.0, 13.0));
            painter.rect_stroke(r, 2.5, stroke, egui::StrokeKind::Inside);
            line([-2.5, 0.0], [2.5, 0.0]);
            line([0.0, -2.5], [0.0, 2.5]);
        }
        ToolbarIcon::ViewOnly => {
            curve([[-6.7, 0.0], [-2.9, -5.8], [2.9, -5.8], [6.7, 0.0]]);
            curve([[6.7, 0.0], [2.9, 5.8], [-2.9, 5.8], [-6.7, 0.0]]);
            painter.circle_filled(center, 1.6, color);
        }
        ToolbarIcon::Monitors => {
            let front = egui::Rect::from_min_max(p(-3.0, -2.5), p(7.0, 4.5));
            path(&[
                [-5.4, 1.0],
                [-6.7, 1.0],
                [-6.7, -5.5],
                [2.7, -5.5],
                [2.7, -4.5],
            ]);
            painter.rect_stroke(front, 1.5, stroke, egui::StrokeKind::Middle);
            line([2.0, 4.5], [2.0, 6.5]);
            line([0.0, 6.5], [4.0, 6.5]);
        }
        ToolbarIcon::Clipboard => {
            path(&[
                [-2.5, -4.5],
                [-4.5, -4.5],
                [-5.5, -3.5],
                [-5.5, 5.5],
                [-4.5, 6.5],
                [4.5, 6.5],
                [5.5, 5.5],
                [5.5, -3.5],
                [4.5, -4.5],
                [2.5, -4.5],
            ]);
            let clip = egui::Rect::from_min_max(p(-2.5, -6.5), p(2.5, -3.0));
            painter.rect_stroke(clip, 1.0, stroke, egui::StrokeKind::Middle);
            line([-2.5, 0.5], [2.5, 0.5]);
            line([-2.5, 3.3], [1.0, 3.3]);
        }
        ToolbarIcon::Cursor => outline(&[
            [-4.5, -6.5],
            [5.5, 1.5],
            [1.7, 2.0],
            [3.4, 5.5],
            [1.2, 6.6],
            [-0.8, 3.0],
            [-4.0, 5.4],
        ]),
        ToolbarIcon::Record => {
            painter.circle_stroke(center, 6.0, stroke);
            painter.circle_filled(center, 2.6, color);
        }
        ToolbarIcon::AudioOn | ToolbarIcon::AudioOff => {
            outline(&[
                [-6.5, -2.1],
                [-3.5, -2.1],
                [0.0, -5.3],
                [0.0, 5.3],
                [-3.5, 2.1],
                [-6.5, 2.1],
            ]);
            if matches!(icon, ToolbarIcon::AudioOn) {
                curve([[2.7, -2.8], [4.4, -1.3], [4.4, 1.3], [2.7, 2.8]]);
                curve([[4.9, -4.8], [7.6, -2.1], [7.6, 2.1], [4.9, 4.8]]);
            } else {
                line([2.7, -2.0], [6.7, 2.0]);
                line([6.7, -2.0], [2.7, 2.0]);
            }
        }
        ToolbarIcon::Power => {
            curve([[-3.7, -4.1], [-8.0, -1.2], [-5.9, 6.3], [0.0, 6.3]]);
            curve([[0.0, 6.3], [5.9, 6.3], [8.0, -1.2], [3.7, -4.1]]);
            line([0.0, -6.7], [0.0, -0.4]);
        }
        ToolbarIcon::Info => {
            painter.circle_stroke(center, 6.2, stroke);
            painter.circle_filled(p(0.0, -2.6), 0.9, color);
            line([0.0, 0.0], [0.0, 3.3]);
        }
        ToolbarIcon::Disconnect => {
            line([-4.8, -4.8], [4.8, 4.8]);
            line([4.8, -4.8], [-4.8, 4.8]);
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

/// Compact square vector icon button for the session toolbar and application header.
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
    id_salt: impl egui::AsIdSalt,
    palette: &AppPalette,
    icon: ToolbarIcon,
    active: bool,
    danger: bool,
    tooltip: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    if egui::containers::menu::is_in_menu(ui) {
        use egui::containers::menu::{MenuConfig, SubMenuButton};
        SubMenuButton::from_button(
            egui::Button::selectable(active, tooltip).right_text(SubMenuButton::arrow_atom(None)),
        )
        .config(MenuConfig::new().close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside))
        .ui(ui, add_contents);
        return;
    }
    let popup_id = ui.make_persistent_id(id_salt);
    let is_open = egui::Popup::is_id_open(ui.ctx(), popup_id);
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
    egui::Popup::menu(&resp)
        .id(popup_id)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_min_width(195.0);
            add_contents(ui);
        });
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
    let width = if has_caret { 32.0 } else { 26.0 };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, 24.0), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), tooltip));
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let pressed = resp.is_pointer_button_down_on();
        let (bg, fg) = if danger {
            (
                if hovered || pressed {
                    palette.danger_soft
                } else {
                    egui::Color32::TRANSPARENT
                },
                if hovered || pressed || active {
                    palette.danger
                } else {
                    palette.text_secondary
                },
            )
        } else if pressed {
            (palette.control_active_bg, palette.text_primary)
        } else if active {
            (palette.accent_soft, palette.accent_soft_text)
        } else if hovered {
            (palette.control_hover_bg, palette.text_primary)
        } else {
            (egui::Color32::TRANSPARENT, palette.text_secondary)
        };

        let painter = ui.painter();
        let stroke = if resp.has_focus() {
            egui::Stroke::new(
                1.5,
                if danger {
                    palette.danger
                } else {
                    palette.accent
                },
            )
        } else {
            egui::Stroke::NONE
        };
        painter.rect(rect, 4.0, bg, stroke, egui::StrokeKind::Inside);

        let icon_center = if has_caret {
            egui::pos2(rect.left() + 11.0, rect.center().y)
        } else {
            rect.center()
        };
        paint_toolbar_icon(painter, icon_center, icon, fg);

        if has_caret {
            let cx = rect.right() - 7.0;
            let cy = rect.center().y;
            painter.add(egui::Shape::line(
                vec![
                    egui::pos2(cx - 2.6, cy - 1.3),
                    egui::pos2(cx, cy + 1.3),
                    egui::pos2(cx + 2.6, cy - 1.3),
                ],
                egui::Stroke::new(1.25, fg),
            ));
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
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(22.0, 24.0), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), tooltip));
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        let (bg, fg) = if hovered && danger_hover {
            (palette.danger_soft, palette.danger)
        } else if hovered {
            (palette.control_hover_bg, palette.text_primary)
        } else {
            (egui::Color32::TRANSPARENT, palette.text_secondary)
        };
        let stroke = if resp.has_focus() {
            egui::Stroke::new(1.5, palette.accent)
        } else {
            egui::Stroke::NONE
        };
        ui.painter()
            .rect(rect, 4.0, bg, stroke, egui::StrokeKind::Inside);
        paint_toolbar_icon(ui.painter(), rect.center(), icon, fg);
    }
    resp.on_hover_text(tooltip)
}
