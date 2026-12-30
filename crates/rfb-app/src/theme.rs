//! Light and dark palettes, typography and the small set of controls every screen shares.
//!
//! One control height, one corner radius and one accent color. Screens compose the helpers in
//! this file instead of styling widgets themselves.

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

/// Height of buttons, text fields and drop-downs.
pub const CONTROL_HEIGHT: f32 = 28.0;
/// Corner radius of buttons, fields and rows.
const RADIUS: u8 = 5;
/// Corner radius of cards.
const CARD_RADIUS: u8 = 8;
/// Width of the control column in a form row.
const CONTROL_COLUMN: f32 = 230.0;
/// Font family used for titles and other emphasized text.
const SEMIBOLD: &str = "semibold";
/// Font family used for names in lists.
const MEDIUM: &str = "medium";
/// Font family that holds the icons.
const ICONS: &str = "icons";

/// Semantic colors shared by every window.
#[derive(Debug, Clone, Copy)]
pub struct AppPalette {
    /// Main content background.
    pub canvas_bg: egui::Color32,
    /// Navigation, tab strip and other chrome next to the content.
    pub sidebar_bg: egui::Color32,
    /// Dialogs, menus and floating windows.
    pub card_bg: egui::Color32,
    /// Text input background.
    pub input_bg: egui::Color32,
    /// Button and drop-down background.
    pub control_bg: egui::Color32,
    /// Hovered control.
    pub control_hover_bg: egui::Color32,
    /// Pressed control.
    pub control_active_bg: egui::Color32,
    /// Row, menu entry or icon under the pointer.
    pub row_hover: egui::Color32,
    /// Selected row.
    pub row_selected: egui::Color32,
    /// Divider lines.
    pub border_subtle: egui::Color32,
    /// Outline of controls, menus and dialogs.
    pub card_stroke: egui::Color32,
    /// Outline of a hovered control.
    pub border_hover: egui::Color32,
    /// Body text and titles.
    pub text_primary: egui::Color32,
    /// Descriptions and secondary columns.
    pub text_secondary: egui::Color32,
    /// Captions, counts and placeholders.
    pub text_muted: egui::Color32,
    /// Focus outline, links and selected marks.
    pub accent: egui::Color32,
    /// Primary button fill, always paired with `on_accent`.
    pub accent_solid: egui::Color32,
    /// Hovered primary button fill.
    pub accent_solid_hover: egui::Color32,
    /// Pressed primary button fill.
    pub accent_solid_active: egui::Color32,
    /// Selected text and selected list entries.
    pub accent_soft: egui::Color32,
    /// Text on `accent_solid`.
    pub on_accent: egui::Color32,
    /// Encrypted, running or finished.
    pub success: egui::Color32,
    /// Background of a success message.
    pub success_soft: egui::Color32,
    /// Needs attention.
    pub warning: egui::Color32,
    /// Background of a warning message.
    pub warning_soft: egui::Color32,
    /// Errors and destructive actions.
    pub danger: egui::Color32,
    /// Background of an error message.
    pub danger_soft: egui::Color32,
}

impl AppPalette {
    /// Neutral greys with a single blue accent, tuned separately for each mode.
    #[must_use]
    pub const fn for_mode(dark: bool) -> Self {
        const fn rgb(hex: u32) -> egui::Color32 {
            let [_, r, g, b] = hex.to_be_bytes();
            egui::Color32::from_rgb(r, g, b)
        }
        if dark {
            Self {
                canvas_bg: rgb(0x001F_1F1F),
                sidebar_bg: rgb(0x0018_1818),
                card_bg: rgb(0x0025_2526),
                input_bg: rgb(0x002A_2A2A),
                control_bg: rgb(0x0031_3131),
                control_hover_bg: rgb(0x003A_3A3A),
                control_active_bg: rgb(0x0044_4444),
                row_hover: rgb(0x002C_2C2D),
                row_selected: rgb(0x0037_3738),
                border_subtle: rgb(0x002E_2E2E),
                card_stroke: rgb(0x0040_4040),
                border_hover: rgb(0x0059_5959),
                text_primary: rgb(0x00E1_E1E1),
                text_secondary: rgb(0x00AB_ABAB),
                text_muted: rgb(0x0091_9191),
                accent: rgb(0x004D_AAFC),
                accent_solid: rgb(0x0000_71C7),
                accent_solid_hover: rgb(0x000F_7FD6),
                accent_solid_active: rgb(0x0000_62AD),
                accent_soft: rgb(0x0026_4F78),
                on_accent: rgb(0x00FF_FFFF),
                success: rgb(0x0062_C48A),
                success_soft: rgb(0x0021_3329),
                warning: rgb(0x00DB_AD4E),
                warning_soft: rgb(0x0037_2F1E),
                danger: rgb(0x00F4_8480),
                danger_soft: rgb(0x0040_2525),
            }
        } else {
            Self {
                canvas_bg: rgb(0x00FF_FFFF),
                sidebar_bg: rgb(0x00F6_F6F6),
                card_bg: rgb(0x00FF_FFFF),
                input_bg: rgb(0x00FF_FFFF),
                control_bg: rgb(0x00F7_F7F7),
                control_hover_bg: rgb(0x00EE_EEEE),
                control_active_bg: rgb(0x00E2_E2E2),
                row_hover: rgb(0x00EF_EFEF),
                row_selected: rgb(0x00E4_E4E4),
                border_subtle: rgb(0x00E6_E6E6),
                card_stroke: rgb(0x00D0_D0D0),
                border_hover: rgb(0x00AE_AEAE),
                text_primary: rgb(0x0022_2222),
                text_secondary: rgb(0x0056_5656),
                text_muted: rgb(0x0069_6969),
                accent: rgb(0x0000_5FB8),
                accent_solid: rgb(0x0000_5FB8),
                accent_solid_hover: rgb(0x0000_54A3),
                accent_solid_active: rgb(0x0000_488C),
                accent_soft: rgb(0x00CC_E4F9),
                on_accent: rgb(0x00FF_FFFF),
                success: rgb(0x001B_7A48),
                success_soft: rgb(0x00E8_F4ED),
                warning: rgb(0x008A_5A00),
                warning_soft: rgb(0x00FB_F3E0),
                danger: rgb(0x00BF_2F2F),
                danger_soft: rgb(0x00FB_EBEB),
            }
        }
    }
}

/// Installs typography, spacing and the resolved palette in one window.
pub fn apply_theme(ctx: &egui::Context, dark: bool) -> AppPalette {
    let palette = AppPalette::for_mode(dark);
    let mut style = (*ctx.global_style()).clone();

    style.text_styles = [
        (egui::TextStyle::Small, egui::FontId::proportional(11.5)),
        (egui::TextStyle::Body, egui::FontId::proportional(13.0)),
        (egui::TextStyle::Button, egui::FontId::proportional(13.0)),
        (egui::TextStyle::Monospace, egui::FontId::monospace(12.5)),
        (egui::TextStyle::Heading, egui::FontId::proportional(16.0)),
    ]
    .into();

    style.spacing.interact_size = egui::vec2(32.0, CONTROL_HEIGHT);
    style.spacing.button_padding = egui::vec2(10.0, 3.0);
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.menu_margin = egui::Margin::same(4);
    style.spacing.window_margin = egui::Margin::same(16);
    style.spacing.combo_height = 280.0;
    style.spacing.indent = 16.0;
    style.spacing.icon_width = 14.0;
    style.spacing.icon_spacing = 8.0;
    style.spacing.slider_rail_height = 3.0;
    style.spacing.scroll.bar_width = 8.0;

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
    visuals.window_stroke = egui::Stroke::new(1.0, palette.card_stroke);
    visuals.extreme_bg_color = palette.input_bg;
    visuals.faint_bg_color = palette.sidebar_bg;
    visuals.selection.bg_fill = palette.accent_soft;
    visuals.selection.stroke = egui::Stroke::new(1.0, palette.accent);

    let shadow = egui::Shadow {
        offset: [0, 4],
        blur: 20,
        spread: 0,
        color: egui::Color32::from_black_alpha(if dark { 110 } else { 34 }),
    };
    visuals.window_shadow = shadow;
    visuals.popup_shadow = shadow;
    visuals.window_corner_radius = egui::CornerRadius::same(8);
    visuals.menu_corner_radius = egui::CornerRadius::same(7);
    visuals.handle_shape = egui::style::HandleShape::Circle;

    for (widget, fill, border) in [
        (
            &mut visuals.widgets.noninteractive,
            palette.sidebar_bg,
            palette.border_subtle,
        ),
        (
            &mut visuals.widgets.inactive,
            palette.control_bg,
            palette.card_stroke,
        ),
        (
            &mut visuals.widgets.hovered,
            palette.control_hover_bg,
            palette.border_hover,
        ),
        (
            &mut visuals.widgets.active,
            palette.control_active_bg,
            palette.border_hover,
        ),
        (
            &mut visuals.widgets.open,
            palette.control_hover_bg,
            palette.border_hover,
        ),
    ] {
        widget.bg_fill = fill;
        widget.weak_bg_fill = fill;
        widget.bg_stroke = egui::Stroke::new(1.0, border);
        widget.fg_stroke = egui::Stroke::new(1.0, palette.text_primary);
        widget.corner_radius = egui::CornerRadius::same(RADIUS);
        widget.expansion = 0.0;
    }

    style.visuals = visuals;
    ctx.set_global_style(style);
    palette
}

/// Installs the bundled interface and icon fonts. The platform's own font stays behind them for
/// scripts they do not cover.
#[allow(clippy::too_many_lines)]
pub fn configure_fonts(ctx: &egui::Context) {
    use egui::FontFamily::{Monospace, Proportional};
    use std::sync::{Arc, OnceLock};

    static FONTS: OnceLock<egui::FontDefinitions> = OnceLock::new();
    let fonts = FONTS.get_or_init(|| {
        let mut fonts = egui::FontDefinitions::default();
        let semibold = egui::FontFamily::Name(SEMIBOLD.into());
        // Text in this family must stay readable when no matching system font is found.
        fonts
            .families
            .insert(semibold.clone(), fonts.families[&Proportional].clone());
        fonts.families.insert(
            egui::FontFamily::Name(MEDIUM.into()),
            fonts.families[&Proportional].clone(),
        );
        // Static faces already carry their own weight. Variable faces use wght.
        let mut install = |family: egui::FontFamily, weight: f32, paths: &[&str]| {
            for &path in paths {
                let Ok(bytes) = std::fs::read(path) else {
                    continue;
                };
                let name = format!("{path}#{weight}");
                let mut font = egui::FontData::from_owned(bytes);
                font.tweak.coords.push(b"wght", weight);
                if cfg!(windows) && family != Monospace {
                    // Segoe UI has a tall ascent, which puts text below the middle of a line.
                    font.tweak.y_offset_factor = -0.06;
                }
                fonts.font_data.insert(name.clone(), Arc::new(font));
                fonts.families.entry(family).or_default().insert(0, name);
                break;
            }
        };
        #[cfg(windows)]
        if let Some(windows) = std::env::var_os("WINDIR") {
            let dir = std::path::PathBuf::from(windows).join("Fonts");
            let file = |name: &str| dir.join(name).to_string_lossy().into_owned();
            install(Proportional, 400.0, &[&file("segoeui.ttf")]);
            install(
                semibold,
                600.0,
                &[&file("seguisb.ttf"), &file("segoeuib.ttf")],
            );
            install(
                Monospace,
                400.0,
                &[&file("CascadiaMono.ttf"), &file("consola.ttf")],
            );
        }
        #[cfg(target_os = "macos")]
        {
            install(Proportional, 400.0, &["/System/Library/Fonts/SFNS.ttf"]);
            install(semibold, 600.0, &["/System/Library/Fonts/SFNS.ttf"]);
            install(Monospace, 400.0, &["/System/Library/Fonts/SFNSMono.ttf"]);
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            install(
                Proportional,
                400.0,
                &[
                    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
                    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
                    "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                ],
            );
            install(
                semibold,
                600.0,
                &[
                    "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf",
                    "/usr/share/fonts/noto/NotoSans-SemiBold.ttf",
                    "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
                    "/usr/share/fonts/truetype/ubuntu/Ubuntu-M.ttf",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
                ],
            );
            install(
                Monospace,
                400.0,
                &[
                    "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
                    "/usr/share/fonts/noto/NotoSansMono-Regular.ttf",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
                ],
            );
        }
        for (family, weight) in [
            (Proportional, 400.0),
            (egui::FontFamily::Name(MEDIUM.into()), 500.0),
            (egui::FontFamily::Name(SEMIBOLD.into()), 600.0),
        ] {
            let name = format!("Inter#{weight}");
            let mut font = egui::FontData::from_static(include_bytes!("../assets/fonts/Inter.ttf"));
            font.tweak.coords.push(b"wght", weight);
            fonts.font_data.insert(name.clone(), Arc::new(font));
            fonts.families.entry(family).or_default().insert(0, name);
        }
        let icons =
            egui::FontData::from_static(include_bytes!("../assets/fonts/Lucide-subset.ttf"));
        fonts.font_data.insert(ICONS.into(), Arc::new(icons));
        fonts
            .families
            .insert(egui::FontFamily::Name(ICONS.into()), vec![ICONS.to_owned()]);
        fonts
    });
    ctx.set_fonts(fonts.clone());
}

/// Emphasized body text, for names and group headings.
#[must_use]
pub fn strong(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).family(egui::FontFamily::Name(SEMIBOLD.into()))
}

/// Slightly emphasized text, for names in lists.
#[must_use]
pub fn medium(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).family(egui::FontFamily::Name(MEDIUM.into()))
}

/// Page and dialog title.
#[must_use]
pub fn title(text: impl Into<String>) -> egui::RichText {
    strong(text).size(16.0)
}

/// Small supporting text.
#[must_use]
pub fn caption(palette: &AppPalette, text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text)
        .size(12.0)
        .color(palette.text_secondary)
}

/// A one pixel divider across the available width.
pub fn hairline(ui: &mut egui::Ui, palette: &AppPalette) {
    let (rect, _) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, palette.border_subtle);
}

fn focus_stroke(palette: &AppPalette) -> egui::Stroke {
    egui::Stroke::new(1.5, palette.accent)
}

/// Push button with explicit resting, hovered, pressed, focused and disabled looks.
#[derive(Debug, Clone)]
pub struct StyledButton {
    text: String,
    icon: Option<Icon>,
    min_size: egui::Vec2,
    padding: f32,
    fill: [egui::Color32; 3],
    border: [egui::Color32; 3],
    color: egui::Color32,
    /// Fill and text while disabled; without it the button keeps its colors.
    disabled: Option<(egui::Color32, egui::Color32)>,
    focus: egui::Color32,
}

impl StyledButton {
    fn new(
        palette: &AppPalette,
        text: String,
        fill: [egui::Color32; 3],
        border: [egui::Color32; 3],
        color: egui::Color32,
    ) -> Self {
        Self {
            text,
            icon: None,
            min_size: egui::vec2(0.0, CONTROL_HEIGHT),
            padding: 12.0,
            fill,
            border,
            color,
            disabled: None,
            focus: palette.accent,
        }
    }

    /// Overrides the minimum button size `(width, height)`.
    #[must_use]
    pub const fn min_size(mut self, min_size: egui::Vec2) -> Self {
        self.min_size = min_size;
        self
    }

    /// Adds a leading icon.
    #[must_use]
    pub const fn with_icon(mut self, icon: Icon) -> Self {
        self.icon = Some(icon);
        self
    }
}

impl egui::Widget for StyledButton {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        const ICON_WIDTH: f32 = 20.0;
        let padding = self.padding;
        let enabled = ui.is_enabled();
        let icon_width = if self.icon.is_some() { ICON_WIDTH } else { 0.0 };
        // Never grow past the row: a long label is shortened instead of being cut off.
        let row = if ui.layout().main_wrap() {
            ui.max_rect().width()
        } else {
            ui.available_width()
        };
        let text_room = (row.max(self.min_size.x) - padding * 2.0 - icon_width).max(1.0);
        let galley = egui::WidgetText::from(egui::RichText::new(&self.text)).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            text_room,
            egui::TextStyle::Button,
        );
        let content = galley.size().x + icon_width;
        let size = egui::vec2(
            (content + padding * 2.0).max(self.min_size.x),
            (galley.size().y + 6.0).max(self.min_size.y),
        );
        let (rect, mut response) = ui.allocate_exact_size(size, egui::Sense::click());
        if enabled {
            response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
        }
        if ui.is_rect_visible(rect) {
            let state = if response.is_pointer_button_down_on() {
                2
            } else {
                usize::from(response.hovered())
            };
            // egui already fades everything in a disabled `Ui`, so nothing is faded here.
            let (fill, border, color) = match self.disabled {
                Some((fill, color)) if !enabled => (fill, fill, color),
                _ => (self.fill[state], self.border[state], self.color),
            };
            let stroke = if response.has_focus() {
                egui::Stroke::new(1.5, self.focus)
            } else {
                egui::Stroke::new(1.0, border)
            };
            let painter = ui.painter();
            painter.rect(
                rect,
                f32::from(RADIUS),
                fill,
                stroke,
                egui::StrokeKind::Inside,
            );
            let mut x = rect.center().x - content * 0.5;
            if let Some(icon) = self.icon {
                paint_icon(painter, egui::pos2(x + 7.0, rect.center().y), icon, color);
                x += icon_width;
            }
            let pos = egui::pos2(x, rect.center().y - galley.size().y * 0.5);
            painter.galley_with_override_text_color(pos, galley, color);
        }
        response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, enabled, &self.text));
        response
    }
}

/// The main action of a screen or dialog.
#[must_use]
pub fn primary_button(palette: &AppPalette, text: impl Into<String>) -> StyledButton {
    let fill = [
        palette.accent_solid,
        palette.accent_solid_hover,
        palette.accent_solid_active,
    ];
    let mut button = StyledButton::new(palette, text.into(), fill, fill, palette.on_accent);
    // White on a faded accent color cannot be read, above all in the light theme.
    button.disabled = Some((palette.control_active_bg, palette.text_primary));
    button
}

/// Any other action.
#[must_use]
pub fn secondary_button(palette: &AppPalette, text: impl Into<String>) -> StyledButton {
    StyledButton::new(
        palette,
        text.into(),
        [
            palette.control_bg,
            palette.control_hover_bg,
            palette.control_active_bg,
        ],
        [
            palette.card_stroke,
            palette.border_hover,
            palette.border_hover,
        ],
        palette.text_primary,
    )
}

/// Low-priority action without an outline.
#[must_use]
pub fn ghost_button(palette: &AppPalette, text: impl Into<String>) -> StyledButton {
    StyledButton::new(
        palette,
        text.into(),
        [
            egui::Color32::TRANSPARENT,
            palette.row_hover,
            palette.row_selected,
        ],
        [egui::Color32::TRANSPARENT; 3],
        palette.text_primary,
    )
}

/// Choice in a group where one entry is active.
#[must_use]
pub fn toggle_button(
    palette: &AppPalette,
    selected: bool,
    text: impl Into<String>,
) -> StyledButton {
    let mut button = ghost_button(palette, text);
    if selected {
        button.fill[0] = palette.row_selected;
        button.fill[1] = palette.row_selected;
    }
    button
}

/// Destructive action.
#[must_use]
pub fn danger_button(palette: &AppPalette, text: impl Into<String>) -> StyledButton {
    StyledButton::new(
        palette,
        text.into(),
        [palette.control_bg, palette.danger_soft, palette.danger_soft],
        [palette.card_stroke, palette.danger, palette.danger],
        palette.danger,
    )
}

/// Single-line text field with the shared height.
pub fn text_field(ui: &mut egui::Ui, width: f32, edit: egui::TextEdit<'_>) -> egui::Response {
    ui.add_sized(
        [width.max(1.0), CONTROL_HEIGHT],
        edit.align(egui::Align2::LEFT_CENTER)
            .margin(egui::Margin::symmetric(9, 4)),
    )
}

/// Drop-down with the shared height, listing `options` with the text from `label`.
pub fn drop_down<T: PartialEq + Copy, L: Into<String>>(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    id: &str,
    width: f32,
    value: &mut T,
    options: &[T],
    label: impl Fn(T) -> L,
) -> egui::Response {
    let before = *value;
    let mut response = egui::ComboBox::from_id_salt(id)
        .width(width)
        .truncate()
        .popup_style(menu_style.into())
        .icon(|ui, rect, visuals, _| {
            let color = visuals.fg_stroke.color.gamma_multiply(0.7);
            paint_icon_sized(ui.painter(), rect.center(), Icon::ChevronDown, color, 14.0);
        })
        .selected_text(label(before).into())
        .show_ui(ui, |ui| {
            ui.set_min_width(width - 10.0);
            for &option in options {
                let selected = *value == option;
                if menu_row(
                    ui,
                    palette,
                    Some(selected),
                    &label(option).into(),
                    Trailing::None,
                )
                .clicked()
                {
                    *value = option;
                }
            }
        })
        .response;
    if *value != before {
        response.mark_changed();
    }
    response
}

/// Check box for forms and dialogs.
pub fn check(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    value: &mut bool,
    label: &str,
) -> egui::Response {
    const BOX: f32 = 16.0;
    const GAP: f32 = 8.0;
    let enabled = ui.is_enabled();
    let row = if ui.layout().main_wrap() {
        ui.max_rect().width()
    } else {
        ui.available_width()
    };
    let room = (row - BOX - GAP).max(24.0);
    let galley = egui::WidgetText::from(label).into_galley(
        ui,
        Some(egui::TextWrapMode::Wrap),
        room,
        egui::TextStyle::Body,
    );
    let height = (galley.size().y + 8.0).max(26.0);
    let (rect, mut response) = ui.allocate_exact_size(
        egui::vec2(BOX + GAP + galley.size().x, height),
        egui::Sense::click(),
    );
    if response.clicked() {
        *value = !*value;
        response.mark_changed();
    }
    response
        .widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, enabled, *value, label));
    if ui.is_rect_visible(rect) {
        let alpha = if enabled { 1.0 } else { 0.45 };
        let mark = egui::Rect::from_center_size(
            egui::pos2(rect.left() + BOX * 0.5, rect.center().y),
            egui::Vec2::splat(BOX),
        );
        let (fill, border) = if *value {
            (palette.accent_solid, palette.accent_solid)
        } else if response.hovered() {
            (palette.input_bg, palette.text_muted)
        } else {
            (palette.input_bg, palette.border_hover)
        };
        let painter = ui.painter();
        painter.rect(
            mark,
            3.0,
            fill.gamma_multiply(alpha),
            egui::Stroke::new(1.0, border.gamma_multiply(alpha)),
            egui::StrokeKind::Inside,
        );
        if response.has_focus() {
            painter.rect_stroke(
                mark.expand(2.0),
                4.0,
                focus_stroke(palette),
                egui::StrokeKind::Outside,
            );
        }
        if *value {
            let color = palette.on_accent.gamma_multiply(alpha);
            paint_icon_sized(painter, mark.center(), Icon::Check, color, 13.0);
        }
        let pos = egui::pos2(mark.right() + GAP, rect.center().y - galley.size().y * 0.5);
        painter.galley_with_override_text_color(
            pos,
            galley,
            palette.text_primary.gamma_multiply(alpha),
        );
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Wrapping supporting text.
pub fn hint(ui: &mut egui::Ui, pal: &AppPalette, text: &str) {
    ui.add(egui::Label::new(caption(pal, text)).wrap());
}

/// Starts a new group of settings.
pub fn form_group(ui: &mut egui::Ui, heading: &str) {
    ui.add_space(18.0);
    ui.label(strong(heading));
    ui.add_space(2.0);
}

/// Outlined block that holds [`setting_row`]s, [`switch_row`]s and [`block_row`]s.
pub fn card<R>(ui: &mut egui::Ui, pal: &AppPalette, rows: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::NONE
        .stroke(egui::Stroke::new(1.0, pal.border_subtle))
        .corner_radius(CARD_RADIUS)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            rows(ui)
        })
        .inner
}

/// One row of a [`card`] with free content. Rows after the first start with a divider.
pub fn block_row<R>(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    content: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    if ui.min_rect().height() > 1.0 {
        hairline(ui, pal);
    }
    egui::Frame::NONE
        .inner_margin(egui::Margin::symmetric(14, 9))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 6.0;
            content(ui)
        })
        .inner
}

/// Row of a [`card`]: label and description on the left, control on the right.
pub fn setting_row(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    label: &str,
    description: Option<&str>,
    control: impl FnOnce(&mut egui::Ui, f32) -> egui::Response,
) -> egui::Response {
    block_row(ui, pal, |ui| form_row(ui, pal, label, description, control))
}

/// Row of a [`card`] that is turned on or off. The whole row can be clicked.
pub fn switch_row(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    value: &mut bool,
    label: &str,
    description: Option<&str>,
) -> egui::Response {
    const TRACK: egui::Vec2 = egui::vec2(30.0, 18.0);
    let enabled = ui.is_enabled();
    let row = block_row(ui, pal, |ui| {
        let width = ui.available_width();
        ui.horizontal(|ui| {
            let size = egui::vec2(width - TRACK.x - 16.0, CONTROL_HEIGHT);
            ui.allocate_ui_with_layout(
                size,
                egui::Layout::top_down(egui::Align::Min)
                    .with_main_align(egui::Align::Center)
                    .with_main_justify(description.is_none()),
                |ui| {
                    ui.set_width(size.x);
                    ui.spacing_mut().item_spacing.y = 1.0;
                    if description.is_none() {
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(egui::Label::new(label).selectable(false).wrap());
                        });
                    } else {
                        ui.add(egui::Label::new(label).selectable(false).wrap());
                    }
                    if let Some(description) = description {
                        let text = caption(pal, description);
                        ui.add(egui::Label::new(text).selectable(false).wrap());
                    }
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.allocate_exact_size(TRACK, egui::Sense::hover()).0
            })
            .inner
        })
    });
    let id = ui.scope_id().with(("switch", label));
    let mut response = ui.interact(row.response.rect, id, egui::Sense::click());
    if response.clicked() {
        *value = !*value;
        response.mark_changed();
    }
    response
        .widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, enabled, *value, label));
    let track = row.inner;
    let alpha = if enabled { 1.0 } else { 0.45 };
    let on = ui.ctx().animate_bool_responsive(id, *value);
    let off_fill = if response.hovered() {
        pal.border_hover
    } else {
        pal.card_stroke
    };
    let fill = if *value { pal.accent_solid } else { off_fill };
    let painter = ui.painter();
    painter.rect_filled(track, TRACK.y * 0.5, fill.gamma_multiply(alpha));
    let knob = egui::lerp(track.left() + 9.0..=track.right() - 9.0, on);
    painter.circle_filled(
        egui::pos2(knob, track.center().y),
        6.5,
        pal.on_accent.gamma_multiply(alpha),
    );
    if response.has_focus() {
        painter.rect_stroke(
            track.expand(2.0),
            TRACK.y * 0.5 + 2.0,
            focus_stroke(pal),
            egui::StrokeKind::Outside,
        );
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Label on the left, control on the right. Narrow windows place the control below the label.
pub fn form_row(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    label: &str,
    description: Option<&str>,
    control: impl FnOnce(&mut egui::Ui, f32) -> egui::Response,
) -> egui::Response {
    let width = ui.available_width();
    let text = |ui: &mut egui::Ui| {
        ui.spacing_mut().item_spacing.y = 1.0;
        let label = ui.add(egui::Label::new(label).wrap());
        if let Some(description) = description {
            hint(ui, pal, description);
        }
        label
    };
    if width < CONTROL_COLUMN + 110.0 {
        let label = ui.vertical(text).inner;
        let response = control(ui, width.min(CONTROL_COLUMN)).labelled_by(label.id);
        ui.add_space(6.0);
        return response;
    }
    ui.horizontal(|ui| {
        // A label alone lines up with the middle of its control.
        let layout = if description.is_some() {
            egui::Layout::top_down(egui::Align::Min)
        } else {
            egui::Layout::left_to_right(egui::Align::Center)
        };
        let size = egui::vec2(width - CONTROL_COLUMN - 16.0, CONTROL_HEIGHT);
        let label = ui
            .allocate_ui_with_layout(size, layout, |ui| {
                ui.set_width(ui.available_width());
                text(ui)
            })
            .inner;
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            control(ui, CONTROL_COLUMN).labelled_by(label.id)
        })
        .inner
    })
    .inner
}

/// Section tab with an underline for the selected entry.
pub fn tab(ui: &mut egui::Ui, palette: &AppPalette, selected: bool, label: &str) -> egui::Response {
    let galley = egui::WidgetText::from(label).into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        ui.available_width().max(1.0),
        egui::TextStyle::Button,
    );
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(galley.size().x + 4.0, 32.0),
        egui::Sense::click(),
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, label)
    });
    if ui.is_rect_visible(rect) {
        let color = if selected || response.hovered() || response.has_focus() {
            palette.text_primary
        } else {
            palette.text_secondary
        };
        let pos = rect.center() - galley.size() * 0.5;
        ui.painter()
            .galley_with_override_text_color(pos, galley, color);
        if selected || response.has_focus() {
            ui.painter().hline(
                rect.x_range(),
                rect.bottom() - 1.0,
                egui::Stroke::new(2.0, palette.accent),
            );
        }
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Full-width navigation entry with an optional icon and right-aligned count.
pub fn navigation_row(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    selected: bool,
    icon: Option<Icon>,
    label: &str,
    count: Option<usize>,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().max(80.0), CONTROL_HEIGHT),
        egui::Sense::click(),
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, label)
    });
    if ui.is_rect_visible(rect) {
        let fill = if selected || response.is_pointer_button_down_on() {
            palette.row_selected
        } else if response.hovered() {
            palette.row_hover
        } else {
            egui::Color32::TRANSPARENT
        };
        let border = if response.has_focus() {
            focus_stroke(palette)
        } else {
            egui::Stroke::NONE
        };
        let painter = ui.painter();
        painter.rect(
            rect,
            f32::from(RADIUS),
            fill,
            border,
            egui::StrokeKind::Inside,
        );
        let mut right = rect.right() - 10.0;
        if let Some(count) = count.filter(|&count| count > 0) {
            let count = painter.text(
                egui::pos2(right, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                count,
                egui::FontId::proportional(12.0),
                palette.text_muted,
            );
            right = count.left() - 8.0;
        }
        let left = rect.left() + if icon.is_some() { 32.0 } else { 10.0 };
        let galley = egui::WidgetText::from(label).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            (right - left).max(1.0),
            egui::TextStyle::Button,
        );
        let color = if selected || response.hovered() {
            palette.text_primary
        } else {
            palette.text_secondary
        };
        if let Some(icon) = icon {
            let center = egui::pos2(rect.left() + 17.0, rect.center().y);
            paint_icon_sized(painter, center, icon, color, 15.0);
        }
        let pos = egui::pos2(left, rect.center().y - galley.size().y * 0.5);
        painter.galley_with_override_text_color(pos, galley, color);
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Heading of a group inside a page or navigation list.
pub fn section_header(ui: &mut egui::Ui, palette: &AppPalette, text: &str) {
    ui.add(egui::Label::new(caption(palette, text).color(palette.text_muted)).truncate());
}

/// What a message banner reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// Neutral information.
    Info,
    /// Something finished or is active.
    Success,
    /// Needs attention.
    Warning,
    /// Something failed.
    Error,
}

/// Full-width message. `actions` are laid out from the right edge.
pub fn notice(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    kind: Notice,
    text: &str,
    actions: impl FnOnce(&mut egui::Ui),
) {
    let (fill, color, icon) = match kind {
        Notice::Info => (palette.row_hover, palette.text_secondary, Icon::Info),
        Notice::Success => (palette.success_soft, palette.success, Icon::Check),
        Notice::Warning => (palette.warning_soft, palette.warning, Icon::Warning),
        Notice::Error => (palette.danger_soft, palette.danger, Icon::Warning),
    };
    egui::Frame::NONE
        .fill(fill)
        .corner_radius(RADIUS)
        .inner_margin(egui::Margin::symmetric(12, 7))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(16.0), egui::Sense::hover());
                paint_icon(ui.painter(), rect.center(), icon, color);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    actions(ui);
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.add(egui::Label::new(text).wrap());
                    });
                });
            });
        });
}

/// Small colored dot for a running or closed state.
pub fn paint_status_dot(ui: &mut egui::Ui, color: egui::Color32, tooltip: &str) {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(10.0, 14.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
    if !tooltip.is_empty() {
        response.on_hover_text(tooltip);
    }
}

/// Icons from the bundled Lucide subset. `assets/fonts/README.md` tells how to add one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    /// Remote computer.
    Monitor,
    /// Recent connections.
    Clock,
    /// Local network.
    Network,
    /// Settings.
    Settings,
    /// This computer as a server.
    ThisDevice,
    /// Search.
    Search,
    /// Connection options.
    Sliders,
    /// Keep the toolbar visible.
    Pin,
    /// Hide the toolbar.
    ChevronUp,
    /// Drop-down or show the toolbar.
    ChevronDown,
    /// Submenu.
    ChevronRight,
    /// Full screen.
    Fullscreen,
    /// Show a password or view only.
    Eye,
    /// Copy.
    Clipboard,
    /// Information.
    Info,
    /// Further actions.
    More,
    /// Close or dismiss.
    Close,
    /// Selected or finished.
    Check,
    /// Needs attention.
    Warning,
    /// Add.
    Plus,
    /// Create a folder.
    FolderPlus,
    /// Navigation menu.
    Menu,
    /// List view.
    List,
    /// Card view.
    Grid,
    /// Sort order.
    Sort,
    /// Folder.
    Folder,
    /// File.
    File,
    /// Refresh.
    Refresh,
    /// Up one level.
    ArrowUp,
    /// Outlined star.
    Star,
    /// Filled star.
    StarFilled,
    /// Encrypted.
    Lock,
    /// Not encrypted.
    LockOpen,
    /// Connection ended.
    Disconnected,
    /// Passwords.
    Key,
    /// Known servers.
    Shield,
    /// Connection.
    Link,
    /// System.
    System,
}

impl Icon {
    const fn glyph(self) -> char {
        match self {
            Self::Monitor => '\u{E11D}',
            Self::Clock => '\u{E087}',
            Self::Network => '\u{E125}',
            Self::Settings => '\u{E154}',
            Self::ThisDevice => '\u{E14F}',
            Self::Search => '\u{E151}',
            Self::Sliders => '\u{E29A}',
            Self::Pin => '\u{E259}',
            Self::ChevronUp => '\u{E070}',
            Self::ChevronDown => '\u{E06D}',
            Self::ChevronRight => '\u{E06F}',
            Self::Fullscreen => '\u{E112}',
            Self::Eye => '\u{E0BA}',
            Self::Clipboard => '\u{E09E}',
            Self::Info => '\u{E0F9}',
            Self::More => '\u{E0B6}',
            Self::Close => '\u{E1B2}',
            Self::Check => '\u{E06C}',
            Self::Warning => '\u{E193}',
            Self::Plus => '\u{E13D}',
            Self::FolderPlus => '\u{E0D9}',
            Self::Menu => '\u{E115}',
            Self::List => '\u{E106}',
            Self::Grid => '\u{E0FF}',
            Self::Sort => '\u{E381}',
            Self::Folder => '\u{E0D7}',
            Self::File => '\u{E0C0}',
            Self::Refresh => '\u{E145}',
            Self::ArrowUp => '\u{E04A}',
            Self::Star | Self::StarFilled => '\u{E176}',
            Self::Lock => '\u{E10B}',
            Self::LockOpen => '\u{E10C}',
            Self::Disconnected => '\u{E461}',
            Self::Key => '\u{E4A7}',
            Self::Shield => '\u{E1FF}',
            Self::Link => '\u{E102}',
            Self::System => '\u{E0A9}',
        }
    }
}

/// Paints an icon in a 16-point square around `center`.
pub fn paint_icon(painter: &egui::Painter, center: egui::Pos2, icon: Icon, color: egui::Color32) {
    paint_icon_sized(painter, center, icon, color, 16.0);
}

/// Paints an icon in a square of `size` points around `center`.
pub fn paint_icon_sized(
    painter: &egui::Painter,
    center: egui::Pos2,
    icon: Icon,
    color: egui::Color32,
    size: f32,
) {
    if matches!(icon, Icon::StarFilled) {
        // The outline is concave, so fill it as triangles around the center.
        let mut mesh = egui::Mesh::default();
        mesh.colored_vertex(center, color);
        for tip in 0_u8..10 {
            let angle = f32::from(tip) * std::f32::consts::TAU / 10.0;
            let radius = size * if tip % 2 == 0 { 0.4 } else { 0.18 };
            mesh.colored_vertex(
                center + egui::vec2(angle.sin(), -angle.cos()) * radius,
                color,
            );
            let point = u32::from(tip);
            mesh.add_triangle(0, point + 1, (point + 1) % 10 + 1);
        }
        painter.add(mesh);
    }
    painter.text(
        center,
        egui::Align2::CENTER_CENTER,
        icon.glyph(),
        egui::FontId::new(size, egui::FontFamily::Name(ICONS.into())),
        color,
    );
}

/// Icon-only button. Every use needs a tooltip, which is also its accessible name.
pub fn icon_button(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    icon: Icon,
    active: bool,
    tooltip: &str,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::Vec2::splat(28.0), egui::Sense::click());
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, ui.is_enabled(), tooltip));
    if ui.is_rect_visible(rect) {
        let (fill, color) = if response.is_pointer_button_down_on() {
            (palette.row_selected, palette.text_primary)
        } else if active {
            (palette.row_selected, palette.accent)
        } else if response.hovered() {
            (palette.row_hover, palette.text_primary)
        } else {
            (egui::Color32::TRANSPARENT, palette.text_secondary)
        };
        let color = if ui.is_enabled() {
            color
        } else {
            color.gamma_multiply(0.45)
        };
        let border = if response.has_focus() {
            focus_stroke(palette)
        } else {
            egui::Stroke::NONE
        };
        ui.painter().rect(
            rect,
            f32::from(RADIUS),
            fill,
            border,
            egui::StrokeKind::Inside,
        );
        paint_icon(ui.painter(), rect.center(), icon, color);
    }
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tooltip)
}

/// Icon-only button that opens a menu below itself.
pub fn icon_menu(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    icon: Icon,
    tooltip: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) -> egui::Response {
    let popup_id = ui.make_persistent_id(tooltip);
    let open = egui::Popup::is_id_open(ui.ctx(), popup_id);
    if open {
        let rect = egui::Rect::from_min_size(ui.cursor().min, egui::Vec2::splat(28.0));
        let rect = if ui.layout().prefer_right_to_left() {
            rect.translate(egui::vec2(
                ui.available_rect_before_wrap().right() - rect.right(),
                0.0,
            ))
        } else {
            rect
        };
        let rect = egui::Rect::from_center_size(
            egui::pos2(rect.center().x, ui.available_rect_before_wrap().center().y),
            rect.size(),
        );
        ui.painter()
            .rect_filled(rect, f32::from(RADIUS), palette.row_selected);
    }
    let response = icon_button(ui, palette, icon, false, tooltip);
    show_menu(&response, popup_id, add_contents);
    response
}

/// Text button that opens a menu below itself. Moving to a neighbor while a menu is open
/// switches to that menu, as in a menu bar.
pub fn menu_button(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    label: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) -> egui::Response {
    let popup_id = ui.make_persistent_id(label);
    let open = egui::Popup::is_id_open(ui.ctx(), popup_id);
    let mut button = toggle_button(palette, open, label).min_size(egui::vec2(0.0, 26.0));
    button.padding = 9.0;
    let response = ui.add(button);
    show_menu(&response, popup_id, add_contents);
    response
}

fn show_menu(
    button: &egui::Response,
    popup_id: egui::Id,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    egui::Popup::menu(button)
        .id(popup_id)
        .style(menu_style)
        .gap(3.0)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            ui.set_width(MENU_WIDTH);
            add_contents(ui);
        });
}

/// Spacing of every menu.
pub fn menu_style(style: &mut egui::Style) {
    egui::containers::menu::menu_style(style);
    style.spacing.interact_size.y = MENU_ROW_HEIGHT;
    style.spacing.item_spacing.y = 0.0;
}

/// Width of a menu.
const MENU_WIDTH: f32 = 256.0;
const MENU_ROW_HEIGHT: f32 = 26.0;
/// Space for the check mark at the start of a menu row.
pub const MENU_GUTTER: f32 = 28.0;

/// What a menu row shows at its right end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trailing<'a> {
    /// Nothing.
    None,
    /// Keyboard shortcut or current value.
    Text(&'a str),
    /// The row opens another menu.
    Submenu,
}

/// One entry of a menu with room for check marks. `checked` is `None` for entries that are not a
/// choice.
pub fn menu_row(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    checked: Option<bool>,
    label: &str,
    trailing: Trailing<'_>,
) -> egui::Response {
    paint_menu_row(ui, palette, MENU_GUTTER, checked, label, trailing)
}

/// Entry of a menu that has no choices.
pub fn plain_menu_row(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    label: &str,
    trailing: Trailing<'_>,
) -> egui::Response {
    paint_menu_row(ui, palette, 10.0, None, label, trailing)
}

fn paint_menu_row(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    gutter: f32,
    checked: Option<bool>,
    label: &str,
    trailing: Trailing<'_>,
) -> egui::Response {
    const PADDING: f32 = 10.0;
    let enabled = ui.is_enabled();
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), MENU_ROW_HEIGHT),
        egui::Sense::click(),
    );
    response.widget_info(|| match checked {
        Some(checked) => egui::WidgetInfo::selected(egui::Role::CheckBox, enabled, checked, label),
        None => egui::WidgetInfo::labeled(egui::Role::Button, enabled, label),
    });
    if ui.is_rect_visible(rect) {
        let fade = |color: egui::Color32| {
            if enabled {
                color
            } else {
                color.gamma_multiply(0.45)
            }
        };
        let opened = trailing == Trailing::Submenu
            && egui::containers::menu::MenuState::from_ui(ui, |state, _| {
                state.open_item
                    == Some(egui::containers::menu::SubMenu::id_from_widget_id(
                        response.id,
                    ))
            });
        let painter = ui.painter();
        if enabled && (opened || response.hovered() || response.has_focus()) {
            painter.rect_filled(rect, 4.0, palette.row_selected);
        }
        let y = rect.center().y;
        if checked == Some(true) {
            let center = egui::pos2(rect.left() + gutter * 0.5, y);
            paint_icon_sized(
                painter,
                center,
                Icon::Check,
                fade(palette.text_primary),
                14.0,
            );
        }
        let mut right = rect.right() - PADDING;
        match trailing {
            Trailing::None => {}
            Trailing::Submenu => {
                let center = egui::pos2(right - 5.0, y);
                let color = fade(palette.text_secondary);
                paint_icon_sized(painter, center, Icon::ChevronRight, color, 14.0);
                right -= 18.0;
            }
            Trailing::Text(text) => {
                let drawn = painter.text(
                    egui::pos2(right, y),
                    egui::Align2::RIGHT_CENTER,
                    text,
                    egui::FontId::proportional(12.0),
                    fade(palette.text_muted),
                );
                right = drawn.left() - 12.0;
            }
        }
        let left = rect.left() + gutter;
        let galley = egui::WidgetText::from(label).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            (right - left).max(1.0),
            egui::TextStyle::Button,
        );
        let pos = egui::pos2(left, y - galley.size().y * 0.5);
        ui.painter()
            .galley_with_override_text_color(pos, galley, fade(palette.text_primary));
    }
    response
}

/// Divider between groups of a menu.
pub fn menu_separator(ui: &mut egui::Ui, palette: &AppPalette) {
    ui.add_space(4.0);
    hairline(ui, palette);
    ui.add_space(4.0);
}

/// Menu entry that opens another menu beside it.
pub fn submenu(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    label: &str,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    use egui::containers::menu::{MenuConfig, SubMenu};
    let row = menu_row(ui, palette, None, label, Trailing::Submenu);
    SubMenu::new()
        .config(
            MenuConfig::new()
                .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
                .style(menu_style),
        )
        .show(ui, &row, |ui| {
            ui.set_width(MENU_WIDTH);
            add_contents(ui);
        });
}

/// Key name in a small outline. Returns its left edge.
pub fn paint_key(
    painter: &egui::Painter,
    palette: &AppPalette,
    right_center: egui::Pos2,
    text: &str,
) -> f32 {
    let galley = painter.layout_no_wrap(
        text.to_owned(),
        egui::FontId::proportional(11.0),
        palette.text_muted,
    );
    let rect =
        egui::Align2::RIGHT_CENTER.anchor_size(right_center, galley.size() + egui::vec2(10.0, 4.0));
    painter.rect_stroke(
        rect,
        3.0,
        egui::Stroke::new(1.0, palette.card_stroke),
        egui::StrokeKind::Inside,
    );
    painter.galley(rect.min + egui::vec2(5.0, 2.0), galley, palette.text_muted);
    rect.left()
}
