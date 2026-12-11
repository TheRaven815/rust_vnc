//! Standalone popup dialogs for Application Settings (Language, Theme, Default Connection,
//! System & Maintenance Tools) and About (`RustVNC Viewer`).

use rfb_config::AppPaths;
use rfb_core::branding;
use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;

use crate::dialogs::{paint_hairline, show_compact_modal};
use crate::i18n::{
    Locale, TextKey, encryption_label, quality_label, scaling_label, t, theme_label, tr,
};
use crate::session_state::ScalingMode;
use crate::theme::{
    AppPalette, ThemePreference, ToolbarIcon, badge_pill, danger_button, ghost_button,
    paint_monitor_glyph, primary_button, secondary_button, tiny_icon_button, toolbar_toggle,
};
use crate::viewer::{EncodingPreset, LaunchOptions};

/// Developer attribution shown in the About popup.
const DEVELOPER_NAME: &str = "Enes Eliağır";

/// Repository HTTPS URL opened from the About dialog.
const GITHUB_REPO_URL: &str = "https://github.com/TheRaven815/rust_vnc";

/// Active category tab inside the Settings popup dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SettingsTab {
    /// Language and appearance theme.
    #[default]
    General,
    /// Default connection preferences (encryption, encoding, quality, scaling, proxy).
    Connection,
    /// Startup update check, URI registration, diagnostics export, cache cleanup.
    System,
}

impl SettingsTab {
    const ALL: [Self; 3] = [Self::General, Self::Connection, Self::System];

    const fn label(self) -> TextKey {
        match self {
            Self::General => TextKey::SettingsTabGeneral,
            Self::Connection => TextKey::SettingsTabConnection,
            Self::System => TextKey::SettingsTabSystem,
        }
    }
}

/// Interactive state for the Settings popup window.
#[derive(Debug, Default)]
pub struct SettingsDialogState {
    /// Whether the Settings popup is currently open.
    pub open: bool,
    /// Active tab inside the Settings popup.
    pub tab: SettingsTab,
}

/// Actions emitted by one frame of the Settings popup window.
#[derive(Debug, Default, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
pub struct SettingsActions {
    /// Selected a new UI locale.
    pub set_locale: Option<Locale>,
    /// Selected a new theme preference.
    pub set_theme: Option<ThemePreference>,
    /// Toggled automatic update checking on startup.
    pub set_startup_update_check: Option<bool>,
    /// Default connection options were modified and should be persisted.
    pub connection_defaults_changed: bool,
    /// Check GitHub Releases for updates now.
    pub check_updates: bool,
    /// Export Windows `rustvnc://` & `.vnc` `.reg` registration file.
    pub export_uri_registration: bool,
    /// Export redacted diagnostics `.zip` archive.
    pub export_diagnostics_zip: bool,
    /// Clear cached desktop preview thumbnails from SQLite.
    pub clear_thumbnails: bool,
    /// Open the About popup window.
    pub open_about: bool,
}

/// Actions emitted by one frame of the About popup window.
#[derive(Debug, Default, Clone, Copy)]
pub struct AboutActions {
    /// Open the GitHub repository URL in the default browser.
    pub open_github: bool,
    /// Trigger an update check from the About dialog.
    pub check_updates: bool,
}

/// Read-only context supplied to [`render_settings_modal`].
pub struct SettingsView<'a> {
    /// Active UI locale.
    pub locale: Locale,
    /// Active theme preference.
    pub theme_pref: ThemePreference,
    /// Resolved color palette.
    pub palette: &'a AppPalette,
    /// Whether automatic update checks on startup are enabled.
    pub startup_update_check: bool,
    /// Whether a GitHub Releases update check is currently in flight.
    pub update_checking: bool,
    /// Latest available version string (without leading `v`), if discovered.
    pub update_available_version: Option<&'a str>,
}

/// Renders the standalone Settings popup modal window.
pub fn render_settings_modal(
    ctx: &egui::Context,
    state: &mut SettingsDialogState,
    defaults: &mut LaunchOptions,
    view: &SettingsView<'_>,
) -> SettingsActions {
    let mut actions = SettingsActions::default();
    if !state.open {
        return actions;
    }

    let loc = view.locale;
    let pal = view.palette;
    let mut should_close = false;
    let viewport = ctx.content_rect().size();
    let width = (viewport.x - 56.0).clamp(1.0, 700.0);
    let body_height = (viewport.y - 154.0).clamp(1.0, 440.0);

    let ((), escape) = show_compact_modal(
        ctx,
        "app_settings_modal",
        width,
        egui::Stroke::new(1.0_f32, pal.card_stroke),
        pal,
        |ui| {
            heading(ui, pal, tr(loc, TextKey::SettingsTitle), 24.0);
            ui.add_space(8.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(8.0);
            render_settings_body(ui, state, defaults, view, &mut actions, body_height);
            ui.add_space(8.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .add(
                        ghost_button(pal, tr(loc, TextKey::SettingsOpenAbout))
                            .with_icon(ToolbarIcon::Info)
                            .min_size(egui::vec2(0.0, 32.0)),
                    )
                    .clicked()
                {
                    actions.open_about = true;
                    should_close = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            secondary_button(pal, tr(loc, TextKey::Close))
                                .min_size(egui::vec2(78.0, 32.0)),
                        )
                        .clicked()
                    {
                        should_close = true;
                    }
                });
            });
        },
    );

    if should_close || escape {
        state.open = false;
    }

    actions
}

fn render_settings_body(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    defaults: &mut LaunchOptions,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
    height: f32,
) {
    if ui.available_width() >= 580.0 && height >= 144.0 {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 20.0;
            egui::Frame::NONE
                .fill(view.palette.sidebar_bg)
                .corner_radius(egui::CornerRadius::same(6))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.set_width(132.0);
                        ui.set_min_height(height - 16.0);
                        render_category_buttons(ui, state, view, true);
                    });
                });
            render_category(ui, state.tab, defaults, view, actions, height);
        });
    } else {
        let nav = ui.horizontal_wrapped(|ui| render_category_buttons(ui, state, view, false));
        ui.add_space(6.0);
        let height = (height - nav.response.rect.height() - 10.0).max(1.0);
        render_category(ui, state.tab, defaults, view, actions, height);
    }
}

fn render_category_buttons(
    ui: &mut egui::Ui,
    state: &mut SettingsDialogState,
    view: &SettingsView<'_>,
    sidebar: bool,
) {
    let width = if sidebar { ui.available_width() } else { 0.0 };
    for tab in SettingsTab::ALL {
        let selected = state.tab == tab;
        let mut label = egui::RichText::new(tr(view.locale, tab.label())).size(13.0);
        if selected {
            label = label.strong().color(view.palette.accent_soft_text);
        }
        if ui
            .add(
                egui::Button::selectable(selected, label)
                    .frame_when_inactive(selected)
                    .min_size(egui::vec2(width, 34.0)),
            )
            .clicked()
        {
            state.tab = tab;
        }
    }
}

fn render_category(
    ui: &mut egui::Ui,
    tab: SettingsTab,
    defaults: &mut LaunchOptions,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
    height: f32,
) {
    let width = ui.available_width();
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::top_down(egui::Align::Min),
        |ui| {
            egui::ScrollArea::vertical()
                .id_salt(tab)
                .max_height(height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().interact_size.y = 32.0;
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.add_space(4.0);
                    heading(ui, view.palette, tr(view.locale, tab.label()), 18.0);
                    ui.add_space(8.0);
                    match tab {
                        SettingsTab::General => render_general_tab(ui, view, actions),
                        SettingsTab::Connection => {
                            render_connection_tab(ui, defaults, view, actions);
                        }
                        SettingsTab::System => render_system_tab(ui, view, actions),
                    }
                });
        },
    );
}

fn heading(ui: &mut egui::Ui, pal: &AppPalette, title: &str, size: f32) -> egui::Response {
    ui.label(
        egui::RichText::new(title)
            .size(size)
            .strong()
            .color(pal.text_primary),
    )
}

fn description(ui: &mut egui::Ui, pal: &AppPalette, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .size(13.0)
            .color(pal.text_secondary),
    );
}

fn row_divider(ui: &mut egui::Ui, pal: &AppPalette) {
    ui.add_space(5.0);
    paint_hairline(ui, pal.border_subtle);
    ui.add_space(5.0);
}

fn render_general_tab(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let pal = view.palette;

    let mut selected = loc;
    setting_row(
        ui,
        162.0,
        |ui| {
            let label = heading(ui, pal, tr(loc, TextKey::SettingsLanguageLabel), 14.0);
            description(ui, pal, tr(loc, TextKey::SettingsLanguageHint));
            label
        },
        |ui, width| {
            pick_setting(
                ui,
                "settings_language_picker",
                width,
                &mut selected,
                Locale::ALL,
                Locale::native_name,
            )
        },
    );
    if selected != loc {
        actions.set_locale = Some(selected);
    }

    ui.add_space(6.0);
    row_divider(ui, pal);
    heading(ui, pal, tr(loc, TextKey::SettingsThemeLabel), 14.0);
    description(ui, pal, tr(loc, TextKey::SettingsThemeHint));
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        for &pref in ThemePreference::ALL {
            let icon = match pref {
                ThemePreference::System => ToolbarIcon::ThemeAuto,
                ThemePreference::Light => ToolbarIcon::Sun,
                ThemePreference::Dark => ToolbarIcon::Moon,
            };
            let selected = view.theme_pref == pref;
            let label = theme_label(loc, pref);
            let response = ui.add(
                toolbar_toggle(pal, selected, label)
                    .with_icon(icon)
                    .min_size(egui::vec2(96.0, 34.0)),
            );
            response.widget_info(|| {
                egui::WidgetInfo::selected(egui::Role::Button, true, selected, label)
            });
            if response.clicked() && !selected {
                actions.set_theme = Some(pref);
            }
        }
    });
}

fn setting_row(
    ui: &mut egui::Ui,
    control_width: f32,
    label: impl FnOnce(&mut egui::Ui) -> egui::Response,
    control: impl FnOnce(&mut egui::Ui, f32) -> egui::Response,
) -> egui::Response {
    let width = ui.available_width();
    if width >= control_width + 156.0 {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            let label = ui
                .vertical(|ui| {
                    ui.set_width(width - control_width - 16.0);
                    label(ui)
                })
                .inner;
            ui.vertical(|ui| {
                ui.set_width(control_width);
                control(ui, control_width).labelled_by(label.id)
            })
            .inner
        })
        .inner
    } else {
        let label = label(ui);
        control(ui, control_width.min(width)).labelled_by(label.id)
    }
}

fn pick_setting<T: Copy + PartialEq, Label: Into<egui::WidgetText>>(
    ui: &mut egui::Ui,
    id: &str,
    width: f32,
    value: &mut T,
    options: &[T],
    label: impl Fn(T) -> Label,
) -> egui::Response {
    let before = *value;
    let mut response = egui::ComboBox::from_id_salt(id)
        .width(width)
        .selected_text(label(*value))
        .wrap()
        .show_ui(ui, |ui| {
            for &option in options {
                ui.selectable_value(value, option, label(option));
            }
        })
        .response;
    if *value != before {
        response.mark_changed();
    }
    response
}

fn render_connection_tab(
    ui: &mut egui::Ui,
    defaults: &mut LaunchOptions,
    view: &SettingsView<'_>,
    actions: &mut SettingsActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    description(ui, pal, tr(loc, TextKey::SettingsDefaultsHint));
    ui.add_space(8.0);

    let mut changed = connection_picker(
        ui,
        view,
        (TextKey::SettingsEncryptionLabel, "settings_def_enc"),
        &mut defaults.encryption,
        &[
            EncryptionLevel::PreferOn,
            EncryptionLevel::AlwaysMaximum,
            EncryptionLevel::PreferOff,
            EncryptionLevel::AlwaysOff,
        ],
        |value| encryption_label(loc, value),
    );
    changed |= connection_picker(
        ui,
        view,
        (TextKey::SettingsEncodingLabel, "settings_def_preset"),
        &mut defaults.encoding,
        &[
            EncodingPreset::Auto,
            EncodingPreset::Tight,
            EncodingPreset::Zrle,
            EncodingPreset::Zlib,
            EncodingPreset::Trle,
            EncodingPreset::Hextile,
            EncodingPreset::Raw,
        ],
        |value| value.label(loc),
    );
    changed |= connection_picker(
        ui,
        view,
        (TextKey::SettingsQualityLabel, "settings_def_quality"),
        &mut defaults.quality_mode,
        &[
            QualityMode::Auto,
            QualityMode::High,
            QualityMode::Medium,
            QualityMode::Low,
        ],
        |value| quality_label(loc, value),
    );
    changed |= connection_picker(
        ui,
        view,
        (TextKey::SettingsScalingLabel, "settings_def_scaling"),
        &mut defaults.scaling,
        &[
            ScalingMode::Fit,
            ScalingMode::Actual100,
            ScalingMode::AspectFill,
        ],
        |value| scaling_label(loc, value),
    );
    changed |= connection_field(
        ui,
        pal,
        tr(loc, TextKey::SettingsProxyLabel),
        |ui, width| {
            ui.add_sized(
                [width, 32.0],
                egui::TextEdit::singleline(&mut defaults.proxy_setting)
                    .align(egui::Align2::LEFT_CENTER)
                    .margin(egui::Margin::symmetric(8, 3))
                    .hint_text("direct | system | socks5://…"),
            )
        },
    );

    for (value, key) in [
        (&mut defaults.shared, TextKey::SettingsSharedLabel),
        (&mut defaults.view_only, TextKey::SettingsViewOnlyLabel),
    ] {
        changed |= ui.checkbox(value, tr(loc, key)).changed();
    }
    actions.connection_defaults_changed = changed;
}

fn connection_picker<T: Copy + PartialEq, Label: Into<egui::WidgetText>>(
    ui: &mut egui::Ui,
    view: &SettingsView<'_>,
    (key, id): (TextKey, &str),
    value: &mut T,
    options: &[T],
    label: impl Fn(T) -> Label,
) -> bool {
    connection_field(ui, view.palette, tr(view.locale, key), |ui, width| {
        pick_setting(ui, id, width, value, options, label)
    })
}

fn connection_field(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    label: &str,
    control: impl FnOnce(&mut egui::Ui, f32) -> egui::Response,
) -> bool {
    let changed = setting_row(ui, 224.0, |ui| heading(ui, pal, label, 13.0), control).changed();
    row_divider(ui, pal);
    changed
}

fn render_system_tab(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let pal = view.palette;

    ui.horizontal_wrapped(|ui| {
        heading(ui, pal, tr(loc, TextKey::SettingsUpdatesSection), 14.0);
        if let Some(version) = view.update_available_version {
            badge_pill(
                ui,
                pal.accent_soft,
                pal.accent_soft_text,
                &format!("v{version}"),
            );
        }
    });
    let mut startup = view.startup_update_check;
    if ui
        .checkbox(&mut startup, tr(loc, TextKey::SettingsStartupUpdateCheck))
        .changed()
    {
        actions.set_startup_update_check = Some(startup);
    }
    ui.horizontal_wrapped(|ui| {
        actions.check_updates = ui
            .add_enabled(
                !view.update_checking,
                secondary_button(pal, tr(loc, TextKey::SettingsCheckUpdatesNow))
                    .min_size(egui::vec2(0.0, 32.0)),
            )
            .clicked();
        if view.update_checking {
            ui.add(egui::Spinner::new().size(14.0).color(pal.accent));
            description(ui, pal, tr(loc, TextKey::SettingsCheckingUpdates));
        }
    });

    ui.add_space(10.0);
    row_divider(ui, pal);
    heading(ui, pal, tr(loc, TextKey::SettingsUtilitiesSection), 14.0);
    ui.add_space(4.0);

    for (title, hint, action, button, destructive) in [
        (
            TextKey::SettingsUriRegistration,
            TextKey::SettingsUriRegistrationHint,
            &mut actions.export_uri_registration,
            t(loc, "REG dosyası oluştur", "Create REG file"),
            false,
        ),
        (
            TextKey::SettingsDiagnosticsBundle,
            TextKey::SettingsDiagnosticsBundleHint,
            &mut actions.export_diagnostics_zip,
            t(loc, "ZIP dışa aktar", "Export ZIP"),
            false,
        ),
        (
            TextKey::SettingsClearThumbnails,
            TextKey::SettingsClearThumbnailsHint,
            &mut actions.clear_thumbnails,
            t(loc, "Önbelleği temizle", "Clear cache"),
            true,
        ),
    ] {
        *action = setting_row(
            ui,
            150.0,
            |ui| {
                let label = heading(ui, pal, tr(loc, title), 13.0);
                description(ui, pal, tr(loc, hint));
                label
            },
            |ui, width| {
                let button = if destructive {
                    danger_button(pal, button)
                } else {
                    secondary_button(pal, button)
                };
                ui.add(button.min_size(egui::vec2(width, 32.0)))
            },
        )
        .clicked();
        row_divider(ui, pal);
    }

    if let Ok(paths) = AppPaths::resolve_default() {
        heading(ui, pal, tr(loc, TextKey::SettingsStorageSection), 13.0);
        ui.add(
            egui::Label::new(
                egui::RichText::new(paths.data_dir.display().to_string())
                    .monospace()
                    .size(12.0)
                    .color(pal.text_secondary),
            )
            .wrap()
            .selectable(true),
        );
    }
}

/// Renders the standalone About popup window with app details and developer attribution.
#[allow(clippy::too_many_lines)]
pub fn render_about_modal(
    ctx: &egui::Context,
    open: &mut bool,
    app_icon: Option<&egui::TextureHandle>,
    locale: Locale,
    pal: &AppPalette,
) -> AboutActions {
    let mut actions = AboutActions::default();
    if !*open {
        return actions;
    }

    let mut should_close = false;

    let ((), escape) = show_compact_modal(
        ctx,
        "app_about_modal",
        436.0,
        egui::Stroke::new(1.0_f32, pal.card_stroke),
        pal,
        |ui| {
            // Top header with app icon + display name + version pill + close button
            ui.horizontal(|ui| {
                if let Some(tex) = app_icon {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(42.0, 42.0), egui::Sense::hover());
                    if ui.is_rect_visible(rect) {
                        ui.painter().image(
                            tex.id(),
                            rect,
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            egui::Color32::WHITE,
                        );
                    }
                } else {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(42.0, 42.0), egui::Sense::hover());
                    paint_monitor_glyph(
                        ui.painter(),
                        rect.center(),
                        0.72,
                        pal.text_muted,
                        pal.accent,
                    );
                }
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new(branding::APP_DISPLAY_NAME)
                                .size(16.0)
                                .strong()
                                .color(pal.text_primary),
                        );
                        badge_pill(
                            ui,
                            pal.accent_soft,
                            pal.accent_soft_text,
                            &format!("v{}", branding::APP_VERSION),
                        );
                    });
                    ui.label(
                        egui::RichText::new(tr(locale, TextKey::AboutTitle))
                            .size(11.5)
                            .color(pal.text_muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                    if tiny_icon_button(
                        ui,
                        pal,
                        ToolbarIcon::Disconnect,
                        false,
                        tr(locale, TextKey::Close),
                    )
                    .clicked()
                    {
                        should_close = true;
                    }
                });
            });

            ui.add_space(10.0);
            ui.label(
                egui::RichText::new(tr(locale, TextKey::AboutDescription))
                    .size(12.5)
                    .color(pal.text_secondary),
            );

            ui.add_space(12.0);
            egui::Frame::NONE
                .fill(pal.input_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
                .corner_radius(egui::CornerRadius::same(5))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::Grid::new("about_info_grid")
                        .num_columns(2)
                        .spacing([16.0, 7.0])
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutDeveloperLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(DEVELOPER_NAME)
                                    .size(12.5)
                                    .strong()
                                    .color(pal.text_primary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutVersionLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "v{} ({} / {})",
                                    branding::APP_VERSION,
                                    std::env::consts::OS,
                                    std::env::consts::ARCH
                                ))
                                .size(12.0)
                                .monospace()
                                .color(pal.text_primary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutLicenseLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new("MIT OR Apache-2.0")
                                    .size(12.0)
                                    .color(pal.text_secondary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutProtocolLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new("RFB 3.3–3.8 • VeNCrypt TLS 1.3 • RA256 • ARD")
                                    .size(12.0)
                                    .color(pal.text_secondary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutStackLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new("Pure Rust • wgpu • winit • egui • Tokio")
                                    .size(12.0)
                                    .color(pal.text_secondary),
                            );
                            ui.end_row();

                            ui.label(
                                egui::RichText::new(tr(locale, TextKey::AboutRepoLabel))
                                    .size(12.0)
                                    .color(pal.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(branding::GITHUB_REPO)
                                    .size(12.0)
                                    .monospace()
                                    .color(pal.accent),
                            );
                            ui.end_row();
                        });
                });

            ui.add_space(14.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                if ui
                    .add(secondary_button(pal, tr(locale, TextKey::AboutOpenGithub)))
                    .on_hover_text(GITHUB_REPO_URL)
                    .clicked()
                {
                    actions.open_github = true;
                }
                if ui
                    .add(secondary_button(
                        pal,
                        tr(locale, TextKey::AboutCheckUpdates),
                    ))
                    .clicked()
                {
                    actions.check_updates = true;
                    should_close = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            primary_button(pal, tr(locale, TextKey::Close))
                                .min_size(egui::vec2(76.0, 28.0)),
                        )
                        .clicked()
                    {
                        should_close = true;
                    }
                });
            });
        },
    );

    if should_close || escape {
        *open = false;
    }

    actions
}
