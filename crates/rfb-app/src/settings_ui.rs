//! Standalone popup dialogs for Application Settings (Language, Theme, Default Connection,
//! System & Maintenance Tools) and About (`RustVNC Viewer`).

use rfb_config::AppPaths;
use rfb_core::branding;
use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;

use crate::dialogs::{paint_hairline, show_compact_modal};
use crate::i18n::{
    Locale, TextKey, encryption_label, quality_label, scaling_label, theme_label, tr,
};
use crate::session_state::ScalingMode;
use crate::theme::{
    AppPalette, ThemePreference, ToolbarIcon, badge_pill, ghost_button, paint_monitor_glyph,
    paint_toolbar_icon, pill_toggle, primary_button, secondary_button, tiny_icon_button,
};
use crate::viewer::{EncodingPreset, LaunchOptions};

/// Developer attribution shown in the About popup.
const DEVELOPER_NAME: &str = "Enes Eliağır";

/// Repository HTTPS URL opened from the About dialog.
const GITHUB_REPO_URL: &str = "https://github.com/TheRaven815/rust_vnc";

/// Active category tab inside the Settings popup dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    /// Language and appearance theme.
    #[default]
    General,
    /// Default connection preferences (encryption, encoding, quality, scaling, proxy).
    Connection,
    /// Startup update check, URI registration, diagnostics export, cache cleanup.
    System,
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
#[allow(clippy::too_many_lines)]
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

    let ((), escape) = show_compact_modal(
        ctx,
        "app_settings_modal",
        504.0,
        egui::Stroke::new(1.0_f32, pal.card_stroke),
        pal,
        |ui| {
            // Header: gear badge + title/subtitle + close button
            ui.horizontal(|ui| {
                paint_settings_badge(ui, pal);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::SettingsTitle))
                            .size(15.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::SettingsSubtitle))
                            .size(11.5)
                            .color(pal.text_muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if tiny_icon_button(
                        ui,
                        pal,
                        ToolbarIcon::Disconnect,
                        false,
                        tr(loc, TextKey::Close),
                    )
                    .clicked()
                    {
                        should_close = true;
                    }
                });
            });

            ui.add_space(10.0);

            // Segmented tab bar
            egui::Frame::NONE
                .fill(pal.sidebar_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
                .corner_radius(egui::CornerRadius::same(5))
                .inner_margin(egui::Margin::same(3))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        let tab_w = ((ui.available_width() - 8.0) / 3.0).max(90.0);
                        for (tab, key) in [
                            (SettingsTab::General, TextKey::SettingsTabGeneral),
                            (SettingsTab::Connection, TextKey::SettingsTabConnection),
                            (SettingsTab::System, TextKey::SettingsTabSystem),
                        ] {
                            if ui
                                .add(
                                    pill_toggle(pal, state.tab == tab, tr(loc, key))
                                        .min_size(egui::vec2(tab_w, 26.0)),
                                )
                                .clicked()
                            {
                                state.tab = tab;
                            }
                        }
                    });
                });

            ui.add_space(12.0);

            // Active tab body
            match state.tab {
                SettingsTab::General => {
                    render_general_tab(ui, view, &mut actions);
                }
                SettingsTab::Connection => {
                    render_connection_tab(ui, defaults, loc, pal, &mut actions);
                }
                SettingsTab::System => {
                    render_system_tab(ui, view, &mut actions);
                }
            }

            ui.add_space(14.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(10.0);

            // Footer
            ui.horizontal(|ui| {
                if ui
                    .add(
                        ghost_button(pal, tr(loc, TextKey::SettingsOpenAbout))
                            .with_icon(ToolbarIcon::Info),
                    )
                    .clicked()
                {
                    actions.open_about = true;
                    should_close = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            primary_button(pal, tr(loc, TextKey::Close))
                                .min_size(egui::vec2(78.0, 28.0)),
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

fn render_general_tab(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let pal = view.palette;

    // Language card
    egui::Frame::NONE
        .fill(pal.input_bg)
        .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::SettingsLanguageLabel))
                            .size(13.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::SettingsLanguageHint))
                            .size(11.5)
                            .color(pal.text_muted),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut selected = loc;
                    let selected_lbl = format!("{} ({})", loc.native_name(), loc.code());
                    egui::ComboBox::from_id_salt("settings_language_picker")
                        .width(156.0)
                        .selected_text(selected_lbl)
                        .show_ui(ui, |ui| {
                            for &candidate in Locale::ALL {
                                let label =
                                    format!("{} ({})", candidate.native_name(), candidate.code());
                                if ui
                                    .selectable_value(&mut selected, candidate, label)
                                    .clicked()
                                    && selected != loc
                                {
                                    actions.set_locale = Some(selected);
                                }
                            }
                        });
                });
            });
        });

    ui.add_space(10.0);

    // Theme card
    egui::Frame::NONE
        .fill(pal.input_bg)
        .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(tr(loc, TextKey::SettingsThemeLabel))
                    .size(13.0)
                    .strong()
                    .color(pal.text_primary),
            );
            ui.label(
                egui::RichText::new(tr(loc, TextKey::SettingsThemeHint))
                    .size(11.5)
                    .color(pal.text_muted),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let btn_w = ((ui.available_width() - 12.0) / 3.0).max(96.0);
                for &pref in ThemePreference::ALL {
                    let icon = match pref {
                        ThemePreference::System => ToolbarIcon::ThemeAuto,
                        ThemePreference::Light => ToolbarIcon::Sun,
                        ThemePreference::Dark => ToolbarIcon::Moon,
                    };
                    if ui
                        .add(
                            pill_toggle(pal, view.theme_pref == pref, theme_label(loc, pref))
                                .with_icon(icon)
                                .min_size(egui::vec2(btn_w, 28.0)),
                        )
                        .clicked()
                        && view.theme_pref != pref
                    {
                        actions.set_theme = Some(pref);
                    }
                }
            });
        });
}

#[allow(clippy::too_many_lines)]
fn render_connection_tab(
    ui: &mut egui::Ui,
    defaults: &mut LaunchOptions,
    loc: Locale,
    pal: &AppPalette,
    actions: &mut SettingsActions,
) {
    ui.label(
        egui::RichText::new(tr(loc, TextKey::SettingsDefaultsHint))
            .size(11.5)
            .color(pal.text_muted),
    );
    ui.add_space(8.0);

    let mut changed = false;
    egui::Frame::NONE
        .fill(pal.input_bg)
        .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::Grid::new("settings_conn_grid")
                .num_columns(2)
                .spacing([14.0, 8.0])
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::SettingsEncryptionLabel))
                            .size(12.5)
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("settings_def_enc")
                        .width(248.0)
                        .selected_text(encryption_label(loc, defaults.encryption))
                        .show_ui(ui, |ui| {
                            for level in [
                                EncryptionLevel::PreferOn,
                                EncryptionLevel::AlwaysMaximum,
                                EncryptionLevel::PreferOff,
                                EncryptionLevel::AlwaysOff,
                            ] {
                                if ui
                                    .selectable_value(
                                        &mut defaults.encryption,
                                        level,
                                        encryption_label(loc, level),
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                            }
                        });
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::SettingsEncodingLabel))
                            .size(12.5)
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("settings_def_preset")
                        .width(248.0)
                        .selected_text(defaults.encoding.label(loc))
                        .show_ui(ui, |ui| {
                            for preset in [
                                EncodingPreset::Auto,
                                EncodingPreset::Tight,
                                EncodingPreset::Zrle,
                                EncodingPreset::Zlib,
                                EncodingPreset::Trle,
                                EncodingPreset::Hextile,
                                EncodingPreset::Raw,
                            ] {
                                if ui
                                    .selectable_value(
                                        &mut defaults.encoding,
                                        preset,
                                        preset.label(loc),
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                            }
                        });
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::SettingsQualityLabel))
                            .size(12.5)
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("settings_def_quality")
                        .width(248.0)
                        .selected_text(quality_label(loc, defaults.quality_mode))
                        .show_ui(ui, |ui| {
                            for mode in [
                                QualityMode::Auto,
                                QualityMode::High,
                                QualityMode::Medium,
                                QualityMode::Low,
                            ] {
                                if ui
                                    .selectable_value(
                                        &mut defaults.quality_mode,
                                        mode,
                                        quality_label(loc, mode),
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                            }
                        });
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::SettingsScalingLabel))
                            .size(12.5)
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("settings_def_scaling")
                        .width(248.0)
                        .selected_text(scaling_label(loc, defaults.scaling))
                        .show_ui(ui, |ui| {
                            for mode in [
                                ScalingMode::Fit,
                                ScalingMode::Actual100,
                                ScalingMode::AspectFill,
                            ] {
                                if ui
                                    .selectable_value(
                                        &mut defaults.scaling,
                                        mode,
                                        scaling_label(loc, mode),
                                    )
                                    .changed()
                                {
                                    changed = true;
                                }
                            }
                        });
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::SettingsProxyLabel))
                            .size(12.5)
                            .color(pal.text_secondary),
                    );
                    let proxy_resp = ui.add_sized(
                        [248.0, 26.0],
                        egui::TextEdit::singleline(&mut defaults.proxy_setting)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 3))
                            .hint_text("direct | system | socks5://..."),
                    );
                    if proxy_resp.changed() {
                        changed = true;
                    }
                    ui.end_row();
                });

            ui.add_space(10.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui
                    .checkbox(&mut defaults.shared, tr(loc, TextKey::SettingsSharedLabel))
                    .changed()
                {
                    changed = true;
                }
                ui.add_space(10.0);
                if ui
                    .checkbox(
                        &mut defaults.view_only,
                        tr(loc, TextKey::SettingsViewOnlyLabel),
                    )
                    .changed()
                {
                    changed = true;
                }
            });
        });

    if changed {
        actions.connection_defaults_changed = true;
    }
}

#[allow(clippy::too_many_lines)]
fn render_system_tab(ui: &mut egui::Ui, view: &SettingsView<'_>, actions: &mut SettingsActions) {
    let loc = view.locale;
    let pal = view.palette;

    // Updates card
    egui::Frame::NONE
        .fill(pal.input_bg)
        .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(tr(loc, TextKey::SettingsUpdatesSection))
                        .size(12.5)
                        .strong()
                        .color(pal.text_primary),
                );
                if let Some(new_ver) = view.update_available_version {
                    badge_pill(
                        ui,
                        pal.accent_soft,
                        pal.accent_soft_text,
                        &format!("v{new_ver}"),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if view.update_checking {
                        ui.horizontal(|ui| {
                            ui.add(egui::Spinner::new().size(13.0).color(pal.accent));
                            ui.label(
                                egui::RichText::new(tr(loc, TextKey::SettingsCheckingUpdates))
                                    .size(11.5)
                                    .color(pal.text_secondary),
                            );
                        });
                    } else if ui
                        .add(secondary_button(
                            pal,
                            tr(loc, TextKey::SettingsCheckUpdatesNow),
                        ))
                        .clicked()
                    {
                        actions.check_updates = true;
                    }
                });
            });
            ui.add_space(6.0);
            let mut startup = view.startup_update_check;
            if ui
                .checkbox(&mut startup, tr(loc, TextKey::SettingsStartupUpdateCheck))
                .changed()
            {
                actions.set_startup_update_check = Some(startup);
            }
        });

    ui.add_space(10.0);

    // Utilities card
    egui::Frame::NONE
        .fill(pal.input_bg)
        .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                egui::RichText::new(tr(loc, TextKey::SettingsUtilitiesSection))
                    .size(12.5)
                    .strong()
                    .color(pal.text_primary),
            );
            ui.add_space(8.0);

            if render_tool_action_row(
                ui,
                pal,
                tr(loc, TextKey::SettingsUriRegistration),
                tr(loc, TextKey::SettingsUriRegistrationHint),
            ) {
                actions.export_uri_registration = true;
            }
            ui.add_space(6.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(6.0);
            if render_tool_action_row(
                ui,
                pal,
                tr(loc, TextKey::SettingsDiagnosticsBundle),
                tr(loc, TextKey::SettingsDiagnosticsBundleHint),
            ) {
                actions.export_diagnostics_zip = true;
            }
            ui.add_space(6.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(6.0);
            if render_tool_action_row(
                ui,
                pal,
                tr(loc, TextKey::SettingsClearThumbnails),
                tr(loc, TextKey::SettingsClearThumbnailsHint),
            ) {
                actions.clear_thumbnails = true;
            }
        });

    if let Ok(paths) = AppPaths::resolve_default() {
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format!("{}:", tr(loc, TextKey::SettingsStorageSection)))
                    .size(11.0)
                    .color(pal.text_muted),
            );
            ui.label(
                egui::RichText::new(paths.data_dir.display().to_string())
                    .monospace()
                    .size(11.0)
                    .color(pal.text_secondary),
            );
        });
    }
}

fn render_tool_action_row(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    action_label: &str,
    description: &str,
) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_max_width(292.0);
            ui.label(
                egui::RichText::new(description)
                    .size(11.5)
                    .color(pal.text_secondary),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(secondary_button(pal, action_label).min_size(egui::vec2(144.0, 26.0)))
                .clicked()
            {
                clicked = true;
            }
        });
    });
    clicked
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

fn paint_settings_badge(ui: &mut egui::Ui, pal: &AppPalette) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    ui.painter().rect(
        rect,
        6.0,
        pal.accent_soft,
        egui::Stroke::new(1.0_f32, pal.accent.gamma_multiply(0.45)),
        egui::StrokeKind::Inside,
    );
    paint_toolbar_icon(
        ui.painter(),
        rect.center(),
        ToolbarIcon::Settings,
        pal.accent,
    );
}
