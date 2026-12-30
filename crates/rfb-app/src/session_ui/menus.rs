//! Menus of the session toolbar and the F8 menu.

use rfb_core::XvpCode;

use super::SessionUiActions;
use crate::annotation::AnnotationTool;
use crate::dialogs::{modal_title, progress_bar, show_modal};
use crate::i18n::{Locale, quality_label, scaling_label, t};
use crate::recorder::{RecordingCodec, ScreenRecorder, open_folder_in_os};
use crate::session_state::{MonitorSelection, ScalingMode, SessionTab, SpecialKeyCombo};
use crate::settings_ui::{QUALITIES, SCALINGS};
use crate::theme::{
    AppPalette, MENU_GUTTER, Trailing, caption, menu_row, menu_separator, menu_style,
    plain_menu_row, submenu,
};
use crate::viewer::CursorMode;

/// Menu entry that does something. Closes every open menu.
fn menu_action(ui: &mut egui::Ui, palette: &AppPalette, label: impl AsRef<str>) -> bool {
    menu_entry(ui, palette, None, label.as_ref())
}

/// Menu entry that is on or off, or one of several choices. Closes every open menu.
fn menu_choice(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    selected: bool,
    label: impl AsRef<str>,
) -> bool {
    menu_entry(ui, palette, Some(selected), label.as_ref())
}

fn menu_entry(ui: &mut egui::Ui, palette: &AppPalette, checked: Option<bool>, label: &str) -> bool {
    let clicked = menu_row(ui, palette, checked, label, Trailing::None).clicked();
    if clicked {
        egui::Popup::close_all(ui.ctx());
    }
    clicked
}

/// Slider with its label and value on the line above.
fn slider_row(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    label: &str,
    value: &mut f32,
    range: std::ops::RangeInclusive<f32>,
    text: impl Fn(f32) -> String,
) -> bool {
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = 18.0;
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add_space(MENU_GUTTER);
            ui.label(caption(palette, label));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add_space(10.0);
                ui.label(caption(palette, text(*value)));
            });
        });
        ui.horizontal(|ui| {
            ui.add_space(MENU_GUTTER);
            ui.spacing_mut().slider_width = ui.available_width() - 10.0;
            let slider = egui::Slider::new(value, range)
                .show_value(false)
                .trailing_fill(true);
            let response = ui.add(slider);
            response.widget_info(|| {
                egui::WidgetInfo::labeled(egui::Role::Slider, ui.is_enabled(), label)
            });
            response.changed()
        })
        .inner
    })
    .inner
}

/// Menu entry that switches `value` and leaves the menu open.
fn menu_check(ui: &mut egui::Ui, palette: &AppPalette, value: &mut bool, label: &str) -> bool {
    let clicked = menu_row(ui, palette, Some(*value), label, Trailing::None).clicked();
    *value ^= clicked;
    clicked
}

#[allow(clippy::too_many_lines)]
pub(super) fn render_view_menu(
    ui: &mut egui::Ui,
    session: &mut SessionTab,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    for mode in SCALINGS {
        if menu_choice(
            ui,
            palette,
            session.scaling == mode,
            scaling_label(locale, mode),
        ) {
            session.scaling = mode;
            if mode == ScalingMode::Fit {
                session.pan = egui::Vec2::ZERO;
            }
        }
    }
    let mut zoom = match session.scaling {
        ScalingMode::Custom(zoom) => zoom * 100.0,
        ScalingMode::Fit | ScalingMode::Actual100 | ScalingMode::AspectFill => 100.0,
    };
    let label = t(locale, "Yakınlaştırma", "Zoom");
    if slider_row(ui, palette, label, &mut zoom, 25.0..=400.0, |zoom| {
        format!("{zoom:.0}%")
    }) {
        session.scaling = ScalingMode::Custom(zoom / 100.0);
    }
    slider_row(
        ui,
        palette,
        t(locale, "Kenarda kaydırma hızı", "Edge scrolling speed"),
        &mut session.bump_scroll_speed,
        0.0..=40.0,
        |speed| {
            if speed < 0.5 {
                t(locale, "Kapalı", "Off").to_owned()
            } else {
                format!("{speed:.0}")
            }
        },
    );
    menu_separator(ui, palette);

    if session.screens.len() > 1 {
        submenu(ui, palette, t(locale, "Monitörler", "Monitors"), |ui| {
            let all = session.monitor_selection == MonitorSelection::All;
            if menu_choice(
                ui,
                palette,
                all,
                t(locale, "Tüm monitörler", "All monitors"),
            ) {
                session.monitor_selection = MonitorSelection::All;
                session.pan = egui::Vec2::ZERO;
            }
            for (index, screen) in session.screens.iter().enumerate() {
                let selection = MonitorSelection::Single(index);
                let label = format!(
                    "{} {} · {} × {}",
                    t(locale, "Monitör", "Monitor"),
                    index + 1,
                    screen.width,
                    screen.height
                );
                if menu_choice(ui, palette, session.monitor_selection == selection, label) {
                    session.monitor_selection = selection;
                    session.pan = egui::Vec2::ZERO;
                }
            }
            menu_separator(ui, palette);
            let label = t(
                locale,
                "Her monitörü ayrı pencerede aç",
                "Open each monitor in its own window",
            );
            if menu_action(ui, palette, label) {
                actions.open_multi_surface = true;
            }
        });
    }
    submenu(
        ui,
        palette,
        t(locale, "Görüntü kalitesi", "Image quality"),
        |ui| {
            for mode in QUALITIES {
                if menu_choice(
                    ui,
                    palette,
                    session.quality_mode == mode,
                    quality_label(locale, mode),
                ) {
                    session.quality_mode = mode;
                    actions.quality_mode_changed = Some(mode);
                }
            }
        },
    );
    submenu(ui, palette, t(locale, "İmleç", "Pointer"), |ui| {
        for mode in [CursorMode::Remote, CursorMode::Dot, CursorMode::Local] {
            if menu_choice(ui, palette, session.cursor_mode == mode, mode.label(locale)) {
                session.cursor_mode = mode;
            }
        }
    });
    if session.extended_desktop_supported {
        menu_separator(ui, palette);
        let label = t(
            locale,
            "Çözünürlüğü pencereye uydur",
            "Match remote resolution to window",
        );
        if menu_action(ui, palette, label) {
            actions.fit_remote_resolution = true;
        }
        let label = t(
            locale,
            "Pencere değiştikçe uydur",
            "Keep matching while resizing",
        );
        menu_check(ui, palette, &mut session.auto_resize, label);
    }
    if menu_action(ui, palette, t(locale, "Ekranı yenile", "Refresh screen")) {
        actions.refresh = true;
    }
}

pub(super) fn render_input_menu(
    ui: &mut egui::Ui,
    session: &mut SessionTab,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    for (label, combo) in [
        ("Ctrl + Alt + Del", SpecialKeyCombo::CtrlAltDel),
        ("Ctrl + Shift + Esc", SpecialKeyCombo::CtrlShiftEsc),
        ("Alt + Tab", SpecialKeyCombo::AltTab),
        ("Alt + F4", SpecialKeyCombo::AltF4),
        ("Win / Super", SpecialKeyCombo::WinSuper),
        ("Print Screen", SpecialKeyCombo::PrintScreen),
    ] {
        if menu_action(ui, palette, label) {
            actions.send_special_keys = Some(combo);
        }
    }
    menu_separator(ui, palette);
    let label = t(locale, "Panoyu yazarak gönder", "Type clipboard text");
    if menu_action(ui, palette, label) {
        actions.type_clipboard = true;
    }
    let has_password = session.session_password.is_some();
    ui.add_enabled_ui(has_password, |ui| {
        let label = t(locale, "Parolayı yazarak gönder", "Type password");
        if menu_action(ui, palette, label) {
            actions.type_password = true;
        }
    });
    menu_separator(ui, palette);
    let mut grab = session.keyboard_grab;
    let label = t(
        locale,
        "Sistem kısayollarını uzağa gönder",
        "Send system shortcuts to remote",
    );
    if menu_check(ui, palette, &mut grab, label) {
        actions.toggle_keyboard_grab = true;
    }
    let label = t(locale, "Yalnızca izle", "View only");
    if menu_check(ui, palette, &mut session.view_only, label) {
        actions.view_only_changed = Some(session.view_only);
    }
    submenu(
        ui,
        palette,
        t(locale, "Pano paylaşımı", "Clipboard sharing"),
        |ui| {
            let mut config = session.clipboard_config.clone();
            let mut changed = false;
            for (value, label) in [
                (
                    &mut config.send_clipboard,
                    t(locale, "Uzağa gönder", "Send to remote"),
                ),
                (
                    &mut config.accept_clipboard,
                    t(locale, "Uzaktan al", "Receive from remote"),
                ),
                (
                    &mut config.force_utf8_legacy,
                    t(
                        locale,
                        "Eski sunucularda UTF-8 kullan",
                        "Use UTF-8 with old servers",
                    ),
                ),
            ] {
                changed |= menu_check(ui, palette, value, label);
            }
            if changed {
                session.clipboard_config = config.clone();
                actions.clipboard_config_changed = Some(config);
            }
        },
    );
}

pub(super) fn render_tools_menu(
    ui: &mut egui::Ui,
    session: &mut SessionTab,
    is_detached: bool,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    let supported = session.file_manager.remote_supported;
    ui.add_enabled_ui(supported, |ui| {
        let label = t(locale, "Dosyalar", "Files");
        if menu_choice(ui, palette, session.file_manager.open, label) {
            session.file_manager.open = !session.file_manager.open;
            if session.file_manager.open {
                session.file_manager.refresh_local();
                actions
                    .extra_inputs
                    .push(session.file_manager.build_list_remote());
            }
        }
    })
    .response
    .on_disabled_hover_text(t(
        locale,
        "Sunucu dosya aktarımını desteklemiyor.",
        "The server does not support file transfer.",
    ));
    let mut label = t(locale, "Sohbet", "Chat").to_owned();
    if session.chat_unread > 0 {
        label = format!("{label} ({})", session.chat_unread);
    }
    if menu_choice(ui, palette, session.chat_open, label) {
        session.chat_open = !session.chat_open;
        session.chat_unread = 0;
    }
    let drawing = session.annotation.is_active();
    let label = t(locale, "Ekrana çiz", "Draw on screen");
    if menu_choice(ui, palette, drawing, label) {
        session.annotation.tool = if drawing {
            AnnotationTool::Off
        } else {
            AnnotationTool::Pen
        };
    }
    menu_separator(ui, palette);
    submenu(
        ui,
        palette,
        t(locale, "Ekran kaydı", "Screen recording"),
        |ui| {
            render_recorder_menu(ui, session, locale, palette);
        },
    );
    submenu(ui, palette, t(locale, "Uzak ses", "Remote audio"), |ui| {
        render_audio_menu(ui, session, locale, palette, actions);
    });
    submenu(ui, palette, t(locale, "Güç", "Power"), |ui| {
        for (code, label) in [
            (XvpCode::Reboot, t(locale, "Yeniden başlat…", "Restart…")),
            (XvpCode::Shutdown, t(locale, "Kapat…", "Shut down…")),
            (XvpCode::Reset, t(locale, "Zorla sıfırla…", "Force reset…")),
        ] {
            if menu_action(ui, palette, label) {
                session.pending_xvp_confirm = Some(code);
            }
        }
    });
    menu_separator(ui, palette);
    let label = if is_detached {
        t(locale, "Ana pencereye geri al", "Move back to main window")
    } else {
        t(locale, "Ayrı pencerede aç", "Open in separate window")
    };
    if menu_action(ui, palette, label) {
        actions.toggle_detach = true;
    }
}

pub(super) fn stop_recording(session: &mut SessionTab, locale: Locale) {
    if let Some(recorder) = session.recorder.take() {
        let done = recorder.stop();
        session.status_note = Some(format!(
            "{}: {}",
            t(locale, "Kayıt tamamlandı", "Recording saved"),
            done.output_path.display()
        ));
    }
}

fn render_recorder_menu(
    ui: &mut egui::Ui,
    session: &mut SessionTab,
    locale: Locale,
    palette: &AppPalette,
) {
    if session.recorder.is_some() {
        if menu_action(ui, palette, t(locale, "Kaydı durdur", "Stop recording")) {
            stop_recording(session, locale);
        }
    } else {
        if menu_action(ui, palette, t(locale, "Kaydı başlat", "Start recording")) {
            match ScreenRecorder::start(
                std::sync::Arc::clone(&session.framebuffer),
                &session.recorder_config,
                session.display_title(),
            ) {
                Ok(recorder) => session.recorder = Some(recorder),
                Err(error) => session.status_note = Some(error),
            }
        }
        menu_separator(ui, palette);
        let config = &mut session.recorder_config;
        for (codec, label) in [
            (
                RecordingCodec::Mjpeg,
                t(locale, "Küçük dosya (MJPEG)", "Small file (MJPEG)"),
            ),
            (
                RecordingCodec::RawBgr24,
                t(
                    locale,
                    "Kayıpsız, büyük dosya (ham AVI)",
                    "Lossless, large file (raw AVI)",
                ),
            ),
        ] {
            let selected = config.codec == codec;
            if menu_row(ui, palette, Some(selected), label, Trailing::None).clicked() {
                config.codec = codec;
            }
        }
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        {
            let mut fps = config.fps as f32;
            let label = t(locale, "Saniyedeki kare", "Frames per second");
            if slider_row(ui, palette, label, &mut fps, 5.0..=30.0, |fps| {
                format!("{fps:.0}")
            }) {
                config.fps = fps.round() as _;
            }
            let mut rate = config.target_bitrate_kbps as f32 / 1000.0;
            let label = t(locale, "Bit hızı", "Bit rate");
            if slider_row(ui, palette, label, &mut rate, 0.5..=10.0, |rate| {
                format!("{rate:.1} Mbit/s")
            }) {
                config.target_bitrate_kbps = (rate * 1000.0).round() as _;
            }
        }
    }
    menu_separator(ui, palette);
    let label = t(locale, "Kayıt klasörünü aç", "Open recordings folder");
    if menu_action(ui, palette, label)
        && let Err(error) = open_folder_in_os(&session.recorder_config.output_dir)
    {
        session.status_note = Some(error);
    }
}

fn render_audio_menu(
    ui: &mut egui::Ui,
    session: &mut SessionTab,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    let mut enabled = session.audio.enabled;
    let label = t(
        locale,
        "Uzak bilgisayarın sesini çal",
        "Play remote computer's sound",
    );
    if menu_check(ui, palette, &mut enabled, label) {
        session.audio.enabled = enabled;
        if !enabled {
            session.audio.clear();
        }
        actions.set_audio_enabled = Some(enabled);
    }
    ui.add_enabled_ui(enabled, |ui| {
        let label = t(locale, "Sessize al", "Mute");
        menu_check(ui, palette, &mut session.audio.muted, label);
        let label = t(locale, "Ses düzeyi", "Volume");
        slider_row(
            ui,
            palette,
            label,
            &mut session.audio.volume,
            0.0..=1.0,
            |volume| format!("{:.0}%", volume * 100.0),
        );
    });
    let status = if !enabled {
        return;
    } else if session.audio.packets_received == 0 {
        t(
            locale,
            "Sunucudan henüz ses gelmedi. Sunucu ses aktarımını desteklemiyor olabilir.",
            "No sound received yet. The server may not support audio.",
        )
        .to_owned()
    } else {
        let device = session.audio.output_device_name.as_deref().unwrap_or("—");
        format!("{device} · {} Hz", session.audio.frequency)
    };
    if session.audio.packets_received > 0 {
        ui.horizontal(|ui| {
            ui.add_space(MENU_GUTTER);
            let width = ui.available_width() - 10.0;
            ui.allocate_ui(egui::vec2(width, 6.0), |ui| {
                progress_bar(ui, palette, session.audio.peak_level);
            });
        });
    }
    ui.add_space(2.0);
    egui::Frame::NONE
        .inner_margin(egui::Margin {
            left: 28,
            right: 10,
            top: 2,
            bottom: 4,
        })
        .show(ui, |ui| {
            ui.add(egui::Label::new(caption(palette, status)).wrap());
        });
}

pub(super) fn render_f8_menu(
    ctx: &egui::Context,
    session: &mut SessionTab,
    is_detached: bool,
    locale: Locale,
    palette: &AppPalette,
    actions: &mut SessionUiActions,
) {
    let (chosen, escape) = show_modal(ctx, "f8_session_menu_modal", 300.0, palette, |ui| {
        modal_title(
            ui,
            palette,
            t(locale, "Oturum menüsü", "Session menu"),
            None,
        );
        menu_style(ui.style_mut());
        let mut chosen = false;
        let mut item = |ui: &mut egui::Ui, label: &str, shortcut: &str| {
            let trailing = if shortcut.is_empty() {
                Trailing::None
            } else {
                Trailing::Text(shortcut)
            };
            let clicked = plain_menu_row(ui, palette, label, trailing).clicked();
            chosen |= clicked;
            clicked
        };
        if item(ui, t(locale, "Tam ekran", "Full screen"), "F11") {
            actions.toggle_fullscreen = true;
        }
        let label = t(
            locale,
            "Sistem kısayollarını gönder",
            "Send system shortcuts",
        );
        if item(ui, label, "Ctrl+Shift+G") {
            actions.toggle_keyboard_grab = true;
        }
        let label = t(locale, "Ctrl+Alt+Del gönder", "Send Ctrl+Alt+Del");
        if item(ui, label, "") {
            actions.send_special_keys = Some(SpecialKeyCombo::CtrlAltDel);
        }
        if item(ui, t(locale, "Ekranı yenile", "Refresh screen"), "") {
            actions.refresh = true;
        }
        let label = if is_detached {
            t(locale, "Ana pencereye geri al", "Move back to main window")
        } else {
            t(locale, "Ayrı pencerede aç", "Open in separate window")
        };
        if item(ui, label, "") {
            actions.toggle_detach = true;
        }
        menu_separator(ui, palette);
        if item(ui, t(locale, "Bağlantıyı kes", "Disconnect"), "") {
            actions.disconnect = true;
        }
        if item(ui, t(locale, "Oturuma dön", "Back to session"), "Esc") {
            // Choosing any entry closes the menu.
        }
        chosen
    });
    if chosen || escape {
        session.f8_menu_open = false;
    }
}
