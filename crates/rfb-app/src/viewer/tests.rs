//! Tests of the windows, drawn without a graphics device.

use rfb_decode::QualityMode;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use rfb_client::{ClipboardConfig, SessionInput, SharedFramebuffer};
use rfb_config::{ConfigError, ConnectCredentialLookup, MigrationReport, SecretBackend};
use rfb_core::{CloseReason, pointer_buttons};
use rfb_crypto::{EncryptionLevel, TrustDecision};
use rfb_framebuffer::OutputPixelOrder;
use rfb_platform::{AssociationStatus, GrabbedKey};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::connection::{
    SessionReplacement, apply_replaced_session_fields, wait_for_security_decision,
};
use super::passwords::{
    CredentialPrefillOutcome, apply_credential_lookup_to_launch_options, format_migration_report,
    format_vault_error,
};
use super::surface::load_app_window_icon;
use super::{CursorMode, MainTab, WindowRole, session_for_window_role, window_frame};
use crate::address_book::{
    AddressBookActions, AddressBookState, AddressBookView, render_address_book,
};
use crate::annotation::AnnotationState;
use crate::audio::AudioEngine;
use crate::dialogs::{
    AuthDialogState, VaultUnlockDialogState, VaultUnlockPurpose, clear_password_edit_state,
};
use crate::file_manager::FileManagerState;
use crate::i18n::{Locale, t};
use crate::inbound_ui::InboundServerState;
use crate::input::{KeyboardState, ScrollAccumulator};
use crate::launch::{EncodingPreset, LaunchOptions};
use crate::recorder::RecorderConfig;
use crate::session_state::{
    MonitorSelection, PendingRedirect, ReconnectState, ScalingMode, SessionTab,
};
use crate::session_ui::render_session_view;
use crate::settings_ui::{
    PasswordStorageView, SettingsDialogState, SettingsView, render_settings_page,
};
use crate::theme::{ThemePreference, apply_theme};
use std::sync::Arc;

#[test]
fn device_row_actions_are_independent_at_both_breakpoints() {
    use crate::address_book::BookmarkEditorState;
    let mut bookmark = BookmarkEditorState::new_for_target("studio.local:5901").to_bookmark();
    bookmark.friendly_name = "Studio".into();
    for (width, locale, dark) in [(440.0, Locale::En, false), (1040.0, Locale::Tr, true)] {
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, dark);
        let mut book = AddressBookState::default();
        let mut host = InboundServerState::default();
        let mut form = LaunchOptions::default();
        let view = AddressBookView {
            bookmarks: std::slice::from_ref(&bookmark),
            recents: &[],
            discovered: &[],
            thumbnails: &HashMap::new(),
            mdns_scanning: false,
            update_available_version: None,
            settings_open: false,
            listening_addr: None,
            last_error: None,
            info_note: None,
            password_save_backend: Some(SecretBackend::OsKeyring),
            locale,
            palette: &palette,
        };
        let mut frame = |events| {
            let mut actions = AddressBookActions::default();
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 540.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    actions =
                        render_address_book(ui, &mut book, &mut host, &mut form, &mut false, &view);
                },
            );
            output.textures_delta.clear();
            (output, actions)
        };
        let _ = frame(vec![]);
        let (output, _) = frame(vec![]);
        let title = text_rect(&output, "Studio");
        let address = text_rect(&output, "studio.local:5901");
        assert!(address.right() < width - 70.0 && !title.intersects(address));
        let y = f32::midpoint(title.center().y, address.center().y);
        let mut click = |pos| {
            let _ = frame(vec![egui::Event::PointerMoved(pos)]);
            let event = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let _ = frame(vec![event(true)]);
            frame(vec![event(false)]).1
        };
        // The pointer over the row shows the star left of the menu button.
        let row_right = width - (if width < 760.0 { 14.0 } else { 24.0 });
        let star = click(egui::pos2(row_right - 50.0, y));
        assert_eq!(star.toggle_favorite.as_ref(), Some(&bookmark.id));
        assert!(star.connect_bookmark.is_none());
        let launch = click(title.center());
        assert_eq!(
            launch.connect_bookmark.as_ref().map(|entry| &entry.id),
            Some(&bookmark.id)
        );
        assert!(launch.toggle_favorite.is_none());
        let menu = click(egui::pos2(row_right - 20.0, y));
        assert!(menu.connect_bookmark.is_none() && menu.toggle_favorite.is_none());
        let (popup, _) = frame(vec![]);
        let edit = text_rect(&popup, t(locale, "Düzenle…", "Edit…"));
        assert!(edit.left() >= 0.0 && edit.right() <= width);
    }
}

pub(super) fn headless_session(id: u64) -> SessionTab {
    let (input_tx, _) = rfb_client::queue();
    SessionTab {
        id,
        connection_gen: 1,
        target: "127.0.0.1:5900".into(),
        username: String::new(),
        encryption: LaunchOptions::default().encryption,
        proxy_setting: String::new(),
        shared: true,
        encoding: EncodingPreset::Auto,
        info: rfb_client::SessionInfo {
            desktop_name: format!("Raspberry Pi — long local workstation {id}"),
            width: 1280,
            height: 720,
            version: rfb_core::RfbVersion::V3_8,
            security_type: rfb_core::SecurityTypeId::None,
            security_detail: "TLS".into(),
            encrypted: true,
            host_fingerprint: None,
            pixel_format: rfb_core::PixelFormat::rgba8888(),
        },
        framebuffer: Arc::new(SharedFramebuffer::new(1280, 720, OutputPixelOrder::Rgba8)),
        input_tx,
        cancel: CancellationToken::new(),
        task: None,
        screens: Vec::new(),
        monitor_selection: MonitorSelection::All,
        scaling: ScalingMode::Fit,
        pan: egui::Vec2::ZERO,
        bump_scroll_speed: 14.0,
        last_layout: None,
        chrome: egui::Vec2::ZERO,
        viewport_layer_id: None,
        toolbar_pinned: true,
        toolbar_revealed_until: None,
        f8_menu_open: false,
        keyboard_grab: false,
        fullscreen: false,
        info_panel_open: false,
        view_only: false,
        button_mask: 0,
        extended_button_mask: 0,
        last_cursor_logical: None,
        cursor_mode: CursorMode::Remote,
        remote_cursor_pos: None,
        server_cursor_pos: None,
        remote_cursor_shape: None,
        cursor_texture: None,
        quality_mode: QualityMode::Auto,
        clipboard_config: ClipboardConfig::default(),
        session_password: None,
        extended_desktop_supported: false,
        auto_resize: false,
        pending_resize: None,
        led_state: 0,
        stats: None,
        bell_until: None,
        keyboard: KeyboardState::new(),
        scroll: ScrollAccumulator::default(),
        status_note: None,
        closed_reason: None,
        reconnect: None,
        chat_open: false,
        auto_launch_chat: true,
        chat_messages: Vec::new(),
        chat_draft: String::new(),
        chat_unread: 0,
        audio: AudioEngine::default(),
        file_manager: FileManagerState::default(),
        annotation: AnnotationState::default(),
        recorder: None,
        recorder_config: RecorderConfig::default(),
        pending_xvp_confirm: None,
        pending_redirect: None,
        thumbnail_saved: false,
        connected_at: Instant::now(),
        started_unix: None,
        last_input: Instant::now(),
        detached_window: None,
    }
}

pub(crate) fn text_rect(output: &egui::FullOutput, label: &str) -> egui::Rect {
    fn find(shape: &egui::Shape, label: &str) -> Option<egui::Rect> {
        match shape {
            egui::Shape::Text(text) if text.galley.job.text == label => {
                Some(text.galley.rect.translate(text.pos.to_vec2()))
            }
            egui::Shape::Vec(shapes) => shapes.iter().find_map(|shape| find(shape, label)),
            _ => None,
        }
    }
    output
        .shapes
        .iter()
        .find_map(|shape| find(&shape.shape, label))
        .unwrap_or_else(|| panic!("missing on screen: {label}"))
}

fn click(
    frame: &mut impl FnMut(Vec<egui::Event>) -> egui::FullOutput,
    pos: egui::Pos2,
) -> egui::FullOutput {
    let _ = frame(vec![egui::Event::PointerMoved(pos)]);
    for pressed in [true, false] {
        let _ = frame(vec![egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        }]);
    }
    frame(Vec::new())
}

#[test]
fn local_headless_chrome_check() {
    for (width, locale, dark) in [(1064.0, Locale::Tr, true), (440.0, Locale::En, false)] {
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, dark);
        let mut tabs: Vec<_> = (0..if width > 600.0 { 2 } else { 8 })
            .map(headless_session)
            .collect();
        let mut active_tab = MainTab::Session(0);
        let texture = ctx.load_texture(
            "headless-desktop",
            egui::ColorImage::filled([1, 1], egui::Color32::DARK_GRAY),
            egui::TextureOptions::NEAREST,
        );
        let mut frame = |events| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 640.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    window_frame::main_title_bar(
                        ui,
                        &tabs,
                        &mut active_tab,
                        None,
                        locale,
                        &palette,
                    );
                    render_session_view(
                        ui,
                        &mut tabs[0],
                        Some((texture.id(), 1280, 720)),
                        false,
                        locale,
                        &palette,
                    );
                    assert!(
                        tabs[0]
                            .last_layout
                            .is_some_and(|layout| layout.image_rect.width() > 0.0)
                    );
                },
            );
            output.textures_delta.clear();
            output
        };
        let _ = frame(Vec::new());
        let output = frame(Vec::new());
        let tools = text_rect(&output, t(locale, "Araçlar", "Tools"));
        assert!(
            tools.center().x < width && tools.bottom() < 80.0,
            "toolbar geometry: {tools:?}"
        );
        let tab = text_rect(&output, t(locale, "Cihazlar", "Devices"));
        assert!(tab.bottom() < 32.0);
        let output = click(&mut frame, tools.center());
        for label in [t(locale, "Dosyalar", "Files"), t(locale, "Güç", "Power")] {
            let item = text_rect(&output, label);
            assert!(
                item.left() >= 0.0 && item.right() <= width,
                "{label}: {item:?}"
            );
        }
        // Another menu replaces the open one, and its submenu opens inside the window.
        let keyboard = text_rect(&output, t(locale, "Klavye", "Keyboard"));
        let output = click(&mut frame, keyboard.center());
        let clipboard = text_rect(&output, t(locale, "Pano paylaşımı", "Clipboard sharing"));
        let output = click(&mut frame, clipboard.center());
        let send = text_rect(&output, t(locale, "Uzağa gönder", "Send to remote"));
        assert!(send.left() >= 0.0 && send.right() <= width, "{send:?}");
        println!(
            "{locale:?} dark={dark} width={width}: tab bottom {}, toolbar label bottom {}, menus and clipboard submenu reachable",
            tab.bottom(),
            tools.bottom()
        );
    }
}

#[test]
fn local_network_page_reaches_scan_and_listening() {
    for (width, locale, dark) in [
        (1180.0, Locale::Tr, false),
        (440.0, Locale::En, true),
        (540.0, Locale::Tr, false),
    ] {
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, dark);
        let mut book = AddressBookState::default();
        let mut inbound = InboundServerState::default();
        let mut defaults = LaunchOptions::default();
        let mut show_password = false;
        let mut toggled = false;
        let view = AddressBookView {
            bookmarks: &[],
            recents: &[],
            discovered: &[],
            thumbnails: &HashMap::new(),
            mdns_scanning: false,
            update_available_version: None,
            settings_open: false,
            listening_addr: None,
            last_error: None,
            info_note: None,
            password_save_backend: Some(SecretBackend::OsKeyring),
            locale,
            palette: &palette,
        };
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 540.0));
        let mut frame = |events| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    let actions = render_address_book(
                        ui,
                        &mut book,
                        &mut inbound,
                        &mut defaults,
                        &mut show_password,
                        &view,
                    );
                    toggled |= actions.toggle_listen;
                },
            );
            output.textures_delta.clear();
            output
        };
        let mut output = frame(Vec::new());
        if width < 760.0 {
            output = click(&mut frame, egui::pos2(30.0, 26.0));
        }
        let lan = text_rect(&output, t(locale, "Yerel ağ", "Local network"));
        let page = click(&mut frame, lan.center());
        let scan = text_rect(&page, t(locale, "Ağı tara", "Scan network"));
        let listen = text_rect(&page, t(locale, "Beklemeye başla", "Start waiting"));
        assert!(screen.contains_rect(scan) && screen.contains_rect(listen));
        let _ = click(&mut frame, listen.center());
        assert!(toggled, "listening must be clickable at {width}");
    }
}

#[test]
fn editor_recovers_after_resize() {
    use crate::address_book::BookmarkEditorState;
    let ctx = egui::Context::default();
    crate::theme::configure_fonts(&ctx);
    let palette = apply_theme(&ctx, false);
    let mut book = AddressBookState::default();
    book.editor = Some(BookmarkEditorState::new_for_target("office.local:5900"));
    let mut inbound = InboundServerState::default();
    let mut defaults = LaunchOptions::default();
    let view = AddressBookView {
        bookmarks: &[],
        recents: &[],
        discovered: &[],
        thumbnails: &HashMap::new(),
        mdns_scanning: false,
        update_available_version: None,
        settings_open: false,
        listening_addr: None,
        last_error: None,
        info_note: None,
        password_save_backend: Some(SecretBackend::OsKeyring),
        locale: Locale::Tr,
        palette: &palette,
    };
    let mut frame = |height| {
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(440.0, height),
                )),
                ..Default::default()
            },
            |ui| {
                render_address_book(
                    ui,
                    &mut book,
                    &mut inbound,
                    &mut defaults,
                    &mut false,
                    &view,
                );
            },
        );
        out.textures_delta.clear();
        out
    };
    for _ in 0..3 {
        let _ = frame(320.0);
    }
    for _ in 0..3 {
        let _ = frame(540.0);
    }
    let output = frame(540.0);
    let button = text_rect(&output, t(view.locale, "Kaydet", "Save"));
    assert!(button.right() < 440.0 && button.bottom() < 540.0);
    let id = egui::Id::unique("bookmark_properties_modal");
    let Some(modal) = ctx.memory(|m| m.area_rect(id)) else {
        panic!("missing modal {id:?}");
    };
    assert!(modal.left() >= 8.0 && modal.right() <= 432.0, "{modal:?}");
}

#[test]
fn session_panels_fit_long_addresses_and_narrow_file_lists() {
    let ctx = egui::Context::default();
    crate::theme::configure_fonts(&ctx);
    let palette = apply_theme(&ctx, true);
    let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(440.0, 540.0));
    let mut session = headless_session(1);
    session.target = "office-workstation-03.west.corporate.example.org:5901".into();
    session.file_manager.remote_supported = true;
    session.file_manager.local_entries = (0..16)
        .map(|i| crate::file_manager::LocalFileEntry {
            name: format!("report-{i}.txt"),
            path: std::path::PathBuf::new(),
            size: 100,
            is_dir: false,
        })
        .collect();
    for info in [true, false] {
        session.info_panel_open = info;
        session.file_manager.open = !info;
        let mut frame = || {
            let mut out = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ui| {
                    render_session_view(ui, &mut session, None, false, Locale::En, &palette);
                },
            );
            out.textures_delta.clear();
            out
        };
        for _ in 0..3 {
            let _ = frame();
        }
        let out = frame();
        if info {
            assert!(screen.contains_rect(text_rect(&out, &session.target)));
            let version = text_rect(&out, "Protocol");
            let resolution = text_rect(&out, "Resolution");
            assert!(resolution.center().y - version.center().y < 80.0);
        } else {
            for label in ["Upload", "Download", "Allow file transfer"] {
                assert!(screen.contains_rect(text_rect(&out, label)), "{label}");
            }
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn local_headless_address_book_and_settings_check() {
    use crate::settings_ui::SettingsTab;

    let ctx = egui::Context::default();
    crate::theme::configure_fonts(&ctx);
    let palette = apply_theme(&ctx, true);
    let mut address_book = AddressBookState::default();
    let mut inbound = InboundServerState::default();
    let mut defaults = LaunchOptions::default();
    let mut show_password = false;
    let mut render = |width, locale, tab: Option<SettingsTab>| {
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 520.0),
                )),
                ..Default::default()
            },
            |ui| {
                let flags = AddressBookView {
                    bookmarks: &[],
                    recents: &[],
                    discovered: &[],
                    thumbnails: &HashMap::new(),
                    mdns_scanning: false,
                    update_available_version: None,
                    settings_open: tab.is_some(),
                    listening_addr: None,
                    last_error: None,
                    info_note: None,
                    password_save_backend: Some(SecretBackend::OsKeyring),
                    locale,
                    palette: &palette,
                };
                if let Some(tab) = tab {
                    render_settings_page(
                        ui,
                        &mut SettingsDialogState {
                            tab,
                            ..Default::default()
                        },
                        &mut defaults,
                        None,
                        &SettingsView {
                            locale,
                            theme_pref: ThemePreference::Dark,
                            palette: &palette,
                            startup_update_check: true,
                            save_thumbnails: true,
                            keep_history: true,
                            history: &[],
                            update_checking: false,
                            association: Some(AssociationStatus::User),
                            update_available_version: None,
                            known_identities: &[],
                            unencrypted_approvals: &[],
                            encrypted_only_hosts: &[],
                            password_storage: PasswordStorageView::default(),
                        },
                    );
                } else {
                    render_address_book(
                        ui,
                        &mut address_book,
                        &mut inbound,
                        &mut defaults,
                        &mut show_password,
                        &flags,
                    );
                }
            },
        );
        output.textures_delta.clear();
        output
    };
    for (width, locale) in [
        (720.0, Locale::Tr),
        (440.0, Locale::Tr),
        (1064.0, Locale::En),
    ] {
        let first = render(width, locale, None);
        let field = t(
            locale,
            "Cihaz ara ya da adres yaz",
            "Search devices or type an address",
        );
        assert!(text_rect(&first, field).right() <= width - 40.0);
        assert!(text_rect(&first, t(locale, "Yeni cihaz", "New device")).right() <= width);
        for (tab, label) in [
            (
                SettingsTab::Connection,
                t(locale, "Şifreleme", "Encryption"),
            ),
            (SettingsTab::General, t(locale, "Dil", "Language")),
            (SettingsTab::System, t(locale, "Güncellemeler", "Updates")),
        ] {
            let _ = render(width, locale, Some(tab));
            let page = render(width, locale, Some(tab));
            let about = text_rect(&page, t(locale, "Hakkında", "About"));
            assert!(
                about.left() >= 0.0 && about.right() <= width,
                "{width}: {about:?}"
            );
            let label = text_rect(&page, label);
            assert!(label.left() >= 15.0, "{tab:?} at {width}: {label:?}");
            if tab == SettingsTab::Connection {
                let preset = text_rect(&page, t(locale, "Otomatik", "Automatic"));
                assert!(preset.right() <= width - 16.0, "{width}: {preset:?}");
            }
        }
    }
}

#[test]
fn embedded_app_window_icon_decodes_cleanly() {
    let icon = load_app_window_icon();
    assert!(icon.is_some(), "embedded 64x64 RGBA PNG icon must decode");
}

#[test]
fn focused_window_role_maps_to_only_its_visible_session() {
    assert_eq!(
        session_for_window_role(WindowRole::Main, MainTab::AddressBook),
        None
    );
    assert_eq!(
        session_for_window_role(WindowRole::Main, MainTab::Session(7)),
        Some((7, None))
    );
    assert_eq!(
        session_for_window_role(WindowRole::Settings, MainTab::Session(7)),
        None
    );
    assert_eq!(
        session_for_window_role(
            WindowRole::DetachedSession { session_id: 9 },
            MainTab::Session(7)
        ),
        Some((9, None))
    );
    assert_eq!(
        session_for_window_role(
            WindowRole::MultiSurfaceMonitor {
                session_id: 11,
                monitor_index: 1,
            },
            MainTab::AddressBook
        ),
        Some((11, Some(1)))
    );
}

#[test]
fn redirect_launch_options_never_carry_password_or_unconfirmed_username() {
    let mut session = headless_session(1);
    session.username = "alice".to_owned();
    session.session_password = Some(Zeroizing::new("old-secret".to_owned()));
    session.encryption = EncryptionLevel::AlwaysMaximum;
    session.proxy_setting = "socks5://proxy:1080".to_owned();
    session.encoding = EncodingPreset::Tight;
    session.quality_mode = QualityMode::High;
    session.scaling = ScalingMode::Actual100;

    let mut opts = LaunchOptions::for_redirect(&session, "::1", 5901);
    assert_eq!(opts.target, "[::1]:5901");
    assert_eq!(
        opts.password.as_str(),
        "",
        "old password must never be copied"
    );
    assert_eq!(
        opts.username, "",
        "old username must not be sent before confirmation or saved-entry match"
    );
    assert_eq!(opts.redirect_prefill_username.as_deref(), Some("alice"));

    // When no saved password exists for the new host, username stays empty (prefill kept).
    let outcome = apply_credential_lookup_to_launch_options(
        &mut opts,
        ConnectCredentialLookup::NotFound,
        true,
        Locale::En,
    );
    assert_eq!(outcome, CredentialPrefillOutcome::Proceed);
    assert_eq!(opts.username, "");
    assert_eq!(opts.password.as_str(), "");
    assert_eq!(opts.redirect_prefill_username.as_deref(), Some("alice"));

    // When the user DOES have a saved password for the NEW host + same account, use it.
    let outcome = apply_credential_lookup_to_launch_options(
        &mut opts,
        ConnectCredentialLookup::Found {
            password: Zeroizing::new("new-host-saved-pw".to_owned()),
            resolved_username: None,
            legacy_key_to_migrate: None,
        },
        true,
        Locale::En,
    );
    assert_eq!(outcome, CredentialPrefillOutcome::Proceed);
    assert_eq!(opts.username, "alice");
    assert_eq!(opts.password.as_str(), "new-host-saved-pw");
    assert!(opts.redirect_prefill_username.is_none());
}

#[test]
fn releasing_input_leaves_nothing_pressed_on_the_server() {
    let (input_tx, mut input_rx) = rfb_client::queue();
    let mut tab = headless_session(1);
    tab.input_tx = input_tx;
    assert!(!tab.has_held_input());

    for tk in tab.keyboard.translate_grabbed(&GrabbedKey {
        key: rfb_platform::SystemKey::SuperLeft,
        down: true,
        modifiers: Vec::new(),
    }) {
        tab.send_key(tk);
    }
    tab.button_mask = pointer_buttons::LEFT;
    tab.remote_cursor_pos = Some((3, 4));
    assert!(tab.has_held_input());
    // A second release has nothing left to do.
    tab.release_input();
    tab.release_input();
    assert!(!tab.has_held_input());

    let mut keys = Vec::new();
    while let Ok(SessionInput::ExtendedKeyEvent { down, .. }) = input_rx.try_recv() {
        keys.push(down);
        if !down {
            break;
        }
    }
    assert_eq!(keys, [true, false]);
    assert_eq!(
        input_rx.try_recv().ok(),
        Some(SessionInput::ExtendedPointerEvent {
            button_mask: 0,
            extended_buttons: 0,
            x: 3,
            y: 4,
        })
    );
    assert!(input_rx.try_recv().is_err());
}

#[test]
fn replace_session_fields_updates_all_metadata_cancels_old_and_wipes_old_password()
-> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread().build()?;
    let mut tab = headless_session(5);
    let old_cancel = tab.cancel.clone();
    tab.target = "old.example:5900".to_owned();
    tab.username = "olduser".to_owned();
    tab.session_password = Some(Zeroizing::new("old-secret-pw".to_owned()));
    tab.encryption = EncryptionLevel::PreferOff;
    tab.proxy_setting = "direct".to_owned();
    tab.pending_redirect = Some(PendingRedirect {
        host: "new.example".to_owned(),
        port: 5902,
        x509_subject: String::new(),
    });

    let new_opts = LaunchOptions {
        target: "new.example:5902".to_owned(),
        username: "newuser".to_owned(),
        password: Zeroizing::new(String::new()),
        encryption: EncryptionLevel::AlwaysMaximum,
        proxy_setting: "socks5://127.0.0.1:1080".to_owned(),
        shared: false,
        view_only: true,
        encoding: EncodingPreset::Zrle,
        quality_mode: QualityMode::Low,
        scaling: ScalingMode::Actual100,
        ..LaunchOptions::default()
    };
    let (new_tx, _) = rfb_client::queue();
    let new_cancel = CancellationToken::new();
    let new_task = rt.spawn(async { CloseReason::UserDisconnect });
    let new_info = tab.info.clone();
    let new_fb = Arc::clone(&tab.framebuffer);

    let new_gen = apply_replaced_session_fields(
        &mut tab,
        &new_opts,
        SessionReplacement {
            info: new_info,
            framebuffer: new_fb,
            input_tx: new_tx,
            cancel: new_cancel,
            task: new_task,
            session_pw: None,
        },
    );
    assert_eq!(new_gen, 2);
    assert!(old_cancel.is_cancelled(), "old session must be cancelled");
    assert_eq!(tab.target, "new.example:5902");
    assert_eq!(tab.username, "newuser");
    assert_eq!(tab.encryption, EncryptionLevel::AlwaysMaximum);
    assert_eq!(tab.proxy_setting, "socks5://127.0.0.1:1080");
    assert!(!tab.shared);
    assert!(tab.view_only);
    assert_eq!(tab.encoding, EncodingPreset::Zrle);
    assert_eq!(tab.quality_mode, QualityMode::Low);
    assert!(tab.session_password.is_none());
    assert!(tab.pending_redirect.is_none());
    assert!(tab.reconnect.is_none());
    Ok(())
}

#[test]
fn redirect_host_sanitization_strips_controls_bidi_and_bounds_length() {
    use crate::session_ui::{format_redirect_target_display, sanitize_server_display_text};

    let evil = "evil\r\n\t\u{202E}moc.elpm\u{2066}axe\u{0000}.lan";
    let clean = sanitize_server_display_text(evil, 64);
    assert!(!clean.contains('\r'));
    assert!(!clean.contains('\n'));
    assert!(!clean.contains('\t'));
    assert!(!clean.contains('\u{202E}'));
    assert!(!clean.contains('\u{2066}'));
    assert!(!clean.contains('\0'));
    assert_eq!(clean, "evilmoc.elpmaxe.lan");

    let huge = "a".repeat(300);
    let bounded = sanitize_server_display_text(&huge, 32);
    assert!(bounded.ends_with('…'));
    assert!(bounded.chars().count() <= 33);

    assert_eq!(format_redirect_target_display("::1", 5901), "[::1]:5901");
}

#[test]
fn password_bearing_types_redact_debug_and_clear_egui_text_edit_state() {
    use crate::address_book::{AddressBookActions, BookmarkEditorState};
    use crate::dialogs::AUTH_PASSWORD_EDIT_ID;

    let secret = "SuperSecret!Pass42";

    let opts = LaunchOptions {
        password: Zeroizing::new(secret.to_owned()),
        ..LaunchOptions::default()
    };
    assert!(!format!("{opts:?}").contains(secret));
    assert!(format!("{opts:?}").contains("[REDACTED]"));

    let auth = AuthDialogState {
        target: "h:5900".to_owned(),
        username: "u".to_owned(),
        password: Zeroizing::new(secret.to_owned()),
        show_password: false,
        remember_password: true,
        hint: None,
    };
    assert!(!format!("{auth:?}").contains(secret));
    assert!(format!("{auth:?}").contains("[REDACTED]"));

    let unlock = VaultUnlockDialogState {
        purpose: VaultUnlockPurpose::Connect {
            target: "h:5900".to_owned(),
        },
        master_password: Zeroizing::new(secret.to_owned()),
        show_password: false,
        error: None,
        busy: false,
    };
    assert!(!format!("{unlock:?}").contains(secret));

    let mut bm_ed = BookmarkEditorState::new_for_target("h:5900");
    bm_ed.password = Zeroizing::new(secret.to_owned());
    assert!(!format!("{bm_ed:?}").contains(secret));

    let ab_act = AddressBookActions {
        save_bookmark: Some((bm_ed.to_bookmark(), Some(Zeroizing::new(secret.to_owned())))),
        ..Default::default()
    };
    assert!(!format!("{ab_act:?}").contains(secret));

    let recon = ReconnectState {
        attempt: 1,
        next_attempt_at: None,
        delay_secs: 2,
        options: opts,
    };
    assert!(!format!("{recon:?}").contains(secret));
    assert!(format!("{recon:?}").contains("[REDACTED]"));

    let mut inbound = InboundServerState::default();
    inbound.password = Zeroizing::new(secret.to_owned());
    assert!(!format!("{inbound:?}").contains(secret));

    // Verify clear_password_edit_state removes egui's TextEditState (including undoer)
    let ctx = egui::Context::default();
    let id = egui::Id::unique(AUTH_PASSWORD_EDIT_ID);
    let mut buf = Zeroizing::new("abc".to_owned());
    let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
        egui::CentralPanel::default().show(ui, |ui| {
            let resp = ui.add(egui::TextEdit::singleline(&mut *buf).id(id).password(true));
            resp.request_focus();
        });
    });
    out.textures_delta.clear();
    let mut out2 = ctx.run_ui(
        egui::RawInput {
            events: vec![egui::Event::Text("xyz".to_owned())],
            ..Default::default()
        },
        |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.add(egui::TextEdit::singleline(&mut *buf).id(id).password(true));
            });
        },
    );
    out2.textures_delta.clear();
    assert!(egui::TextEdit::load_state(&ctx, id).is_some());
    clear_password_edit_state(&ctx, id);
    assert!(egui::TextEdit::load_state(&ctx, id).is_none());
}

#[test]
fn sessions_closed_for_being_idle_wait_for_the_user() -> Result<(), &'static str> {
    let mut tab = headless_session(1);
    let waits = |tab: &SessionTab, reason| {
        ReconnectState::after_close(tab, reason)
            .remaining_secs()
            .is_none()
    };
    assert!(!waits(&tab, CloseReason::RemoteDisconnect));
    tab.last_input = Instant::now()
        .checked_sub(Duration::from_mins(5))
        .ok_or("the computer has just started")?;
    assert!(waits(&tab, CloseReason::RemoteDisconnect));
    assert!(!waits(&tab, CloseReason::NetworkError));
    tab.view_only = true;
    assert!(!waits(&tab, CloseReason::RemoteDisconnect));

    // Every connection gets into the history once.
    assert!(tab.take_history().is_none());
    tab.started_unix = Some(7);
    tab.username = " deniz ".into();
    let entry = tab.take_history().ok_or("no entry")?;
    assert!(!entry.incoming && entry.started_unix == 7);
    assert_eq!(entry.user.as_deref(), Some("deniz"));
    assert!(tab.take_history().is_none());
    Ok(())
}

#[test]
fn vault_error_and_migration_messages_are_clear_and_secret_free() {
    let missing = format_vault_error(Locale::En, &ConfigError::VaultNotFound);
    let version = format_vault_error(Locale::En, &ConfigError::VaultUnsupportedVersion(7));
    let wrong = format_vault_error(Locale::En, &ConfigError::VaultWrongPasswordOrCorrupt);
    assert_ne!(missing, wrong);
    assert_ne!(version, wrong);
    assert!(version.contains('7'));

    let report = MigrationReport {
        moved: 2,
        skipped: 1,
        failed: vec![rfb_config::MigrationFailure {
            target_label: "alice@srv.lan:5900".to_owned(),
            reason: "write failed".to_owned(),
        }],
    };
    let summary = format_migration_report(Locale::En, &report);
    assert!(summary.contains('2'));
    assert!(summary.contains("alice@srv.lan:5900"));
}

#[test]
fn security_prompt_wait_handles_reply_cancel_timeout_and_drop() -> std::io::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    // 1. Immediate reply
    let (tx, rx) = tokio::sync::oneshot::channel();
    let _ = tx.send(TrustDecision::AcceptAndTrust);
    let res = wait_for_security_decision(
        rt.handle(),
        rx,
        CancellationToken::new(),
        Duration::from_secs(5),
    );
    assert_eq!(res, TrustDecision::AcceptAndTrust);

    // 2. Cancellation wakes immediately and rejects
    let (_tx, rx) = tokio::sync::oneshot::channel();
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    rt.spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        cancel_trigger.cancel();
    });
    let start = Instant::now();
    let res = wait_for_security_decision(rt.handle(), rx, cancel, Duration::from_secs(10));
    assert_eq!(res, TrustDecision::Reject);
    assert!(start.elapsed() < Duration::from_secs(2));

    // 3. Timeout expires and rejects
    let (_tx, rx) = tokio::sync::oneshot::channel();
    let res = wait_for_security_decision(
        rt.handle(),
        rx,
        CancellationToken::new(),
        Duration::from_millis(30),
    );
    assert_eq!(res, TrustDecision::Reject);

    // 4. Dropped sender rejects immediately
    let (tx, rx) = tokio::sync::oneshot::channel();
    drop(tx);
    let res = wait_for_security_decision(
        rt.handle(),
        rx,
        CancellationToken::new(),
        Duration::from_secs(5),
    );
    assert_eq!(res, TrustDecision::Reject);
    Ok(())
}
