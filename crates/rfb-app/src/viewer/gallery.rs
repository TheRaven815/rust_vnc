//! Draws every screen to a PNG so layout changes can be reviewed without a server or saved data.
//!
//! `cargo test -p rfb-app gallery::draw -- --ignored` writes to `target/ui-gallery`, or to
//! `RUSTVNC_GALLERY_DIR`. `RUSTVNC_GALLERY_ONLY` limits the run to matching scene names.

#![allow(clippy::expect_used)] // Test-only tool: a failure should stop with its reason.

use super::tests::{headless_session, text_rect};
use std::collections::HashMap;

use rfb_config::{BookmarkEntry, SecretBackend};
use rfb_core::CloseReason;
use rfb_crypto::VerificationPrompt;
use zeroize::Zeroizing;

use super::surface::load_app_icon_texture;
use super::{MainTab, window_frame};
use crate::address_book::{AddressBookState, AddressBookView, render_address_book};
use crate::address_book::{BookmarkEditorState, SidebarFilter, ViewLayout};
use crate::annotation::AnnotationTool;
use crate::dialogs::VaultUnlockPurpose;
use crate::dialogs::{
    AuthDialogState, ConnectingEntry, UpdateDialogState, VaultUnlockDialogState,
    render_auth_dialog, render_connecting_modal, render_security_prompt_modal,
    render_update_dialog, render_vault_unlock_dialog,
};
use crate::file_manager::{
    FolderProgress, LocalFileEntry, TransferDirection, TransferItem, TransferStatus,
};
use crate::i18n::Locale;
use crate::inbound_ui::{ConnectedViewerEntry, FileSharing, InboundServerState};
use crate::launch::LaunchOptions;
use crate::session_state::ChatMessage;
use crate::session_state::SessionTab;
use crate::session_ui::render_session_view;
use crate::settings_ui::SettingsTab;
use crate::settings_ui::{
    PasswordStorageView, SettingsDialogState, SettingsView, VaultStatus, render_settings_page,
};
use crate::theme::{AppPalette, ThemePreference, apply_theme};
use rfb_client::ConnectStage;
use rfb_config::{HistoryEntry, RecentEntry, TofuIdentityRecord, UnencryptedApprovalRecord};
use rfb_core::RemoteFileEntry;
use rfb_crypto::{HostFingerprint, HostIdentityKind};
use rfb_platform::AssociationStatus;
use rfb_server::{MonitorInfo, Password, Role, SharedScreens};

struct Gallery {
    device: wgpu::Device,
    queue: wgpu::Queue,
    dir: std::path::PathBuf,
    only: Option<String>,
    /// Physical pixels per point, from `RUSTVNC_GALLERY_SCALE`.
    scale: f32,
}

/// A text clicked before the picture is taken.
#[derive(Clone, Copy)]
struct Click(&'static str);

impl Gallery {
    fn new() -> Self {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
        let adapter = runtime
            .block_on(instance.request_adapter(&wgpu::RequestAdapterOptions::default()))
            .expect("a graphics adapter");
        let (device, queue) = runtime
            .block_on(adapter.request_device(&wgpu::DeviceDescriptor::default()))
            .expect("a graphics device");
        let dir = std::env::var_os("RUSTVNC_GALLERY_DIR").map_or_else(
            || std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/ui-gallery"),
            Into::into,
        );
        std::fs::create_dir_all(&dir).expect("output folder");
        Self {
            device,
            queue,
            dir,
            only: std::env::var("RUSTVNC_GALLERY_ONLY").ok(),
            scale: std::env::var("RUSTVNC_GALLERY_SCALE")
                .ok()
                .and_then(|scale| scale.parse().ok())
                .unwrap_or(1.0),
        }
    }

    fn shoot(
        &self,
        name: &str,
        (width, height): (f32, f32),
        dark: bool,
        clicks: &[Click],
        mut draw: impl FnMut(&mut egui::Ui, &AppPalette),
    ) {
        if self
            .only
            .as_ref()
            .is_some_and(|only| !name.contains(only.as_str()))
        {
            return;
        }
        let ctx = egui::Context::default();
        crate::theme::configure_fonts(&ctx);
        let palette = apply_theme(&ctx, dark);
        let format = wgpu::TextureFormat::Rgba8Unorm;
        let mut renderer = egui_wgpu::Renderer::new(
            &self.device,
            format,
            egui_wgpu::RendererOptions {
                dithering: false,
                ..Default::default()
            },
        );
        let mut time = 0.0;
        let mut frame = |events: Vec<egui::Event>| {
            time += 0.1;
            let mut input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, height),
                )),
                time: Some(time),
                events,
                ..Default::default()
            };
            input
                .viewports
                .entry(egui::ViewportId::ROOT)
                .or_default()
                .native_pixels_per_point = Some(self.scale);
            let mut output = ctx.run_ui(input, |ui| draw(ui, &palette));
            for (id, deltas) in output.textures_delta.set.drain() {
                for delta in deltas {
                    renderer.update_texture(&self.device, &self.queue, id, &delta);
                }
            }
            output
        };
        let mut output = frame(vec![]);
        for _ in 0..3 {
            output = frame(vec![]);
        }
        for click in clicks {
            let pos = text_rect(&output, click.0).center();
            let _ = frame(vec![egui::Event::PointerMoved(pos)]);
            for pressed in [true, false] {
                let _ = frame(vec![egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                }]);
            }
            for _ in 0..4 {
                output = frame(vec![]);
            }
        }
        let triangles = ctx.tessellate(output.shapes, output.pixels_per_point);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let size = [(width * self.scale) as u32, (height * self.scale) as u32];
        let rgba = self.read_back(&mut renderer, format, size, &triangles);
        let png = rfb_config::encode_rgba_png(size[0], size[1], &rgba).expect("png");
        std::fs::write(self.dir.join(format!("{name}.png")), png).expect("write png");
    }

    fn read_back(
        &self,
        renderer: &mut egui_wgpu::Renderer,
        format: wgpu::TextureFormat,
        size: [u32; 2],
        triangles: &[egui::ClippedPrimitive],
    ) -> Vec<u8> {
        let extent = wgpu::Extent3d {
            width: size[0],
            height: size[1],
            depth_or_array_layers: 1,
        };
        let target = self.device.create_texture(&wgpu::TextureDescriptor {
            label: None,
            size: extent,
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
            view_formats: &[],
        });
        let view = target.create_view(&wgpu::TextureViewDescriptor::default());
        let screen = egui_wgpu::ScreenDescriptor {
            size_in_pixels: size,
            pixels_per_point: self.scale,
        };
        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor::default());
        renderer.update_buffers(&self.device, &self.queue, &mut encoder, triangles, &screen);
        {
            let mut pass = encoder
                .begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: None,
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: &view,
                        depth_slice: None,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Clear(wgpu::Color::BLACK),
                            store: wgpu::StoreOp::Store,
                        },
                    })],
                    depth_stencil_attachment: None,
                    timestamp_writes: None,
                    occlusion_query_set: None,
                    multiview_mask: None,
                })
                .forget_lifetime();
            renderer.render(&mut pass, triangles, &screen);
        }
        let row = (size[0] * 4).next_multiple_of(wgpu::COPY_BYTES_PER_ROW_ALIGNMENT);
        let buffer = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: u64::from(row) * u64::from(size[1]),
            usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
            mapped_at_creation: false,
        });
        encoder.copy_texture_to_buffer(
            target.as_image_copy(),
            wgpu::TexelCopyBufferInfo {
                buffer: &buffer,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(row),
                    rows_per_image: None,
                },
            },
            extent,
        );
        self.queue.submit(Some(encoder.finish()));
        buffer.slice(..).map_async(wgpu::MapMode::Read, |result| {
            result.expect("map picture");
        });
        self.device
            .poll(wgpu::PollType::wait_indefinitely())
            .expect("draw picture");
        let bytes = buffer.slice(..).get_mapped_range().expect("mapped");
        bytes
            .chunks_exact(row as usize)
            .flat_map(|line| line[..size[0] as usize * 4].iter().copied())
            .collect()
    }
}

/// The application icon, uploaded once per context.
fn icon(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let id = egui::Id::unique("gallery_icon");
    if let Some(icon) = ctx.data(|data| data.get_temp(id)) {
        return Some(icon);
    }
    let icon = load_app_icon_texture(ctx)?;
    ctx.data_mut(|data| data.insert_temp(id, icon.clone()));
    Some(icon)
}

fn bookmarks() -> Vec<BookmarkEntry> {
    [
        ("Atölye PC", "192.168.1.24:5900", "ev, windows", true),
        (
            "Raspberry Pi 5",
            "raspberrypi.local:5900",
            "ev, linux",
            true,
        ),
        ("Muhasebe", "10.20.0.14:5901", "ofis", false),
        ("Mac mini", "mac-mini.local:5900", "ofis, macos", false),
        ("Yedek sunucu", "backup.example.org:5902", "sunucu", false),
        (
            "Üretim hattı gösterge ekranı 3",
            "line-3-display.factory.example.org:5900",
            "fabrika",
            false,
        ),
    ]
    .into_iter()
    .map(|(name, target, labels, favorite)| {
        let mut entry = BookmarkEditorState::new_for_target(target).to_bookmark();
        entry.friendly_name = name.into();
        entry.labels = labels.into();
        entry.favorite = favorite;
        entry
    })
    .collect()
}

fn recents() -> Vec<RecentEntry> {
    [
        ("192.168.1.24:5900", Some("deniz"), 14),
        ("10.0.0.7:5901", None, 1),
    ]
    .into_iter()
    .map(|(target, user, count)| RecentEntry {
        host_port: target.into(),
        last_connected_unix: 1_766_000_000,
        username: user.map(Into::into),
        connect_count: count,
    })
    .collect()
}

#[derive(Default)]
struct Book {
    state: AddressBookState,
    inbound: InboundServerState,
    form: LaunchOptions,
    empty: bool,
    banners: bool,
    locale: Locale,
}

impl Book {
    fn draw(&mut self, ui: &mut egui::Ui, palette: &AppPalette) {
        let (saved, recent) = if self.empty {
            (vec![], vec![])
        } else {
            (bookmarks(), recents())
        };
        let icon = icon(ui.ctx());
        let mut tab = MainTab::AddressBook;
        window_frame::main_title_bar(ui, &[], &mut tab, icon.as_ref(), self.locale, palette);
        window_frame::window_buttons(ui.ctx(), palette, false, self.locale);
        render_address_book(
            ui,
            &mut self.state,
            &mut self.inbound,
            &mut self.form,
            &mut false,
            &AddressBookView {
                bookmarks: &saved,
                recents: &recent,
                discovered: &[],
                thumbnails: &HashMap::new(),
                mdns_scanning: false,
                update_available_version: self.banners.then_some("0.2.0"),
                settings_open: false,
                listening_addr: self.banners.then_some("0.0.0.0:5500"),
                last_error: self
                    .banners
                    .then_some("10.0.0.7:5901: bağlantı zaman aşımına uğradı"),
                info_note: None,
                password_save_backend: Some(SecretBackend::OsKeyring),
                locale: self.locale,
                palette,
            },
        );
    }
}

fn desktop(ctx: &egui::Context) -> egui::TextureHandle {
    let mut image = egui::ColorImage::filled([160, 90], egui::Color32::from_rgb(38, 66, 92));
    for y in 0..90 {
        for x in 0..160 {
            let window = (22..108).contains(&x) && (14..68).contains(&y);
            if y >= 85 || (window && y < 18) {
                image[(x, y)] = egui::Color32::from_rgb(28, 32, 38);
            } else if window {
                image[(x, y)] = egui::Color32::from_rgb(236, 238, 241);
            }
        }
    }
    ctx.load_texture("desktop", image, egui::TextureOptions::NEAREST)
}

fn shoot_session(
    gallery: &Gallery,
    name: &str,
    size: (f32, f32),
    dark: bool,
    clicks: &[Click],
    prepare: impl FnOnce(&mut SessionTab),
) {
    let mut tabs: Vec<_> = (0..3).map(headless_session).collect();
    for (tab, title) in tabs
        .iter_mut()
        .zip(["Raspberry Pi 5", "Atölye PC", "Muhasebe"])
    {
        tab.info.desktop_name = title.into();
        tab.info.security_detail = "VeNCrypt TLS 1.3 (X509Vnc)".into();
        tab.info.host_fingerprint = Some(HostFingerprint::from_bytes(b"gallery"));
    }
    tabs[0].file_manager.remote_supported = true;
    prepare(&mut tabs[0]);
    let mut texture = None;
    gallery.shoot(name, size, dark, clicks, |ui, palette| {
        let texture = texture.get_or_insert_with(|| desktop(ui.ctx())).id();
        let mut active = MainTab::Session(0);
        let icon = icon(ui.ctx());
        if !tabs[0].fullscreen {
            let icon = icon.as_ref();
            window_frame::main_title_bar(ui, &tabs, &mut active, icon, Locale::Tr, palette);
            window_frame::window_buttons(ui.ctx(), palette, false, Locale::Tr);
        }
        render_session_view(
            ui,
            &mut tabs[0],
            Some((texture, 1280, 720)),
            false,
            Locale::Tr,
            palette,
        );
    });
}

fn fill_file_manager(tab: &mut SessionTab) {
    let files = &mut tab.file_manager;
    files.open = true;
    files.local_dir = "C:\\Users\\Deniz\\Belgeler".into();
    files.remote_dir = "/home/pi/Belgeler".into();
    for (name, size, is_dir) in [
        ("Faturalar", 0, true),
        ("Projeler", 0, true),
        ("rapor-2026.pdf", 2_481_220, false),
        ("notlar.txt", 812, false),
    ] {
        files.local_entries.push(LocalFileEntry {
            name: name.into(),
            path: name.into(),
            size,
            is_dir,
        });
        files.remote_entries.push(RemoteFileEntry {
            name: name.into(),
            size,
            is_dir,
            modified_unix: 0,
        });
    }
    files.selected_local = Some("rapor-2026.pdf".into());
    let folder = FolderProgress {
        scanned: true,
        files_done: 12,
        files_total: 48,
    };
    for (id, name, done, folder, status) in [
        (1, "notlar.txt", 2_481_220, None, TransferStatus::Completed),
        (2, "Projeler", 620_000, Some(folder), TransferStatus::Active),
        (3, "rapor-2026.pdf", 1_240_000, None, TransferStatus::Active),
    ] {
        files.transfers.items.push(TransferItem {
            id,
            name: name.into(),
            direction: TransferDirection::Upload,
            bytes_done: done,
            total_bytes: 2_481_220,
            folder,
            status,
        });
    }
}

fn history() -> Vec<HistoryEntry> {
    [
        (false, "raspberrypi.local:5900", Some("pi"), 4_500),
        (true, "192.168.1.31:51422", None, 720),
        (false, "192.168.1.24:5900", None, 30),
        (true, "192.168.1.31:51377", Some("deniz"), 7_200),
    ]
    .into_iter()
    .zip([1_798_600_000, 1_798_530_000, 1_798_400_000, 1_798_300_000])
    .map(
        |((incoming, peer, user, length), started_unix)| HistoryEntry {
            incoming,
            peer: peer.into(),
            user: user.map(Into::into),
            security: "VeNCrypt TLS 1.3 (X509Plain)".into(),
            started_unix,
            ended_unix: started_unix + length,
        },
    )
    .collect()
}

fn shoot_settings(
    gallery: &Gallery,
    name: &str,
    size: (f32, f32),
    dark: bool,
    tab: SettingsTab,
    vault: VaultStatus,
) {
    let identities = [
        ("raspberrypi.local:5900", "x509", b"one"),
        ("192.168.1.24:5900", "rsa", b"two"),
    ]
    .map(|(host, kind, seed)| {
        let print = HostFingerprint::from_bytes(seed);
        TofuIdentityRecord {
            host_port: host.into(),
            kind: kind.into(),
            sha256_hex: print.sha256_hex,
            words: print.words,
            first_seen_unix: 1_760_000_000,
            last_seen_unix: 1_766_000_000,
        }
    });
    let mut state = SettingsDialogState {
        tab,
        show_font_licenses: name.ends_with("licenses"),
        ..Default::default()
    };
    let mut defaults = LaunchOptions::default();
    gallery.shoot(name, size, dark, &[], |ui, palette| {
        let icon = icon(ui.ctx());
        window_frame::plain_title_bar(ui, palette, icon.as_ref(), "Ayarlar");
        window_frame::window_buttons(ui.ctx(), palette, false, Locale::Tr);
        render_settings_page(
            ui,
            &mut state,
            &mut defaults,
            icon.as_ref(),
            &SettingsView {
                locale: Locale::Tr,
                theme_pref: ThemePreference::System,
                palette,
                startup_update_check: true,
                save_thumbnails: true,
                keep_history: true,
                history: &history(),
                update_checking: false,
                association: Some(AssociationStatus::User),
                update_available_version: None,
                known_identities: &identities,
                unencrypted_approvals: &[UnencryptedApprovalRecord {
                    host_port: "10.0.0.7:5901".into(),
                    approved_unix: 1_766_000_000,
                }],
                encrypted_only_hosts: &["mac-mini.local:5900".into()],
                password_storage: PasswordStorageView {
                    vault_status: vault,
                    ..Default::default()
                },
            },
        );
    });
}

const WIDE: (f32, f32) = (1064.0, 680.0);
const NARROW: (f32, f32) = (440.0, 600.0);

/// The device page with every optional row, before and after the server is started.
fn draw_running_server(gallery: &Gallery) {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let mut book = Book::default();
    book.state.filter = SidebarFilter::ThisDevice;
    let host = &mut book.inbound;
    host.desktop_name = "Atölye PC (RustVNC)".into();
    host.remember_password = true;
    host.saved_password = Some(Password::Hash(String::new()));
    host.idle_timeout_secs = 1800;
    host.files = FileSharing::Folder;
    host.shared_folder = "D:\\Paylaşılan".into();
    host.screens = SharedScreens::All;
    host.monitors = [(1, 2560, 1440), (2, 1920, 1080)]
        .map(|(id, width, height)| MonitorInfo {
            id,
            name: String::new(),
            x: 0,
            y: 0,
            width,
            height,
            primary: id == 1,
        })
        .into();
    let tall = (WIDE.0, 1080.0);
    gallery.shoot("device-options", tall, true, &[], |ui, pal| {
        book.draw(ui, pal);
    });
    book.inbound.run_test_server(&runtime);
    book.inbound.reverse_target = "192.168.1.40".into();
    book.inbound.connected_viewers.push(ConnectedViewerEntry {
        connection_id: 1,
        peer: "192.168.1.31:51422".into(),
        username: Some("deniz".into()),
        role: Role::Admin,
        security_detail: "VeNCrypt TLS 1.3 (X509Plain)".into(),
        started_unix: 0,
    });
    for (name, size) in [("device-running", WIDE), ("device-running-narrow", NARROW)] {
        gallery.shoot(name, size, true, &[], |ui, pal| {
            book.draw(ui, pal);
        });
    }
    book.inbound.stop(runtime.handle());
}

#[test]
#[ignore = "draws pictures for a person to look at; needs a graphics adapter"]
fn draw_home() {
    let gallery = Gallery::new();

    for (dark, mode) in [(true, "dark"), (false, "light")] {
        let mut book = Book::default();
        gallery.shoot(&format!("home-{mode}"), WIDE, dark, &[], |ui, pal| {
            book.draw(ui, pal);
        });
        let mut book = Book::default();
        book.state.show_quick_options = true;
        book.banners = true;
        gallery.shoot(
            &format!("home-options-{mode}"),
            WIDE,
            dark,
            &[],
            |ui, pal| {
                book.draw(ui, pal);
            },
        );
        let mut book = Book::default();
        book.state.layout = ViewLayout::Grid;
        gallery.shoot(&format!("home-grid-{mode}"), WIDE, dark, &[], |ui, pal| {
            book.draw(ui, pal);
        });
        let mut book = Book::default();
        gallery.shoot(
            &format!("home-narrow-{mode}"),
            NARROW,
            dark,
            &[],
            |ui, pal| {
                book.draw(ui, pal);
            },
        );
        let mut book = Book::default();
        book.state.filter = SidebarFilter::ThisDevice;
        gallery.shoot(&format!("device-{mode}"), WIDE, dark, &[], |ui, pal| {
            book.draw(ui, pal);
        });
    }
    draw_running_server(&gallery);

    for (name, query) in [
        ("home-search", "ras"),
        ("home-search-address", "192.168.1.40"),
    ] {
        let mut book = Book::default();
        book.state.query = query.into();
        gallery.shoot(name, WIDE, true, &[], |ui, pal| book.draw(ui, pal));
    }

    let mut book = Book {
        empty: true,
        ..Default::default()
    };
    gallery.shoot("home-empty", WIDE, true, &[], |ui, pal| book.draw(ui, pal));
    for (name, filter) in [
        ("home-recent", SidebarFilter::Recents),
        ("home-lan", SidebarFilter::LocalNetwork),
    ] {
        let mut book = Book::default();
        book.state.filter = filter;
        gallery.shoot(name, WIDE, true, &[], |ui, pal| book.draw(ui, pal));
    }
    let mut book = Book {
        locale: Locale::En,
        ..Default::default()
    };
    gallery.shoot("home-en", WIDE, false, &[], |ui, pal| book.draw(ui, pal));
    let mut book = Book::default();
    book.state.filter = SidebarFilter::ThisDevice;
    gallery.shoot("device-narrow", NARROW, true, &[], |ui, pal| {
        book.draw(ui, pal);
    });
    for (name, size) in [("editor", WIDE), ("editor-narrow", NARROW)] {
        let mut book = Book::default();
        book.state.editor = bookmarks().first().map(BookmarkEditorState::from_bookmark);
        gallery.shoot(name, size, true, &[], |ui, pal| book.draw(ui, pal));
    }
}

#[test]
#[ignore = "draws pictures for a person to look at; needs a graphics adapter"]
fn draw_sessions() {
    let gallery = Gallery::new();
    for (dark, mode) in [(true, "dark"), (false, "light")] {
        shoot_session(
            &gallery,
            &format!("session-{mode}"),
            WIDE,
            dark,
            &[],
            |_| {},
        );
        shoot_session(
            &gallery,
            &format!("session-tools-{mode}"),
            WIDE,
            dark,
            &[Click("Araçlar")],
            |_| {},
        );
    }
    for (name, clicks) in [
        ("session-view", &[Click("Görünüm")][..]),
        ("session-keyboard", &[Click("Klavye")]),
        ("session-monitors", &[Click("Görünüm"), Click("Monitörler")]),
        (
            "session-clipboard",
            &[Click("Klavye"), Click("Pano paylaşımı")],
        ),
        ("session-audio", &[Click("Araçlar"), Click("Uzak ses")]),
        ("session-record", &[Click("Araçlar"), Click("Ekran kaydı")]),
    ] {
        shoot_session(&gallery, name, WIDE, true, clicks, |tab| {
            tab.extended_desktop_supported = true;
            tab.screens = vec![
                rfb_core::Screen {
                    id: 0,
                    x: 0,
                    y: 0,
                    width: 1280,
                    height: 720,
                    flags: 0,
                };
                2
            ];
        });
    }
    shoot_session(&gallery, "session-closed", WIDE, true, &[], |tab| {
        tab.closed_reason = Some(CloseReason::UserDisconnect);
        tab.status_note = Some("Sunucu bağlantıyı kapattı.".into());
    });
    shoot_session(&gallery, "session-narrow", NARROW, true, &[], |_| {});
    shoot_session(&gallery, "session-info", WIDE, true, &[], |tab| {
        tab.info_panel_open = true;
    });
    shoot_session(&gallery, "session-chat", WIDE, true, &[], |tab| {
        tab.chat_open = true;
        for (from_local, text) in [
            (false, "Merhaba, ekranı görebiliyor musun?"),
            (true, "Evet, bağlandım."),
        ] {
            tab.chat_messages.push(ChatMessage {
                from_local,
                text: text.into(),
                timestamp: "14:32:07".into(),
            });
        }
    });
    shoot_session(
        &gallery,
        "session-files",
        WIDE,
        true,
        &[],
        fill_file_manager,
    );
    shoot_session(
        &gallery,
        "session-files-narrow",
        NARROW,
        true,
        &[],
        fill_file_manager,
    );
    shoot_session(&gallery, "session-f8", WIDE, true, &[], |tab| {
        tab.f8_menu_open = true;
    });
    shoot_session(&gallery, "session-draw", WIDE, true, &[], |tab| {
        tab.annotation.tool = AnnotationTool::Pen;
    });
    shoot_session(&gallery, "session-power", WIDE, true, &[], |tab| {
        tab.pending_xvp_confirm = Some(rfb_core::XvpCode::Reboot);
    });
    shoot_session(&gallery, "session-fullscreen", WIDE, true, &[], |tab| {
        tab.fullscreen = true;
    });
}

#[test]
#[ignore = "draws pictures for a person to look at; needs a graphics adapter"]
fn draw_settings() {
    let gallery = Gallery::new();
    for (name, tab, vault) in [
        (
            "settings-general",
            SettingsTab::General,
            VaultStatus::NotCreated,
        ),
        (
            "settings-connection",
            SettingsTab::Connection,
            VaultStatus::NotCreated,
        ),
        (
            "settings-passwords",
            SettingsTab::Passwords,
            VaultStatus::NotCreated,
        ),
        (
            "settings-vault",
            SettingsTab::Passwords,
            VaultStatus::Unlocked { entry_count: 4 },
        ),
        (
            "settings-servers",
            SettingsTab::KnownServers,
            VaultStatus::NotCreated,
        ),
        (
            "settings-history",
            SettingsTab::History,
            VaultStatus::NotCreated,
        ),
        (
            "settings-system",
            SettingsTab::System,
            VaultStatus::NotCreated,
        ),
        (
            "settings-about",
            SettingsTab::About,
            VaultStatus::NotCreated,
        ),
        (
            "settings-about-licenses",
            SettingsTab::About,
            VaultStatus::NotCreated,
        ),
    ] {
        shoot_settings(&gallery, name, (760.0, 580.0), true, tab, vault);
    }
    shoot_settings(
        &gallery,
        "settings-connection-light",
        (760.0, 580.0),
        false,
        SettingsTab::Connection,
        VaultStatus::NotCreated,
    );
    shoot_settings(
        &gallery,
        "settings-general-narrow",
        NARROW,
        true,
        SettingsTab::General,
        VaultStatus::NotCreated,
    );
}

#[test]
#[ignore = "draws pictures for a person to look at; needs a graphics adapter"]
#[allow(clippy::too_many_lines)]
fn draw_dialogs() {
    let gallery = Gallery::new();
    let modal = (720.0, 560.0);
    gallery.shoot("dialog-connecting", modal, true, &[], |ui, pal| {
        let entry = |attempt_id, target, stage| ConnectingEntry {
            attempt_id,
            target,
            stage,
        };
        render_connecting_modal(
            ui.ctx(),
            &[
                entry(1, "raspberrypi.local:5900", &ConnectStage::Authenticating),
                entry(2, "10.0.0.7:5901", &ConnectStage::ConnectingTcp),
            ],
            Locale::Tr,
            pal,
        );
    });
    for (dark, name) in [(true, "dialog-auth"), (false, "dialog-auth-light")] {
        let mut auth = AuthDialogState {
            target: "raspberrypi.local:5900".into(),
            username: "pi".into(),
            password: Zeroizing::new("sample".into()),
            show_password: false,
            remember_password: true,
            hint: Some("Parola kabul edilmedi. Yeniden deneyin.".into()),
        };
        gallery.shoot(name, modal, dark, &[], |ui, pal| {
            render_auth_dialog(
                ui.ctx(),
                &mut auth,
                SecretBackend::OsKeyring,
                true,
                Locale::Tr,
                pal,
            );
        });
    }
    let mut vault = VaultUnlockDialogState {
        purpose: VaultUnlockPurpose::Connect {
            target: "raspberrypi.local:5900".into(),
        },
        master_password: Zeroizing::new(String::new()),
        show_password: false,
        error: None,
        busy: false,
    };
    gallery.shoot("dialog-vault", modal, true, &[], |ui, pal| {
        render_vault_unlock_dialog(ui.ctx(), &mut vault, Locale::Tr, pal);
    });
    let (known, observed) = (
        HostFingerprint::from_bytes(b"known"),
        HostFingerprint::from_bytes(b"observed"),
    );
    let host = "raspberrypi.local:5900".to_owned();
    for (name, prompt) in [
        (
            "dialog-first-use",
            VerificationPrompt::FirstUse {
                host: host.clone(),
                kind: HostIdentityKind::X509Certificate,
                fingerprint: observed.clone(),
            },
        ),
        (
            "dialog-changed",
            VerificationPrompt::IdentityChanged {
                host: host.clone(),
                kind: HostIdentityKind::X509Certificate,
                expected_hex: known.sha256_hex.clone(),
                observed: observed.clone(),
            },
        ),
        (
            "dialog-kind-changed",
            VerificationPrompt::IdentityKindChanged {
                host: host.clone(),
                known_kind: HostIdentityKind::X509Certificate,
                known_hex: known.sha256_hex.clone(),
                observed_kind: HostIdentityKind::RsaPublicKey,
                observed: observed.clone(),
            },
        ),
        (
            "dialog-unencrypted",
            VerificationPrompt::UnencryptedConnection {
                host: host.clone(),
                security_type: rfb_core::SecurityTypeId::VncAuth,
            },
        ),
        (
            "dialog-downgrade",
            VerificationPrompt::EncryptionDowngrade {
                host,
                security_type: rfb_core::SecurityTypeId::VncAuth,
            },
        ),
    ] {
        gallery.shoot(name, modal, true, &[], |ui, pal| {
            render_security_prompt_modal(ui.ctx(), &prompt, 1, Locale::Tr, pal);
        });
    }
    for (name, state) in [
        (
            "dialog-update-current",
            UpdateDialogState::UpToDate {
                current_version: "0.1.4".into(),
                latest_version: Some("0.1.4".into()),
                release_url: String::new(),
            },
        ),
        (
            "dialog-update-error",
            UpdateDialogState::Error {
                message: "GitHub'a ulaşılamadı: bağlantı zaman aşımına uğradı.".into(),
                release_url: String::new(),
            },
        ),
    ] {
        gallery.shoot(name, modal, true, &[], |ui, pal| {
            render_update_dialog(ui.ctx(), &state, Locale::Tr, pal);
        });
    }
}
