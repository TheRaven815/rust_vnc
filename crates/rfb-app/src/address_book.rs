//! `RealVNC` Connect-style Address Book, Direct Connection bar, Scope/Labels sidebar,
//! Grid (with SQLite desktop thumbnails) & List views, and Bookmark Properties modal (P4.1.2).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rfb_config::{BookmarkEntry, RecentEntry};
use rfb_core::branding;
use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;
use rfb_transport::DiscoveredServer;

use crate::dialogs::{paint_hairline, show_compact_modal};
use crate::i18n::{Locale, t};
use crate::inbound_ui::{InboundPanelActions, InboundServerState, render_inbound_panel};
use crate::session_state::ScalingMode;
use crate::theme::{
    AppPalette, ThemePreference, badge_pill, danger_button, ghost_button, paint_monitor_glyph,
    paint_status_dot, pill_toggle, primary_button, secondary_button, section_header,
    sidebar_nav_item,
};
use crate::viewer::{EncodingPreset, LaunchOptions};

/// Active left-sidebar navigation filter in the Address Book.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SidebarFilter {
    /// All saved bookmarks.
    #[default]
    All,
    /// Only starred favorite bookmarks.
    Favorites,
    /// Recent connection history (`recents` table).
    Recents,
    /// LAN servers discovered via mDNS (`_rfb._tcp.local.`).
    LocalNetwork,
    /// Embedded Inbound VNC Server ("This Device / Bu Cihaz").
    ThisDevice,
    /// Filter by Scope / Team name.
    Scope(String),
    /// Filter by Label / Folder tag.
    Label(String),
}

/// Address book display layout mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewLayout {
    /// Visual cards with cached desktop preview PNG thumbnails.
    #[default]
    Grid,
    /// Compact tabular rows.
    List,
}

/// Sort order for bookmarks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortOrder {
    /// Favorites first, then alphabetical friendly name.
    #[default]
    FavoritesThenName,
    /// Alphabetical friendly name.
    NameAsc,
    /// Most recently connected first.
    LastConnected,
}

/// State of the Bookmark Properties modal (Create / Edit).
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct BookmarkEditorState {
    /// Existing bookmark ID (empty -> generate on save).
    pub id: String,
    /// Display name.
    pub friendly_name: String,
    /// Target host / IP.
    pub host: String,
    /// TCP port string.
    pub port_text: String,
    /// Optional username.
    pub username: String,
    /// Optional password to store in OS Keyring.
    pub password: String,
    /// Save password in OS Keyring flag.
    pub save_password_in_keyring: bool,
    /// Comma-separated labels / folders.
    pub labels: String,
    /// Scope / Team name.
    pub scope: String,
    /// Encryption policy.
    pub encryption: EncryptionLevel,
    /// Quality preset.
    pub quality: QualityMode,
    /// Scaling preset.
    pub scaling: ScalingMode,
    /// View-only flag.
    pub view_only: bool,
    /// Shared flag.
    pub shared: bool,
    /// Favorite star flag.
    pub favorite: bool,
}

impl BookmarkEditorState {
    /// Creates an empty modal pre-populated with `target` if provided.
    #[must_use]
    pub fn new_for_target(target: &str) -> Self {
        let (host, port) = split_host_port_loose(target);
        Self {
            id: String::new(),
            friendly_name: host.clone(),
            host,
            port_text: port.to_string(),
            username: String::new(),
            password: String::new(),
            save_password_in_keyring: false,
            labels: String::new(),
            scope: "Local".to_owned(),
            encryption: EncryptionLevel::PreferOn,
            quality: QualityMode::Auto,
            scaling: ScalingMode::Fit,
            view_only: false,
            shared: true,
            favorite: false,
        }
    }

    /// Creates an editor populated from an existing [`BookmarkEntry`].
    #[must_use]
    pub fn from_bookmark(bm: &BookmarkEntry) -> Self {
        let quality = match bm.quality.to_ascii_lowercase().as_str() {
            "high" => QualityMode::High,
            "medium" => QualityMode::Medium,
            "low" => QualityMode::Low,
            _ => QualityMode::Auto,
        };
        Self {
            id: bm.id.clone(),
            friendly_name: bm.friendly_name.clone(),
            host: bm.host.clone(),
            port_text: bm.port.to_string(),
            username: bm.username.clone().unwrap_or_default(),
            password: String::new(),
            save_password_in_keyring: false,
            labels: bm.labels.clone(),
            scope: if bm.scope.is_empty() {
                "Local".to_owned()
            } else {
                bm.scope.clone()
            },
            encryption: EncryptionLevel::parse(&bm.encryption).unwrap_or(EncryptionLevel::PreferOn),
            quality,
            scaling: ScalingMode::from_bookmark_str(&bm.scaling),
            view_only: bm.view_only,
            shared: bm.shared,
            favorite: bm.favorite,
        }
    }

    /// Converts editor fields into a persisted [`BookmarkEntry`].
    #[must_use]
    pub fn to_bookmark(&self) -> BookmarkEntry {
        let port = self
            .port_text
            .trim()
            .parse::<u16>()
            .unwrap_or(branding::DEFAULT_RFB_PORT);
        let host = self.host.trim().to_owned();
        let id = if self.id.trim().is_empty() {
            format!("{}:{port}", host.to_ascii_lowercase())
        } else {
            self.id.clone()
        };
        let friendly_name = if self.friendly_name.trim().is_empty() {
            format!("{host}:{port}")
        } else {
            self.friendly_name.trim().to_owned()
        };
        let quality_str = match self.quality {
            QualityMode::High => "High",
            QualityMode::Medium => "Medium",
            QualityMode::Low => "Low",
            QualityMode::Auto | QualityMode::Custom => "Auto",
        };
        BookmarkEntry {
            id,
            host,
            port,
            friendly_name,
            username: (!self.username.trim().is_empty()).then(|| self.username.trim().to_owned()),
            labels: self.labels.trim().to_owned(),
            encryption: format!("{:?}", self.encryption),
            view_only: self.view_only,
            shared: self.shared,
            favorite: self.favorite,
            last_connected_unix: None,
            quality: quality_str.to_owned(),
            scaling: self.scaling.to_bookmark_str(),
            scope: if self.scope.trim().is_empty() {
                "Local".to_owned()
            } else {
                self.scope.trim().to_owned()
            },
        }
    }
}

/// Persistent UI state for the Address Book home screen.
#[derive(Debug)]
pub struct AddressBookState {
    /// Active left sidebar category.
    pub filter: SidebarFilter,
    /// Search box query.
    pub search_query: String,
    /// Grid vs List mode.
    pub layout: ViewLayout,
    /// Sort order.
    pub sort: SortOrder,
    /// Direct Connection bar input text.
    pub direct_target: String,
    /// Whether the Direct Connection bar should grab keyboard focus next frame (`Ctrl+K`).
    pub focus_direct_bar: bool,
    /// Show Direct Connection autocomplete dropdown.
    pub show_autocomplete: bool,
    /// Show quick connection options popover (username/password/encryption/proxy/encoding).
    pub show_quick_options: bool,
    /// Active Bookmark Properties modal, if open.
    pub editor: Option<BookmarkEditorState>,
    /// Active right-click context menu `(bookmark_id, screen_pos)` (avoids `Frame::context_menu`
    /// overlaying `Sense::click()` on top of child buttons inside cards/rows).
    pub context_menu_target: Option<(String, egui::Pos2)>,
}

impl Default for AddressBookState {
    fn default() -> Self {
        Self {
            filter: SidebarFilter::All,
            search_query: String::new(),
            layout: ViewLayout::Grid,
            sort: SortOrder::FavoritesThenName,
            direct_target: String::new(),
            focus_direct_bar: false,
            show_autocomplete: false,
            show_quick_options: false,
            editor: None,
            context_menu_target: None,
        }
    }
}

/// Actions emitted by one frame of the Address Book UI.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct AddressBookActions {
    /// Connect using the Direct Connection bar (`direct_target`) + quick form options.
    pub connect_direct: bool,
    /// Connect directly to a saved bookmark.
    pub connect_bookmark: Option<BookmarkEntry>,
    /// Connect directly to a recent or mDNS target `(target, optional_username)`.
    pub connect_target: Option<(String, Option<String>)>,
    /// Save a created or edited bookmark `(entry, optional_new_password_for_keyring)`.
    pub save_bookmark: Option<(BookmarkEntry, Option<String>)>,
    /// Toggle favorite flag on a bookmark ID.
    pub toggle_favorite: Option<String>,
    /// Delete bookmark (and optionally forget stored keyring password).
    pub delete_bookmark: Option<(String, bool)>,
    /// Export bookmark as a `.vnc` file into the user's config folder.
    pub export_vnc_file: Option<BookmarkEntry>,
    /// Toggle Reverse VNC listening mode.
    pub toggle_listen: bool,
    /// Start mDNS LAN scan.
    pub scan_mdns: bool,
    /// Cycle theme preference (`System -> Dark -> Light`).
    pub cycle_theme: bool,
    /// Toggle UI language (`TR <-> EN`).
    pub toggle_locale: bool,
    /// Export Windows `rustvnc://` & `.vnc` registration `.reg` helper.
    pub export_uri_registration: bool,
    /// Export a secret-redacted diagnostics ZIP bundle (`P7.6`).
    pub export_diagnostics_zip: bool,
    /// Check GitHub Releases for a newer version (or open the update dialog).
    pub check_updates: bool,
    /// Open the update modal directly for an already-discovered newer version.
    pub open_update_modal: bool,
    /// Actions emitted by the embedded Inbound Server panel ("This Device").
    pub inbound: InboundPanelActions,
}

/// Read-only view data passed into [`render_address_book`].
pub struct AddressBookView<'a> {
    /// Saved bookmarks from SQLite.
    pub bookmarks: &'a [BookmarkEntry],
    /// Recent connections from SQLite.
    pub recents: &'a [RecentEntry],
    /// Discovered mDNS servers.
    pub discovered: &'a [DiscoveredServer],
    /// Cached GPU thumbnail textures keyed by `bookmark.id`.
    pub thumbnails: &'a HashMap<String, egui::TextureHandle>,
    /// Whether mDNS scan is currently in progress.
    pub mdns_scanning: bool,
    /// Whether a GitHub Releases update check is currently in flight.
    pub update_checking: bool,
    /// Latest available version string (without leading `v`) when an update is ready.
    pub update_available_version: Option<&'a str>,
    /// Reverse VNC listening bind address, if active.
    pub listening_addr: Option<&'a str>,
    /// Last error banner.
    pub last_error: Option<&'a str>,
    /// Informational status banner.
    pub info_note: Option<&'a str>,
    /// Active UI locale.
    pub locale: Locale,
    /// Active theme preference.
    pub theme_pref: ThemePreference,
    /// Resolved color palette.
    pub palette: &'a AppPalette,
}

/// Renders the `RealVNC` Connect-inspired Address Book main interface (P4.1.2).
#[allow(clippy::too_many_lines)]
pub fn render_address_book(
    ctx: &egui::Context,
    ab: &mut AddressBookState,
    inbound: &mut InboundServerState,
    quick_form: &mut LaunchOptions,
    show_password: &mut bool,
    view: &AddressBookView<'_>,
) -> AddressBookActions {
    let mut actions = AddressBookActions::default();
    let loc = view.locale;

    // 1. Unified Top Direct Connection Bar
    egui::TopBottomPanel::top("ab_direct_bar")
        .frame(
            egui::Frame::NONE
                .fill(view.palette.topbar_bg)
                .stroke(egui::Stroke::new(1.0_f32, view.palette.border_subtle))
                .inner_margin(egui::Margin::symmetric(16, 10)),
        )
        .show(ctx, |ui| {
            render_direct_connection_bar(ui, ab, quick_form, show_password, view, &mut actions);
        });

    // 2. Left Navigation Sidebar
    egui::SidePanel::left("ab_sidebar")
        .resizable(true)
        .default_width(228.0)
        .min_width(196.0)
        .max_width(296.0)
        .frame(
            egui::Frame::NONE
                .fill(view.palette.sidebar_bg)
                .stroke(egui::Stroke::new(1.0_f32, view.palette.border_subtle))
                .inner_margin(egui::Margin::same(12)),
        )
        .show(ctx, |ui| {
            render_sidebar(ui, ab, inbound, quick_form, view, &mut actions);
        });

    // 3. Central Address Book Workspace
    egui::CentralPanel::default()
        .frame(
            egui::Frame::NONE
                .fill(view.palette.canvas_bg)
                .inner_margin(egui::Margin::same(18)),
        )
        .show(ctx, |ui| {
            if ab.filter == SidebarFilter::ThisDevice {
                actions.inbound = render_inbound_panel(ui, inbound, loc, view.palette);
                return;
            }
            if let Some(err) = view.last_error {
                render_banner(ui, err, view.palette.danger, view.palette.danger_soft);
                ui.add_space(10.0);
            }
            if let Some(new_ver) = view.update_available_version {
                if render_update_banner(ui, new_ver, loc, view.palette) {
                    actions.open_update_modal = true;
                }
                ui.add_space(10.0);
            }
            if let Some(note) = view.info_note {
                render_banner(ui, note, view.palette.accent, view.palette.accent_soft);
                ui.add_space(10.0);
            }
            if let Some(addr) = view.listening_addr {
                let msg = if loc == Locale::Tr {
                    format!("Reverse VNC Dinleniyor: {addr} (sunucu bağlantısı bekleniyor)")
                } else {
                    format!("Reverse VNC Listening on {addr} (waiting for server)")
                };
                render_banner(ui, &msg, view.palette.success, view.palette.success_soft);
                ui.add_space(10.0);
            }

            render_content_toolbar(ui, ab, view, &mut actions);
            ui.add_space(14.0);

            egui::ScrollArea::vertical().show(ui, |ui| match &ab.filter {
                SidebarFilter::Recents => render_recents_list(ui, ab, view, &mut actions),
                SidebarFilter::LocalNetwork => render_mdns_list(ui, view, &mut actions),
                _ => render_bookmarks_view(ui, ab, view, &mut actions),
            });
        });

    // 4. Floating Right-Click Context Menu for Bookmark Cards & List Rows
    if let Some((bm_id, pos)) = ab.context_menu_target.clone() {
        if let Some(bm) = view.bookmarks.iter().find(|b| b.id == bm_id).cloned() {
            let mut close_menu = ctx.input(|i| i.key_pressed(egui::Key::Escape));
            let area_resp = egui::Area::new(egui::Id::new("ab_bookmark_ctx_menu"))
                .fixed_pos(pos)
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style())
                        .fill(view.palette.card_bg)
                        .stroke(egui::Stroke::new(1.0_f32, view.palette.card_stroke))
                        .show(ui, |ui| {
                            ui.set_min_width(190.0);
                            if render_bookmark_context_menu(ui, &bm, ab, loc, &mut actions) {
                                close_menu = true;
                            }
                        });
                });
            if ctx.input(|i| i.pointer.any_pressed()) && !area_resp.response.contains_pointer() {
                close_menu = true;
            }
            if close_menu {
                ab.context_menu_target = None;
            }
        } else {
            ab.context_menu_target = None;
        }
    }

    // 5. Bookmark Properties Modal
    if let Some(mut editor) = ab.editor.take() {
        let mut keep_open = true;
        render_bookmark_editor_modal(ctx, &mut editor, view, &mut actions, &mut keep_open);
        if keep_open {
            ab.editor = Some(editor);
        }
    }

    actions
}

#[allow(clippy::too_many_lines)]
fn render_direct_connection_bar(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    quick_form: &mut LaunchOptions,
    show_password: &mut bool,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;

        // Clean architectural wordmark (no noisy version pills)
        ui.label(
            egui::RichText::new(branding::APP_DISPLAY_NAME)
                .size(15.0)
                .strong()
                .color(pal.text_primary),
        );
        ui.add_space(10.0);

        let bar_w = (ui.available_width() - 420.0).max(200.0);
        let bar_resp = ui.add_sized(
            [bar_w, 32.0],
            egui::TextEdit::singleline(&mut ab.direct_target)
                .vertical_align(egui::Align::Center)
                .margin(egui::Margin::symmetric(10, 5))
                .hint_text(t(
                    loc,
                    "Doğrudan bağlantı: host:port veya rustvnc://... (Ctrl+K)",
                    "Direct connect: host:port or rustvnc://... (Ctrl+K)",
                )),
        );
        if ab.focus_direct_bar {
            bar_resp.request_focus();
            ab.focus_direct_bar = false;
        }
        if bar_resp.gained_focus() || bar_resp.changed() {
            ab.show_autocomplete = true;
        }
        let enter_connect = bar_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        // Single primary CTA on the Address Book screen
        let connect_clicked = ui
            .add(primary_button(pal, t(loc, "Bağlan", "Connect")).min_size(egui::vec2(82.0, 32.0)))
            .clicked()
            || enter_connect;
        if connect_clicked && !ab.direct_target.trim().is_empty() {
            ab.direct_target.trim().clone_into(&mut quick_form.target);
            ab.show_autocomplete = false;
            actions.connect_direct = true;
        }

        if ui
            .add(
                pill_toggle(pal, ab.show_quick_options, t(loc, "Seçenekler", "Options"))
                    .min_size(egui::vec2(88.0, 32.0)),
            )
            .clicked()
        {
            ab.show_quick_options = !ab.show_quick_options;
        }

        if ui
            .add(
                secondary_button(pal, t(loc, "+ Kaydet", "+ Save"))
                    .min_size(egui::vec2(78.0, 32.0)),
            )
            .on_hover_text(t(
                loc,
                "Adres defterine yeni cihaz ekle",
                "Add new computer to address book",
            ))
            .clicked()
        {
            ab.editor = Some(BookmarkEditorState::new_for_target(&ab.direct_target));
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add(ghost_button(pal, loc.short_label()).min_size(egui::vec2(36.0, 30.0)))
                .on_hover_text(t(loc, "Dili değiştir (TR/EN)", "Switch language (TR/EN)"))
                .clicked()
            {
                actions.toggle_locale = true;
            }
            let theme_lbl = match view.theme_pref {
                ThemePreference::System => t(loc, "Tema: Oto", "Theme: Auto"),
                ThemePreference::Dark => t(loc, "Tema: Koyu", "Theme: Dark"),
                ThemePreference::Light => t(loc, "Tema: Açık", "Theme: Light"),
            };
            if ui
                .add(ghost_button(pal, theme_lbl).min_size(egui::vec2(84.0, 30.0)))
                .on_hover_text(t(
                    loc,
                    "Temayı değiştir (Oto / Koyu / Açık)",
                    "Cycle theme (Auto / Dark / Light)",
                ))
                .clicked()
            {
                actions.cycle_theme = true;
            }
        });
    });

    // Autocomplete suggestion strip
    if ab.show_autocomplete && !ab.direct_target.trim().is_empty() {
        let q = ab.direct_target.trim().to_ascii_lowercase();
        let mut suggestions: Vec<(String, String, Option<String>)> = Vec::new();
        for bm in view.bookmarks {
            let target = bm.target_string();
            if target.to_ascii_lowercase().contains(&q)
                || bm.friendly_name.to_ascii_lowercase().contains(&q)
            {
                suggestions.push((
                    format!("{} ({target})", bm.friendly_name),
                    target,
                    bm.username.clone(),
                ));
            }
        }
        for rec in view.recents {
            if rec.host_port.to_ascii_lowercase().contains(&q)
                && !suggestions.iter().any(|(_, t, _)| t == &rec.host_port)
            {
                suggestions.push((
                    rec.host_port.clone(),
                    rec.host_port.clone(),
                    rec.username.clone(),
                ));
            }
        }
        if !suggestions.is_empty() {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(t(loc, "Öneriler:", "Suggestions:"))
                        .size(12.0)
                        .color(pal.text_muted),
                );
                for (label, target, user) in suggestions.into_iter().take(5) {
                    if ui
                        .add(secondary_button(pal, label).min_size(egui::vec2(0.0, 26.0)))
                        .clicked()
                    {
                        ab.direct_target.clone_from(&target);
                        if let Some(u) = user {
                            quick_form.username = u;
                        }
                        ab.show_autocomplete = false;
                        quick_form.target = target;
                        actions.connect_direct = true;
                    }
                }
                if ui
                    .add(ghost_button(pal, "×").min_size(egui::vec2(26.0, 26.0)))
                    .clicked()
                {
                    ab.show_autocomplete = false;
                }
            });
        }
    }

    // Collapsible quick connection parameters bar
    if ab.show_quick_options {
        ui.add_space(10.0);
        egui::Frame::NONE
            .fill(pal.card_bg)
            .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
            .corner_radius(egui::CornerRadius::same(5))
            .inner_margin(egui::Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(t(loc, "Kullanıcı:", "User:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        [140.0, 30.0],
                        egui::TextEdit::singleline(&mut quick_form.username)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4))
                            .hint_text(t(loc, "opsiyonel", "optional")),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(t(loc, "Parola:", "Password:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        [140.0, 30.0],
                        egui::TextEdit::singleline(&mut quick_form.password)
                            .password(!*show_password)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    let toggle_pw = if *show_password {
                        t(loc, "Gizle", "Hide")
                    } else {
                        t(loc, "Göster", "Show")
                    };
                    if ui
                        .add(secondary_button(pal, toggle_pw).min_size(egui::vec2(62.0, 30.0)))
                        .clicked()
                    {
                        *show_password = !*show_password;
                    }
                    ui.add_space(6.0);
                    ui.checkbox(
                        &mut quick_form.remember_password,
                        t(loc, "Keyring'e kaydet", "Save to Keyring"),
                    );
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(t(loc, "Güvenlik:", "Security:"))
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("quick_enc")
                        .width(148.0)
                        .selected_text(quick_form.encryption.label())
                        .show_ui(ui, |ui| {
                            for level in [
                                EncryptionLevel::PreferOn,
                                EncryptionLevel::AlwaysMaximum,
                                EncryptionLevel::PreferOff,
                                EncryptionLevel::AlwaysOff,
                            ] {
                                ui.selectable_value(
                                    &mut quick_form.encryption,
                                    level,
                                    level.label(),
                                );
                            }
                        });
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new("Encoding:").color(pal.text_secondary));
                    egui::ComboBox::from_id_salt("quick_enc_preset")
                        .width(118.0)
                        .selected_text(quick_form.encoding.label())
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
                                ui.selectable_value(
                                    &mut quick_form.encoding,
                                    preset,
                                    preset.label(),
                                );
                            }
                        });
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new("Proxy:").color(pal.text_secondary));
                    ui.add_sized(
                        [140.0, 30.0],
                        egui::TextEdit::singleline(&mut quick_form.proxy_setting)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4))
                            .hint_text("direct"),
                    );
                    ui.add_space(6.0);
                    ui.checkbox(&mut quick_form.shared, t(loc, "Paylaşımlı", "Shared"));
                    ui.checkbox(
                        &mut quick_form.view_only,
                        t(loc, "Sadece İzle", "View Only"),
                    );
                });
            });
    }
}

#[allow(clippy::too_many_lines)]
fn render_sidebar(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    inbound: &InboundServerState,
    quick_form: &mut LaunchOptions,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;

    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 3.0;

        section_header(ui, pal, t(loc, "ADRES DEFTERİ", "ADDRESS BOOK"));
        ui.add_space(4.0);

        if sidebar_nav_item(
            ui,
            pal,
            ab.filter == SidebarFilter::All,
            t(loc, "Tüm Bilgisayarlar", "All Computers"),
            view.bookmarks.len(),
        )
        .clicked()
        {
            ab.filter = SidebarFilter::All;
        }

        let fav_count = view.bookmarks.iter().filter(|b| b.favorite).count();
        if sidebar_nav_item(
            ui,
            pal,
            ab.filter == SidebarFilter::Favorites,
            t(loc, "Favoriler", "Favorites"),
            fav_count,
        )
        .clicked()
        {
            ab.filter = SidebarFilter::Favorites;
        }

        if sidebar_nav_item(
            ui,
            pal,
            ab.filter == SidebarFilter::Recents,
            t(loc, "Son Bağlantılar", "Recent"),
            view.recents.len(),
        )
        .clicked()
        {
            ab.filter = SidebarFilter::Recents;
        }

        if sidebar_nav_item(
            ui,
            pal,
            ab.filter == SidebarFilter::LocalNetwork,
            t(loc, "Yerel Ağ (mDNS)", "Local Network"),
            view.discovered.len(),
        )
        .clicked()
        {
            ab.filter = SidebarFilter::LocalNetwork;
        }

        ui.add_space(12.0);
        section_header(ui, pal, t(loc, "BU CİHAZ (SUNUCU)", "THIS DEVICE (HOST)"));
        ui.add_space(4.0);
        let inbound_label = if inbound.is_running() {
            t(loc, "Gelen Sunucu (Açık)", "Inbound Server (On)")
        } else {
            t(loc, "Bu Cihaz / Sunucu", "This Device / Server")
        };
        let inbound_badge = inbound.active_viewer_count() + inbound.pending_approval_count();
        if sidebar_nav_item(
            ui,
            pal,
            ab.filter == SidebarFilter::ThisDevice,
            inbound_label,
            inbound_badge,
        )
        .clicked()
        {
            ab.filter = SidebarFilter::ThisDevice;
        }

        // Scopes / Teams
        let mut scopes: BTreeMap<String, usize> = BTreeMap::new();
        for bm in view.bookmarks {
            let sc = if bm.scope.trim().is_empty() {
                "Local".to_owned()
            } else {
                bm.scope.trim().to_owned()
            };
            *scopes.entry(sc).or_insert(0) += 1;
        }
        if !scopes.is_empty() {
            ui.add_space(16.0);
            section_header(ui, pal, t(loc, "KAPSAM / TAKIM", "SCOPES / TEAMS"));
            ui.add_space(4.0);
            for (scope, count) in scopes {
                let selected = ab.filter == SidebarFilter::Scope(scope.clone());
                if sidebar_nav_item(ui, pal, selected, &scope, count).clicked() {
                    ab.filter = SidebarFilter::Scope(scope);
                }
            }
        }

        // Labels
        let mut labels: BTreeMap<String, usize> = BTreeMap::new();
        for bm in view.bookmarks {
            let unique: BTreeSet<String> = bm.label_list().into_iter().collect();
            for lbl in unique {
                *labels.entry(lbl).or_insert(0) += 1;
            }
        }
        if !labels.is_empty() {
            ui.add_space(16.0);
            section_header(ui, pal, t(loc, "ETİKETLER", "LABELS"));
            ui.add_space(4.0);
            for (lbl, count) in labels {
                let selected = ab.filter == SidebarFilter::Label(lbl.clone());
                if sidebar_nav_item(ui, pal, selected, &format!("#{lbl}"), count).clicked() {
                    ab.filter = SidebarFilter::Label(lbl);
                }
            }
        }

        ui.add_space(18.0);
        ui.separator();
        ui.add_space(12.0);
        section_header(ui, pal, t(loc, "ARAÇLAR", "TOOLS"));
        ui.add_space(6.0);

        let full_w = ui.available_width().max(150.0);
        if view.mdns_scanning {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    egui::RichText::new(t(loc, "Ağ taranıyor...", "Scanning LAN..."))
                        .color(pal.text_secondary),
                );
            });
        } else if ui
            .add(
                secondary_button(pal, t(loc, "Yerel Ağı Tara (mDNS)", "Scan LAN (mDNS)"))
                    .min_size(egui::vec2(full_w, 30.0)),
            )
            .clicked()
        {
            actions.scan_mdns = true;
            ab.filter = SidebarFilter::LocalNetwork;
        }

        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("Reverse VNC")
                .size(12.0)
                .color(pal.text_secondary),
        );
        ui.add_space(2.0);
        ui.add_enabled(
            view.listening_addr.is_none(),
            egui::TextEdit::singleline(&mut quick_form.listen_bind)
                .desired_width(full_w)
                .vertical_align(egui::Align::Center)
                .margin(egui::Margin::symmetric(8, 5)),
        );
        ui.add_space(4.0);
        let listen_btn = if view.listening_addr.is_some() {
            danger_button(pal, t(loc, "Dinlemeyi Durdur", "Stop Listening"))
                .min_size(egui::vec2(full_w, 30.0))
        } else {
            secondary_button(pal, t(loc, "Dinlemeyi Başlat", "Start Listening"))
                .min_size(egui::vec2(full_w, 30.0))
        };
        if ui.add(listen_btn).clicked() {
            actions.toggle_listen = true;
        }

        ui.add_space(10.0);
        if ui
            .add(
                ghost_button(
                    pal,
                    t(loc, "Protokol Kaydı (.reg)", "URI Registration (.reg)"),
                )
                .min_size(egui::vec2(full_w, 28.0)),
            )
            .on_hover_text(t(
                loc,
                "Windows için rustvnc:// ve .vnc dosya ilişkilendirme (.reg) dosyası oluştur",
                "Export Windows registry (.reg) file for rustvnc:// URI and .vnc files",
            ))
            .clicked()
        {
            actions.export_uri_registration = true;
        }
        ui.add_space(4.0);
        if ui
            .add(
                ghost_button(
                    pal,
                    t(loc, "Tanılama Paketi (.zip)", "Diagnostics Bundle (.zip)"),
                )
                .min_size(egui::vec2(full_w, 28.0)),
            )
            .on_hover_text(t(
                loc,
                "Parola ve token'lardan arındırılmış log + yapılandırma + sistem bilgisi ZIP paketi oluştur",
                "Export a secret-redacted ZIP archive containing logs, config summary, and system info",
            ))
            .clicked()
        {
            actions.export_diagnostics_zip = true;
        }
        ui.add_space(4.0);
        if view.update_checking {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(13.0).color(pal.accent));
                ui.label(
                    egui::RichText::new(t(
                        loc,
                        "Güncelleme kontrol ediliyor...",
                        "Checking for updates...",
                    ))
                    .size(12.0)
                    .color(pal.text_secondary),
                );
            });
        } else {
            let upd_label = if let Some(new_ver) = view.update_available_version {
                if loc == Locale::Tr {
                    format!("Güncelleme Mevcut (v{new_ver})")
                } else {
                    format!("Update Available (v{new_ver})")
                }
            } else {
                t(loc, "Güncellemeleri Kontrol Et", "Check for Updates").to_owned()
            };
            let upd_btn = if view.update_available_version.is_some() {
                primary_button(pal, upd_label).min_size(egui::vec2(full_w, 28.0))
            } else {
                ghost_button(pal, upd_label).min_size(egui::vec2(full_w, 28.0))
            };
            if ui
                .add(upd_btn)
                .on_hover_text(t(
                    loc,
                    "GitHub Releases üzerinden yeni sürüm kontrolü yap ve güncelle",
                    "Check GitHub Releases for a newer version and update",
                ))
                .clicked()
            {
                if view.update_available_version.is_some() {
                    actions.open_update_modal = true;
                } else {
                    actions.check_updates = true;
                }
            }
        }
        ui.add_space(10.0);
        ui.label(
            egui::RichText::new(format!(
                "{} v{}",
                branding::APP_DISPLAY_NAME,
                branding::APP_VERSION
            ))
            .size(11.0)
            .color(pal.text_muted),
        );
    });
}

fn render_update_banner(
    ui: &mut egui::Ui,
    new_version: &str,
    locale: Locale,
    pal: &AppPalette,
) -> bool {
    let mut clicked = false;
    egui::Frame::NONE
        .fill(pal.accent_soft)
        .stroke(egui::Stroke::new(1.0_f32, pal.accent))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let msg = if locale == Locale::Tr {
                    format!(
                        "Yeni sürüm mevcut: v{new_version} (kurulu: v{})",
                        branding::APP_VERSION
                    )
                } else {
                    format!(
                        "New version available: v{new_version} (installed: v{})",
                        branding::APP_VERSION
                    )
                };
                ui.label(
                    egui::RichText::new(msg)
                        .strong()
                        .color(pal.accent_soft_text),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            primary_button(
                                pal,
                                t(locale, "İndir ve Güncelle", "Download & Update"),
                            )
                            .min_size(egui::vec2(126.0, 26.0)),
                        )
                        .clicked()
                    {
                        clicked = true;
                    }
                });
            });
        });
    clicked
}

fn render_content_toolbar(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;

        ui.add_sized(
            [264.0, 32.0],
            egui::TextEdit::singleline(&mut ab.search_query)
                .vertical_align(egui::Align::Center)
                .margin(egui::Margin::symmetric(10, 5))
                .hint_text(t(
                    loc,
                    "Cihaz, IP veya etiket ara...",
                    "Search device, IP or label...",
                )),
        );
        if !ab.search_query.is_empty()
            && ui
                .add(secondary_button(pal, "×").min_size(egui::vec2(30.0, 32.0)))
                .clicked()
        {
            ab.search_query.clear();
        }

        let sort_lbl = match ab.sort {
            SortOrder::FavoritesThenName => t(loc, "Sırala: Favori + Ad", "Sort: Favorites"),
            SortOrder::NameAsc => t(loc, "Sırala: Ad (A-Z)", "Sort: Name (A-Z)"),
            SortOrder::LastConnected => t(loc, "Sırala: Son Bağlantı", "Sort: Last Connected"),
        };
        egui::ComboBox::from_id_salt("ab_sort")
            .width(180.0)
            .height(220.0)
            .selected_text(sort_lbl)
            .show_ui(ui, |ui| {
                ui.selectable_value(
                    &mut ab.sort,
                    SortOrder::FavoritesThenName,
                    t(loc, "Favori + Ad", "Favorites + Name"),
                );
                ui.selectable_value(
                    &mut ab.sort,
                    SortOrder::NameAsc,
                    t(loc, "Ad (A-Z)", "Name (A-Z)"),
                );
                ui.selectable_value(
                    &mut ab.sort,
                    SortOrder::LastConnected,
                    t(loc, "Son Bağlantı", "Last Connected"),
                );
            });

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // Crisp lightly-squared segmented Grid / List switcher
            egui::Frame::NONE
                .fill(pal.sidebar_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
                .corner_radius(egui::CornerRadius::same(4))
                .inner_margin(egui::Margin::same(2))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 2.0;
                        if ui
                            .add(
                                pill_toggle(
                                    pal,
                                    ab.layout == ViewLayout::List,
                                    t(loc, "Liste", "List"),
                                )
                                .min_size(egui::vec2(58.0, 26.0)),
                            )
                            .clicked()
                        {
                            ab.layout = ViewLayout::List;
                        }
                        if ui
                            .add(
                                pill_toggle(
                                    pal,
                                    ab.layout == ViewLayout::Grid,
                                    t(loc, "Kartlar", "Grid"),
                                )
                                .min_size(egui::vec2(64.0, 26.0)),
                            )
                            .clicked()
                        {
                            ab.layout = ViewLayout::Grid;
                        }
                    });
                });

            if ui
                .add(
                    secondary_button(pal, t(loc, "+ Yeni Bilgisayar", "+ New Computer"))
                        .min_size(egui::vec2(132.0, 32.0)),
                )
                .clicked()
            {
                ab.editor = Some(BookmarkEditorState::new_for_target(""));
            }
        });
    });
    let _ = actions;
}

#[allow(clippy::too_many_lines)]
fn render_bookmarks_view(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    let q = ab.search_query.trim().to_ascii_lowercase();
    let mut filtered: Vec<&BookmarkEntry> = view
        .bookmarks
        .iter()
        .filter(|bm| match &ab.filter {
            SidebarFilter::All => true,
            SidebarFilter::Favorites => bm.favorite,
            SidebarFilter::Scope(s) => bm.scope.eq_ignore_ascii_case(s),
            SidebarFilter::Label(l) => bm
                .label_list()
                .iter()
                .any(|item| item.eq_ignore_ascii_case(l)),
            SidebarFilter::Recents | SidebarFilter::LocalNetwork | SidebarFilter::ThisDevice => {
                false
            }
        })
        .filter(|bm| {
            q.is_empty()
                || bm.friendly_name.to_ascii_lowercase().contains(&q)
                || bm.host.to_ascii_lowercase().contains(&q)
                || bm.labels.to_ascii_lowercase().contains(&q)
                || bm.scope.to_ascii_lowercase().contains(&q)
        })
        .collect();

    match ab.sort {
        SortOrder::FavoritesThenName => filtered.sort_by(|a, b| {
            b.favorite.cmp(&a.favorite).then_with(|| {
                a.friendly_name
                    .to_ascii_lowercase()
                    .cmp(&b.friendly_name.to_ascii_lowercase())
            })
        }),
        SortOrder::NameAsc => filtered.sort_by(|a, b| {
            a.friendly_name
                .to_ascii_lowercase()
                .cmp(&b.friendly_name.to_ascii_lowercase())
        }),
        SortOrder::LastConnected => {
            filtered.sort_by_key(|a| std::cmp::Reverse(a.last_connected_unix));
        }
    }

    if filtered.is_empty() {
        ui.add_space(48.0);
        ui.vertical_centered(|ui| {
            egui::Frame::NONE
                .fill(pal.card_bg)
                .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
                .corner_radius(egui::CornerRadius::same(6))
                .inner_margin(egui::Margin::symmetric(36, 30))
                .show(ui, |ui| {
                    ui.set_max_width(440.0);
                    ui.vertical_centered(|ui| {
                        let (icon_rect, _) =
                            ui.allocate_exact_size(egui::vec2(64.0, 50.0), egui::Sense::hover());
                        paint_monitor_glyph(
                            ui.painter(),
                            icon_rect.center(),
                            1.15,
                            pal.text_muted,
                            pal.accent,
                        );
                        ui.add_space(10.0);
                        ui.label(
                            egui::RichText::new(t(
                                loc,
                                "Kayıtlı bilgisayar bulunamadı",
                                "No saved computers found",
                            ))
                            .size(17.0)
                            .strong()
                            .color(pal.text_primary),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(t(
                                loc,
                                "Üstteki doğrudan bağlantı çubuğundan hemen bağlanabilir veya adres defterine yeni cihaz ekleyebilirsiniz.",
                                "Connect directly from the top bar or save computers here for quick access.",
                            ))
                            .size(13.5)
                            .color(pal.text_secondary),
                        );
                        ui.add_space(16.0);
                        if ui
                            .add(
                                primary_button(
                                    pal,
                                    t(loc, "+ İlk Cihazı Ekle", "+ Add First Computer"),
                                )
                                .min_size(egui::vec2(164.0, 34.0)),
                            )
                            .clicked()
                        {
                            ab.editor =
                                Some(BookmarkEditorState::new_for_target(&ab.direct_target));
                        }
                    });
                });
        });
        return;
    }

    match ab.layout {
        ViewLayout::Grid => {
            // Explicit row-of-vertical-cards layout (avoids egui::Grid horizontal cell collapse!)
            let card_w = 264.0_f32;
            let gap = 14.0_f32;
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let cols = (((ui.available_width() + gap) / (card_w + gap)).floor() as usize).max(1);
            for row in filtered.chunks(cols) {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for bm in row {
                        render_bookmark_card(ui, bm, card_w, ab, view, actions);
                    }
                });
                ui.add_space(gap);
            }
        }
        ViewLayout::List => {
            for bm in filtered {
                render_bookmark_row(ui, bm, ab, view, actions);
                ui.add_space(6.0);
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn render_bookmark_card(
    ui: &mut egui::Ui,
    bm: &BookmarkEntry,
    width: f32,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    let inner_w = width - 22.0;

    let resp = egui::Frame::NONE
        .fill(pal.card_bg)
        .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::same(11))
        .show(ui, |ui| {
            // Strict vertical allocation so thumbnail, title, IP, tags, and buttons stack cleanly
            ui.allocate_ui_with_layout(
                egui::vec2(inner_w, 0.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    ui.set_width(inner_w);
                    ui.spacing_mut().item_spacing.y = 6.0;

                    // 1. Desktop Thumbnail Preview (16:9, click to connect)
                    let thumb_h = (inner_w * 9.0 / 16.0).round();
                    let thumb_size = egui::vec2(inner_w, thumb_h);
                    let (thumb_rect, thumb_resp) =
                        ui.allocate_exact_size(thumb_size, egui::Sense::click());
                    let thumb_stroke = if thumb_resp.hovered() {
                        egui::Stroke::new(1.0_f32, pal.accent)
                    } else {
                        egui::Stroke::new(1.0_f32, pal.border_subtle)
                    };
                    if let Some(tex) = view.thumbnails.get(&bm.id) {
                        ui.painter().image(
                            tex.id(),
                            thumb_rect,
                            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                            egui::Color32::WHITE,
                        );
                        ui.painter().rect_stroke(
                            thumb_rect,
                            3.0,
                            thumb_stroke,
                            egui::StrokeKind::Inside,
                        );
                    } else {
                        ui.painter().rect(
                            thumb_rect,
                            3.0,
                            pal.input_bg,
                            thumb_stroke,
                            egui::StrokeKind::Inside,
                        );
                        paint_monitor_glyph(
                            ui.painter(),
                            thumb_rect.center(),
                            1.05,
                            pal.text_muted,
                            pal.accent,
                        );
                    }
                    if thumb_resp.double_clicked() || thumb_resp.clicked() {
                        actions.connect_bookmark = Some(bm.clone());
                    }

                    // 2. Title + Favorite Star (never overlaps address)
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&bm.friendly_name)
                                    .size(14.5)
                                    .strong()
                                    .color(pal.text_primary),
                            )
                            .truncate(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let star = if bm.favorite { "★" } else { "☆" };
                            let star_color = if bm.favorite {
                                pal.warning
                            } else {
                                pal.text_muted
                            };
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new(star).size(14.0).color(star_color),
                                    )
                                    .fill(egui::Color32::TRANSPARENT)
                                    .stroke(egui::Stroke::NONE)
                                    .min_size(egui::vec2(24.0, 22.0)),
                                )
                                .clicked()
                            {
                                actions.toggle_favorite = Some(bm.id.clone());
                            }
                        });
                    });

                    // 3. Dedicated Address Line
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(bm.target_string())
                                .size(12.0)
                                .monospace()
                                .color(pal.text_secondary),
                        )
                        .truncate(),
                    );

                    // 4. Compact Metadata Tags (single-line chips, never vertical wrapping!)
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(5.0, 4.0);
                        paint_status_dot(ui, pal.success, &bm.encryption);
                        badge_pill(ui, pal.success_soft, pal.success, &bm.encryption);
                        for lbl in bm.label_list().into_iter().take(2) {
                            badge_pill(ui, pal.sidebar_bg, pal.text_secondary, &format!("#{lbl}"));
                        }
                    });

                    ui.add_space(4.0);
                    ui.separator();

                    // 5. Quiet Action Footer (understated Connect + Properties)
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if ui
                            .add(
                                secondary_button(pal, t(loc, "Bağlan", "Connect"))
                                    .min_size(egui::vec2(96.0, 28.0)),
                            )
                            .clicked()
                        {
                            actions.connect_bookmark = Some(bm.clone());
                        }
                        if ui
                            .add(
                                ghost_button(pal, t(loc, "Özellikler", "Properties"))
                                    .min_size(egui::vec2(82.0, 28.0)),
                            )
                            .clicked()
                        {
                            ab.editor = Some(BookmarkEditorState::from_bookmark(bm));
                        }
                    });
                },
            );
        })
        .response;

    if resp.contains_pointer()
        && ui.input(|i| i.pointer.secondary_clicked())
        && let Some(pos) = ui.ctx().pointer_interact_pos()
    {
        ab.context_menu_target = Some((bm.id.clone(), pos));
    }
}

fn render_bookmark_row(
    ui: &mut egui::Ui,
    bm: &BookmarkEntry,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;

    let resp = egui::Frame::NONE
        .fill(pal.card_bg)
        .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let star = if bm.favorite { "★" } else { "☆" };
                let star_color = if bm.favorite {
                    pal.warning
                } else {
                    pal.text_muted
                };
                if ui
                    .add(
                        egui::Button::new(egui::RichText::new(star).size(14.0).color(star_color))
                            .fill(egui::Color32::TRANSPARENT)
                            .stroke(egui::Stroke::NONE)
                            .min_size(egui::vec2(24.0, 24.0)),
                    )
                    .clicked()
                {
                    actions.toggle_favorite = Some(bm.id.clone());
                }
                ui.label(
                    egui::RichText::new(&bm.friendly_name)
                        .size(14.0)
                        .strong()
                        .color(pal.text_primary),
                );
                ui.label(
                    egui::RichText::new(bm.target_string())
                        .size(12.5)
                        .monospace()
                        .color(pal.text_secondary),
                );
                if let Some(u) = &bm.username {
                    ui.label(
                        egui::RichText::new(format!("({u})"))
                            .size(12.0)
                            .color(pal.text_muted),
                    );
                }
                badge_pill(ui, pal.success_soft, pal.success, &bm.encryption);
                for lbl in bm.label_list().into_iter().take(2) {
                    badge_pill(ui, pal.sidebar_bg, pal.text_secondary, &format!("#{lbl}"));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add(
                            ghost_button(pal, t(loc, "Sil", "Delete"))
                                .min_size(egui::vec2(52.0, 28.0)),
                        )
                        .clicked()
                    {
                        actions.delete_bookmark = Some((bm.id.clone(), false));
                    }
                    if ui
                        .add(
                            ghost_button(pal, t(loc, "Özellikler", "Properties"))
                                .min_size(egui::vec2(82.0, 28.0)),
                        )
                        .clicked()
                    {
                        ab.editor = Some(BookmarkEditorState::from_bookmark(bm));
                    }
                    if ui
                        .add(
                            secondary_button(pal, t(loc, "Bağlan", "Connect"))
                                .min_size(egui::vec2(78.0, 28.0)),
                        )
                        .clicked()
                    {
                        actions.connect_bookmark = Some(bm.clone());
                    }
                });
            });
        })
        .response;

    if resp.contains_pointer()
        && ui.input(|i| i.pointer.secondary_clicked())
        && let Some(pos) = ui.ctx().pointer_interact_pos()
    {
        ab.context_menu_target = Some((bm.id.clone(), pos));
    }
}

fn render_bookmark_context_menu(
    ui: &mut egui::Ui,
    bm: &BookmarkEntry,
    ab: &mut AddressBookState,
    loc: Locale,
    actions: &mut AddressBookActions,
) -> bool {
    let mut clicked_any = false;
    if ui.button(t(loc, "Bağlan", "Connect")).clicked() {
        actions.connect_bookmark = Some(bm.clone());
        clicked_any = true;
    }
    if ui
        .button(t(loc, "Özellikler / Ayarlar", "Properties"))
        .clicked()
    {
        ab.editor = Some(BookmarkEditorState::from_bookmark(bm));
        clicked_any = true;
    }
    if ui
        .button(t(
            loc,
            ".vnc Dosyası Olarak Dışa Aktar",
            "Export as .vnc File",
        ))
        .clicked()
    {
        actions.export_vnc_file = Some(bm.clone());
        clicked_any = true;
    }
    ui.separator();
    if ui.button(t(loc, "Sil", "Delete")).clicked() {
        actions.delete_bookmark = Some((bm.id.clone(), false));
        clicked_any = true;
    }
    if ui
        .button(t(
            loc,
            "Sil ve Kayıtlı Parolayı Unut",
            "Delete & Forget Password",
        ))
        .clicked()
    {
        actions.delete_bookmark = Some((bm.id.clone(), true));
        clicked_any = true;
    }
    clicked_any
}

fn render_recents_list(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    if view.recents.is_empty() {
        ui.label(
            egui::RichText::new(t(
                loc,
                "Henüz son bağlantı yok.",
                "No recent connections yet.",
            ))
            .color(pal.text_secondary),
        );
        return;
    }
    for rec in view.recents {
        egui::Frame::NONE
            .fill(pal.card_bg)
            .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
            .corner_radius(egui::CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(&rec.host_port)
                            .size(13.5)
                            .strong()
                            .monospace()
                            .color(pal.text_primary),
                    );
                    if let Some(u) = &rec.username {
                        ui.label(
                            egui::RichText::new(format!("({u})"))
                                .size(12.5)
                                .color(pal.text_secondary),
                        );
                    }
                    badge_pill(
                        ui,
                        pal.sidebar_bg,
                        pal.text_muted,
                        &format!("{}×", rec.connect_count),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                ghost_button(pal, t(loc, "+ Kaydet", "+ Save"))
                                    .min_size(egui::vec2(76.0, 28.0)),
                            )
                            .clicked()
                        {
                            let mut ed = BookmarkEditorState::new_for_target(&rec.host_port);
                            if let Some(u) = &rec.username {
                                ed.username.clone_from(u);
                            }
                            ab.editor = Some(ed);
                        }
                        if ui
                            .add(
                                secondary_button(pal, t(loc, "Bağlan", "Connect"))
                                    .min_size(egui::vec2(78.0, 28.0)),
                            )
                            .clicked()
                        {
                            actions.connect_target =
                                Some((rec.host_port.clone(), rec.username.clone()));
                        }
                    });
                });
            });
        ui.add_space(6.0);
    }
}

fn render_mdns_list(
    ui: &mut egui::Ui,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    if view.discovered.is_empty() {
        egui::Frame::NONE
            .fill(pal.card_bg)
            .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
            .corner_radius(egui::CornerRadius::same(5))
            .inner_margin(egui::Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(t(
                            loc,
                            "Yerel ağda VNC sunucusu bulunamadı.",
                            "No VNC servers discovered on local network.",
                        ))
                        .color(pal.text_secondary),
                    );
                    if !view.mdns_scanning
                        && ui
                            .add(
                                secondary_button(pal, t(loc, "Tekrar Tara", "Scan Again"))
                                    .min_size(egui::vec2(104.0, 30.0)),
                            )
                            .clicked()
                    {
                        actions.scan_mdns = true;
                    }
                });
            });
        return;
    }
    for srv in view.discovered {
        let target = srv.target_string();
        egui::Frame::NONE
            .fill(pal.card_bg)
            .stroke(egui::Stroke::new(1.0_f32, pal.border_subtle))
            .corner_radius(egui::CornerRadius::same(4))
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(&srv.name)
                            .size(14.0)
                            .strong()
                            .color(pal.text_primary),
                    );
                    ui.label(
                        egui::RichText::new(&target)
                            .size(12.5)
                            .monospace()
                            .color(pal.text_secondary),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                secondary_button(pal, t(loc, "Bağlan", "Connect"))
                                    .min_size(egui::vec2(78.0, 28.0)),
                            )
                            .clicked()
                        {
                            actions.connect_target = Some((target.clone(), None));
                        }
                    });
                });
            });
        ui.add_space(6.0);
    }
}

#[allow(clippy::too_many_lines)]
fn render_bookmark_editor_modal(
    ctx: &egui::Context,
    ed: &mut BookmarkEditorState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
    keep_open: &mut bool,
) {
    let loc = view.locale;
    let pal = view.palette;

    let ((), escape) = show_compact_modal(
        ctx,
        "bookmark_properties_modal",
        436.0,
        egui::Stroke::new(1.0_f32, pal.card_stroke),
        pal,
        |ui| {
            ui.label(
                egui::RichText::new(t(loc, "Bilgisayar Özellikleri", "Computer Properties"))
                    .size(14.5)
                    .strong()
                    .color(pal.text_primary),
            );
            ui.add_space(10.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(10.0);
            egui::Grid::new("bm_prop_grid")
                .num_columns(2)
                .spacing([14.0, 9.0])
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(t(loc, "Görünen Ad:", "Friendly Name:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        [285.0, 30.0],
                        egui::TextEdit::singleline(&mut ed.friendly_name)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Sunucu / IP:", "Host / IP:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        [285.0, 30.0],
                        egui::TextEdit::singleline(&mut ed.host)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(egui::RichText::new("Port:").color(pal.text_secondary));
                    ui.add_sized(
                        [96.0, 30.0],
                        egui::TextEdit::singleline(&mut ed.port_text)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Kullanıcı Adı:", "Username:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        [285.0, 30.0],
                        egui::TextEdit::singleline(&mut ed.username)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Yeni Parola:", "New Password:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        [285.0, 30.0],
                        egui::TextEdit::singleline(&mut ed.password)
                            .password(true)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4))
                            .hint_text(t(loc, "(opsiyonel — Keyring)", "(optional — Keyring)")),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Etiketler:", "Labels:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        [285.0, 30.0],
                        egui::TextEdit::singleline(&mut ed.labels)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4))
                            .hint_text("home, linux, lab"),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Kapsam / Takım:", "Scope / Team:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        [285.0, 30.0],
                        egui::TextEdit::singleline(&mut ed.scope)
                            .vertical_align(egui::Align::Center)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Güvenlik:", "Security:"))
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("bm_enc")
                        .width(195.0)
                        .selected_text(ed.encryption.label())
                        .show_ui(ui, |ui| {
                            for level in [
                                EncryptionLevel::PreferOn,
                                EncryptionLevel::AlwaysMaximum,
                                EncryptionLevel::PreferOff,
                                EncryptionLevel::AlwaysOff,
                            ] {
                                ui.selectable_value(&mut ed.encryption, level, level.label());
                            }
                        });
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Kalite:", "Quality:"))
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("bm_qual")
                        .width(195.0)
                        .selected_text(ed.quality.label())
                        .show_ui(ui, |ui| {
                            for q in [
                                QualityMode::Auto,
                                QualityMode::High,
                                QualityMode::Medium,
                                QualityMode::Low,
                            ] {
                                ui.selectable_value(&mut ed.quality, q, q.label());
                            }
                        });
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Ölçekleme:", "Scaling:"))
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("bm_scale")
                        .width(195.0)
                        .selected_text(ed.scaling.to_bookmark_str())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut ed.scaling, ScalingMode::Fit, "Fit");
                            ui.selectable_value(
                                &mut ed.scaling,
                                ScalingMode::Actual100,
                                "Actual (100%)",
                            );
                            ui.selectable_value(
                                &mut ed.scaling,
                                ScalingMode::AspectFill,
                                "Aspect Fill",
                            );
                        });
                    ui.end_row();
                });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.checkbox(&mut ed.favorite, t(loc, "Favori", "Favorite"));
                ui.checkbox(&mut ed.shared, t(loc, "Paylaşımlı", "Shared"));
                ui.checkbox(&mut ed.view_only, t(loc, "Sadece İzle", "View Only"));
            });
            if !ed.password.is_empty() {
                ed.save_password_in_keyring = true;
            }

            ui.add_space(12.0);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let valid = !ed.host.trim().is_empty();
                    if ui
                        .add_enabled(
                            valid,
                            primary_button(pal, t(loc, "Kaydet", "Save"))
                                .min_size(egui::vec2(92.0, 30.0)),
                        )
                        .clicked()
                    {
                        let pw = if ed.save_password_in_keyring && !ed.password.is_empty() {
                            Some(ed.password.clone())
                        } else {
                            None
                        };
                        actions.save_bookmark = Some((ed.to_bookmark(), pw));
                        *keep_open = false;
                    }
                    if ui
                        .add(
                            secondary_button(pal, t(loc, "İptal", "Cancel"))
                                .min_size(egui::vec2(78.0, 30.0)),
                        )
                        .clicked()
                    {
                        *keep_open = false;
                    }
                });
            });
        },
    );
    if escape {
        *keep_open = false;
    }
}

fn render_banner(ui: &mut egui::Ui, msg: &str, fg: egui::Color32, bg: egui::Color32) {
    egui::Frame::NONE
        .fill(bg)
        .stroke(egui::Stroke::new(1.0_f32, fg))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(msg).size(13.0).color(fg));
        });
}

fn split_host_port_loose(raw: &str) -> (String, u16) {
    let s = raw.trim();
    if s.is_empty() {
        return (String::new(), branding::DEFAULT_RFB_PORT);
    }
    if let Some((h, p)) = s.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.trim_matches(['[', ']']).to_owned(), port);
    }
    (s.to_owned(), branding::DEFAULT_RFB_PORT)
}
