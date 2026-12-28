//! Terminal board: direct connection, device directory, discovery and local hosting.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use rfb_config::{BookmarkEntry, RecentEntry, SecretBackend};
use rfb_core::branding;
use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;
use rfb_transport::DiscoveredServer;
use zeroize::{Zeroize, Zeroizing};

use crate::dialogs::{
    clear_password_edit_state, paint_hairline, secret_backend_label, show_compact_modal,
};

/// Stable egui widget ID for the quick-connect password field.
pub const QUICK_PASSWORD_EDIT_ID: &str = "quick_connect_password_edit";
/// Stable egui widget ID for the bookmark editor password field.
pub const BOOKMARK_PASSWORD_EDIT_ID: &str = "bookmark_editor_password_edit";
use crate::i18n::{Locale, TextKey, encryption_label, quality_label, scaling_label, t, tr};
use crate::inbound_ui::{InboundPanelActions, InboundServerState, render_inbound_panel};
use crate::session_state::ScalingMode;
use crate::theme::{
    AppPalette, ThemePreference, ToolbarIcon, badge_pill, board_tab, danger_button, ghost_button,
    header_icon_button, icon_menu_button, paint_monitor_glyph, paint_status_dot, primary_button,
    secondary_button, section_header, sidebar_disclosure_row, sidebar_nav_item, toolbar_toggle,
};
use crate::viewer::{EncodingPreset, LaunchOptions};

/// Current address book destination.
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
#[derive(Clone)]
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
    /// Optional password to store in the active credential store (zeroized on drop; redacted in `Debug`).
    pub password: Zeroizing<String>,
    /// Save password in the active credential store flag.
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

impl fmt::Debug for BookmarkEditorState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BookmarkEditorState")
            .field("id", &self.id)
            .field("friendly_name", &self.friendly_name)
            .field("host", &self.host)
            .field("port_text", &self.port_text)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("save_password_in_keyring", &self.save_password_in_keyring)
            .field("labels", &self.labels)
            .field("scope", &self.scope)
            .field("encryption", &self.encryption)
            .field("quality", &self.quality)
            .field("scaling", &self.scaling)
            .field("view_only", &self.view_only)
            .field("shared", &self.shared)
            .field("favorite", &self.favorite)
            .finish()
    }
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
            password: Zeroizing::new(String::new()),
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
            password: Zeroizing::new(String::new()),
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
#[allow(clippy::struct_excessive_bools)]
pub struct AddressBookState {
    /// Active category.
    pub filter: SidebarFilter,
    /// Last directory selection while the local server page is open.
    directory: SidebarFilter,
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
    /// Whether the advanced network tools disclosure section is expanded.
    pub tools_expanded: bool,
}

impl Default for AddressBookState {
    fn default() -> Self {
        Self {
            filter: SidebarFilter::All,
            directory: SidebarFilter::All,
            search_query: String::new(),
            layout: ViewLayout::List,
            sort: SortOrder::FavoritesThenName,
            direct_target: String::new(),
            focus_direct_bar: false,
            show_autocomplete: false,
            show_quick_options: false,
            editor: None,
            context_menu_target: None,
            tools_expanded: false,
        }
    }
}

/// Actions emitted by one frame of the Address Book UI.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct AddressBookActions {
    /// Connect using the Direct Connection bar (`direct_target`) + quick form options.
    pub connect_direct: bool,
    /// Connect directly to a saved bookmark.
    pub connect_bookmark: Option<BookmarkEntry>,
    /// Connect directly to a recent or mDNS target `(target, optional_username)`.
    pub connect_target: Option<(String, Option<String>)>,
    /// Save a created or edited bookmark `(entry, optional_new_password_for_store)`.
    pub save_bookmark: Option<(BookmarkEntry, Option<Zeroizing<String>>)>,
    /// Toggle favorite flag on a bookmark ID.
    pub toggle_favorite: Option<String>,
    /// Delete bookmark (and optionally forget stored password).
    pub delete_bookmark: Option<(String, bool)>,
    /// Export bookmark as a `.vnc` file into the user's config folder.
    pub export_vnc_file: Option<BookmarkEntry>,
    /// Toggle Reverse VNC listening mode.
    pub toggle_listen: bool,
    /// Start mDNS LAN scan.
    pub scan_mdns: bool,
    /// Cycle theme preference (`System -> Dark -> Light`).
    pub cycle_theme: bool,
    /// Open the standalone Settings popup dialog.
    pub open_settings: bool,
    /// Open the standalone About popup dialog.
    pub open_about: bool,
    /// Open the update modal directly for an already-discovered newer version.
    pub open_update_modal: bool,
    /// Actions emitted by the embedded Inbound Server panel ("This Device").
    pub inbound: InboundPanelActions,
}

impl fmt::Debug for AddressBookActions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressBookActions")
            .field("connect_direct", &self.connect_direct)
            .field("connect_bookmark", &self.connect_bookmark)
            .field("connect_target", &self.connect_target)
            .field(
                "save_bookmark",
                &self
                    .save_bookmark
                    .as_ref()
                    .map(|(bm, pw)| (bm, pw.as_ref().map(|_| "[REDACTED]"))),
            )
            .field("toggle_favorite", &self.toggle_favorite)
            .field("delete_bookmark", &self.delete_bookmark)
            .field("export_vnc_file", &self.export_vnc_file)
            .field("toggle_listen", &self.toggle_listen)
            .field("scan_mdns", &self.scan_mdns)
            .field("cycle_theme", &self.cycle_theme)
            .field("open_settings", &self.open_settings)
            .field("open_about", &self.open_about)
            .field("open_update_modal", &self.open_update_modal)
            .field("inbound", &self.inbound)
            .finish()
    }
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
    /// Latest available version string (without leading `v`) when an update is ready.
    pub update_available_version: Option<&'a str>,
    /// Whether the Settings popup is currently open (for active icon highlight).
    pub settings_open: bool,
    /// Whether the About popup is currently open (for active icon highlight).
    pub about_open: bool,
    /// Reverse VNC listening bind address, if active.
    pub listening_addr: Option<&'a str>,
    /// Last error banner.
    pub last_error: Option<&'a str>,
    /// Informational status banner.
    pub info_note: Option<&'a str>,
    /// Active password storage backend when saving passwords is enabled (`None` if disabled by
    /// `RememberPasswords = false`).
    pub password_save_backend: Option<SecretBackend>,
    /// Active UI locale.
    pub locale: Locale,
    /// Active theme preference.
    pub theme_pref: ThemePreference,
    /// Resolved color palette.
    pub palette: &'a AppPalette,
}

/// Render the connection board and its local hosting page.
#[allow(clippy::too_many_lines)]
pub fn render_address_book(
    root_ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    inbound: &mut InboundServerState,
    quick_form: &mut LaunchOptions,
    show_password: &mut bool,
    view: &AddressBookView<'_>,
) -> AddressBookActions {
    let mut actions = AddressBookActions::default();
    let loc = view.locale;

    let pal = view.palette;
    let gutter = if root_ui.available_width() < 640.0 {
        12
    } else {
        24
    };
    let mut reveal_details = false;
    if ab.focus_direct_bar && ab.filter == SidebarFilter::ThisDevice {
        ab.filter = ab.directory.clone();
    }
    egui::Panel::top("board_header")
        .frame(
            egui::Frame::NONE
                .fill(pal.topbar_bg)
                .inner_margin(egui::Margin::symmetric(gutter, 8)),
        )
        .show(root_ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                let brand = ui.label(egui::RichText::new("RustVNC").size(19.0).strong());
                ui.painter().circle_filled(
                    brand.rect.right_bottom() + egui::vec2(4.0, -5.0),
                    2.5,
                    pal.accent,
                );
                let on_device = ab.filter == SidebarFilter::ThisDevice;
                ui.add_space(f32::from(gutter));
                if board_tab(ui, pal, !on_device, t(loc, "Bağlantılar", "Connections")).clicked()
                    && on_device
                {
                    ab.filter = ab.directory.clone();
                }
                if board_tab(ui, pal, on_device, t(loc, "Bu cihaz", "This device")).clicked()
                    && !on_device
                {
                    ab.directory = std::mem::replace(&mut ab.filter, SidebarFilter::ThisDevice);
                }
                if inbound.is_running() {
                    paint_status_dot(ui, pal.success, t(loc, "Sunucu açık", "Server running"));
                    let count = inbound.active_viewer_count() + inbound.pending_approval_count();
                    if count > 0 && ui.available_width() >= 140.0 {
                        ui.monospace(count.to_string());
                    }
                }
                render_application_actions(ui, view, &mut actions);
            });
        });

    if ab.filter != SidebarFilter::ThisDevice {
        egui::Panel::top("board_command")
            .frame(
                egui::Frame::NONE
                    .fill(pal.canvas_bg)
                    .inner_margin(egui::Margin::symmetric(gutter, 16)),
            )
            .show(root_ui, |ui| {
                reveal_details = render_address_command(ui, ab, quick_form, view, &mut actions);
            });
    }
    egui::CentralPanel::default()
        .frame(
            egui::Frame::NONE
                .fill(view.palette.canvas_bg)
                .inner_margin(egui::Margin::symmetric(gutter, 6)),
        )
        .show(root_ui, |ui| {
            if ab.filter == SidebarFilter::ThisDevice {
                ui.add_space(12.0);
                actions.inbound = render_inbound_panel(ui, inbound, loc, view.palette);
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt("board_content")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if reveal_details {
                        ui.scroll_to_cursor(Some(egui::Align::TOP));
                    }
                    render_connection_details(
                        ui,
                        ab,
                        quick_form,
                        show_password,
                        view,
                        &mut actions,
                    );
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

                    render_directory_tabs(ui, ab, quick_form, view, &mut actions);
                    ui.add_space(8.0);

                    match &ab.filter {
                        SidebarFilter::Recents => render_recents_list(ui, ab, view, &mut actions),
                        SidebarFilter::LocalNetwork => render_mdns_list(ui, view, &mut actions),
                        _ => {
                            if !view.bookmarks.is_empty() || !ab.search_query.is_empty() {
                                render_content_toolbar(ui, ab, view);
                                ui.add_space(6.0);
                            }
                            render_bookmarks_view(ui, ab, view, &mut actions);
                        }
                    }
                });
        });

    // 4. Floating Right-Click Context Menu for Bookmark Cards & List Rows
    let ctx = root_ui.ctx();
    if let Some((bm_id, pos)) = ab.context_menu_target.clone() {
        if let Some(bm) = view.bookmarks.iter().find(|b| b.id == bm_id).cloned() {
            let mut close_menu = ctx.input(|i| i.key_pressed(egui::Key::Escape));
            let area_resp = egui::Area::new(egui::Id::unique("ab_bookmark_ctx_menu"))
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

fn shortcut_hint(ui: &mut egui::Ui, pal: &AppPalette) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(56.0, 22.0), egui::Sense::hover());
    ui.painter().rect_stroke(
        rect,
        4.0,
        egui::Stroke::new(1.0, pal.border_hover),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "Ctrl K",
        egui::FontId::monospace(12.0),
        pal.text_secondary,
    );
}

fn render_address_command(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    quick_form: &mut LaunchOptions,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) -> bool {
    let loc = view.locale;
    let pal = view.palette;
    let id = ui.make_persistent_id("server_address");
    let focused = ui.memory(|m| m.has_focus(id));
    egui::Frame::NONE
        .fill(pal.control_bg)
        .stroke(egui::Stroke::new(
            1.0,
            if focused { pal.accent } else { pal.card_stroke },
        ))
        .corner_radius(9)
        .inner_margin(6)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let (prompt, _) =
                    ui.allocate_exact_size(egui::vec2(26.0, 36.0), egui::Sense::hover());
                crate::theme::paint_toolbar_icon(
                    ui.painter(),
                    prompt.center(),
                    ToolbarIcon::ChevronRight,
                    pal.accent,
                );
                let wide = ui.available_width() > 480.0;
                let button_width = 106.0;
                let field_width =
                    ui.available_width() - button_width - if wide { 100.0 } else { 38.0 };
                let bar_resp = ui
                    .add_sized(
                        [field_width.max(1.0), 36.0],
                        egui::TextEdit::singleline(&mut ab.direct_target)
                            .id(id)
                            .frame(egui::Frame::NONE)
                            .font(egui::FontId::monospace(16.0))
                            .align(egui::Align2::LEFT_CENTER)
                            .margin(egui::Margin::symmetric(2, 4))
                            .hint_text(
                                egui::RichText::new(t(
                                    loc,
                                    "Sunucu adresi girin",
                                    "Enter server address",
                                ))
                                .color(pal.text_muted),
                            ),
                    )
                    .on_hover_text(t(
                        loc,
                        "host:port veya rustvnc://…",
                        "host:port or rustvnc://…",
                    ));
                if ab.focus_direct_bar {
                    bar_resp.request_focus();
                    ab.focus_direct_bar = false;
                }
                if bar_resp.gained_focus() || bar_resp.changed() {
                    ab.show_autocomplete = true;
                }
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    ab.show_autocomplete = false;
                }
                let enter_connect =
                    bar_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if wide {
                    shortcut_hint(ui, pal);
                }
                let options = header_icon_button(
                    ui,
                    pal,
                    ToolbarIcon::Sliders,
                    ab.show_quick_options,
                    None,
                    tr(loc, TextKey::Options),
                );
                if options.clicked() {
                    ab.show_quick_options = !ab.show_quick_options;
                }
                let connect_clicked = ui
                    .add(
                        primary_button(view.palette, tr(loc, TextKey::Connect))
                            .with_icon(ToolbarIcon::Launch)
                            .min_size(egui::vec2(button_width, 36.0)),
                    )
                    .clicked()
                    || enter_connect;
                if connect_clicked && ab.direct_target.trim().is_empty() {
                    bar_resp.request_focus();
                } else if connect_clicked {
                    ab.direct_target.trim().clone_into(&mut quick_form.target);
                    ab.show_autocomplete = false;
                    actions.connect_direct = true;
                }
                bar_resp.gained_focus()
                    || bar_resp.changed()
                    || options.clicked()
                    || connect_clicked
            })
            .inner
        })
        .inner
}

fn render_application_actions(
    ui: &mut egui::Ui,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        let upd_dot = view.update_available_version.map(|_| pal.accent);
        if header_icon_button(
            ui,
            pal,
            ToolbarIcon::Settings,
            view.settings_open,
            upd_dot,
            tr(loc, TextKey::SettingsTooltip),
        )
        .clicked()
        {
            actions.open_settings = true;
        }
        if header_icon_button(
            ui,
            pal,
            ToolbarIcon::Info,
            view.about_open,
            None,
            tr(loc, TextKey::AboutTooltip),
        )
        .clicked()
        {
            actions.open_about = true;
        }
        let (theme_icon, theme_tip) = match view.theme_pref {
            ThemePreference::System => (ToolbarIcon::ThemeAuto, tr(loc, TextKey::ThemeTooltipAuto)),
            ThemePreference::Dark => (ToolbarIcon::Moon, tr(loc, TextKey::ThemeTooltipDark)),
            ThemePreference::Light => (ToolbarIcon::Sun, tr(loc, TextKey::ThemeTooltipLight)),
        };
        if header_icon_button(ui, pal, theme_icon, false, None, theme_tip).clicked() {
            actions.cycle_theme = true;
        }
    });
}

// Wrap the entire field, keeping its label and controls on the same line.
fn quick_field(ui: &mut egui::Ui, width: f32, label: &str, control: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, 26.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.add_sized(
                [74.0, 26.0],
                egui::Label::new(label).halign(egui::Align::Min),
            );
            control(ui);
        },
    );
}

#[allow(clippy::too_many_lines)]
fn render_connection_details(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    quick_form: &mut LaunchOptions,
    show_password: &mut bool,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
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
            ui.add_space(8.0);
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
                ui.set_width(ui.available_width());
                let encoding_width = ui.available_width().min(410.0);
                ui.horizontal_wrapped(|ui| {
                    quick_field(ui, 216.0, t(loc, "Kullanıcı:", "User:"), |ui| {
                        ui.add_sized(
                            [136.0, 26.0],
                            egui::TextEdit::singleline(&mut quick_form.username)
                                .align(egui::Align2::LEFT_CENTER)
                                .margin(egui::Margin::symmetric(8, 3))
                                .hint_text(t(loc, "opsiyonel", "optional")),
                        );
                    });
                    quick_field(ui, 280.0, t(loc, "Parola:", "Password:"), |ui| {
                        ui.add_sized(
                            [136.0, 26.0],
                            egui::TextEdit::singleline(&mut *quick_form.password)
                                .id(egui::Id::unique(QUICK_PASSWORD_EDIT_ID))
                                .password(!*show_password)
                                .align(egui::Align2::LEFT_CENTER)
                                .margin(egui::Margin::symmetric(8, 3)),
                        );
                        let toggle_pw = if *show_password {
                            t(loc, "Gizle", "Hide")
                        } else {
                            t(loc, "Göster", "Show")
                        };
                        if ui
                            .add(secondary_button(pal, toggle_pw).min_size(egui::vec2(58.0, 26.0)))
                            .clicked()
                        {
                            *show_password = !*show_password;
                        }
                    });
                    if let Some(backend) = view.password_save_backend {
                        let backend_name = secret_backend_label(loc, backend);
                        let save_lbl = match loc {
                            Locale::Tr => format!("Parolayı kaydet ({backend_name})"),
                            Locale::En => format!("Save password ({backend_name})"),
                        };
                        ui.checkbox(&mut quick_form.remember_password, save_lbl);
                    } else {
                        quick_form.remember_password = false;
                    }
                    ui.checkbox(&mut quick_form.shared, t(loc, "Paylaşımlı", "Shared"));
                    ui.checkbox(
                        &mut quick_form.view_only,
                        t(loc, "Sadece İzle", "View Only"),
                    );
                });
                ui.add_space(7.0);
                ui.horizontal_wrapped(|ui| {
                    quick_field(ui, 300.0, t(loc, "Güvenlik:", "Security:"), |ui| {
                        egui::ComboBox::from_id_salt("quick_enc")
                            .width(ui.available_width())
                            .truncate()
                            .selected_text(encryption_label(loc, quick_form.encryption))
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
                                        encryption_label(loc, level),
                                    );
                                }
                            });
                    });
                    quick_field(ui, encoding_width, t(loc, "Kodlama:", "Encoding:"), |ui| {
                        egui::ComboBox::from_id_salt("quick_enc_preset")
                            .width(ui.available_width())
                            .truncate()
                            .selected_text(quick_form.encoding.label(loc))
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
                                        preset.label(loc),
                                    );
                                }
                            });
                    });
                    quick_field(ui, 216.0, "Proxy:", |ui| {
                        ui.add_sized(
                            [136.0, 26.0],
                            egui::TextEdit::singleline(&mut quick_form.proxy_setting)
                                .align(egui::Align2::LEFT_CENTER)
                                .margin(egui::Margin::symmetric(8, 3))
                                .hint_text("direct"),
                        );
                    });
                });
            });
        ui.add_space(12.0);
    }
}

fn render_directory_tabs(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    quick_form: &mut LaunchOptions,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    let compact = ui.available_width() < 560.0;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = if compact { 2.0 } else { 8.0 };
        for (filter, label, count) in [
            (
                SidebarFilter::All,
                t(loc, "Cihazlar", "Devices"),
                view.bookmarks.len(),
            ),
            (
                SidebarFilter::Favorites,
                t(loc, "Favoriler", "Favorites"),
                view.bookmarks.iter().filter(|b| b.favorite).count(),
            ),
            (
                SidebarFilter::Recents,
                t(loc, "Son", "Recent"),
                view.recents.len(),
            ),
            (
                SidebarFilter::LocalNetwork,
                t(loc, "Yerel ağ", "LAN"),
                view.discovered.len(),
            ),
        ] {
            let text = if !compact && count > 0 {
                format!("{label}  {count}")
            } else {
                label.to_owned()
            };
            if board_tab(ui, pal, ab.filter == filter, &text).clicked() {
                ab.filter = filter;
            }
        }
        let active = matches!(ab.filter, SidebarFilter::Scope(_) | SidebarFilter::Label(_));
        icon_menu_button(
            ui,
            "directory_filters",
            pal,
            ToolbarIcon::More,
            active,
            false,
            t(
                loc,
                "Takımlar, etiketler ve ağ araçları",
                "Teams, labels and network tools",
            ),
            |ui| {
                ui.set_width(248.0);
                render_filters(ui, ab, quick_form, view, actions);
            },
        );
        let remaining = ui.available_size_before_wrap().x;
        if remaining > 106.0 {
            ui.add_space(remaining - 102.0);
        }
        if ui
            .add(
                secondary_button(pal, t(loc, "+ Yeni cihaz", "+ New device"))
                    .min_size(egui::vec2(98.0, 30.0)),
            )
            .clicked()
        {
            ab.editor = Some(BookmarkEditorState::new_for_target(ab.direct_target.trim()));
        }
    });
    paint_hairline(ui, pal.border_subtle);
    if let SidebarFilter::Scope(name) | SidebarFilter::Label(name) = &ab.filter {
        let title = format!(
            "{}: {name}",
            if matches!(ab.filter, SidebarFilter::Scope(_)) {
                t(loc, "Takım", "Team")
            } else {
                t(loc, "Etiket", "Label")
            }
        );
        if ui
            .add(egui::Button::new(title).truncate().fill(pal.accent_soft))
            .on_hover_text(t(loc, "Filtreyi kaldır", "Remove filter"))
            .clicked()
        {
            ab.filter = SidebarFilter::All;
        }
    }
}

#[allow(clippy::too_many_lines)]
fn render_filters(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    quick_form: &mut LaunchOptions,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    // Popups inherit their last size. Let the scroll area measure the expanded
    // tools against the window instead of the previous, collapsed menu height.
    let frame_height = egui::Frame::popup(ui.style()).total_margin().sum().y;
    ui.set_max_height((ui.ctx().content_rect().height() - frame_height).max(0.0));
    egui::ScrollArea::vertical()
        .max_height(300.0)
        .show(ui, |ui| {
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
                ui.add_space(8.0);
                section_header(ui, pal, t(loc, "KAPSAM / TAKIM", "SCOPES / TEAMS"));
                ui.add_space(4.0);
                for (scope, count) in scopes {
                    let selected = ab.filter == SidebarFilter::Scope(scope.clone());
                    if sidebar_nav_item(ui, pal, selected, &scope, count).clicked() {
                        ab.filter = SidebarFilter::Scope(scope);
                        ui.close();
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
                ui.add_space(8.0);
                section_header(ui, pal, t(loc, "ETİKETLER", "LABELS"));
                ui.add_space(4.0);
                for (lbl, count) in labels {
                    let selected = ab.filter == SidebarFilter::Label(lbl.clone());
                    if sidebar_nav_item(ui, pal, selected, &format!("#{lbl}"), count).clicked() {
                        ab.filter = SidebarFilter::Label(lbl);
                        ui.close();
                    }
                }
            }

            if !view.bookmarks.is_empty() {
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);
            }

            let tools_dot = if view.listening_addr.is_some() {
                Some(pal.success)
            } else if view.mdns_scanning {
                Some(pal.accent)
            } else {
                None
            };
            let toggled = sidebar_disclosure_row(
                ui,
                pal,
                ab.tools_expanded,
                tr(loc, TextKey::ToolsHeader),
                tools_dot,
            )
            .clicked();
            if toggled {
                ab.tools_expanded = !ab.tools_expanded;
            }

            if ab.tools_expanded {
                ui.add_space(4.0);
                let tools = egui::Frame::NONE
                    .inner_margin(egui::Margin::symmetric(6, 4))
                    .show(ui, |ui| {
                        let inner_w = ui.available_width().max(130.0);
                        if view.mdns_scanning {
                            ui.horizontal(|ui| {
                                ui.add(egui::Spinner::new().size(13.0).color(pal.accent));
                                ui.label(
                                    egui::RichText::new(tr(loc, TextKey::ScanningLan))
                                        .size(12.0)
                                        .color(pal.text_secondary),
                                );
                            });
                        } else if ui
                            .add(
                                secondary_button(pal, tr(loc, TextKey::ScanLanMdns))
                                    .min_size(egui::vec2(inner_w, 26.0)),
                            )
                            .clicked()
                        {
                            actions.scan_mdns = true;
                            ab.filter = SidebarFilter::LocalNetwork;
                            ui.close();
                        }

                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new(tr(loc, TextKey::ReverseVnc))
                                .size(12.5)
                                .color(pal.text_secondary),
                        );
                        ui.add_space(2.0);
                        ui.add_enabled(
                            view.listening_addr.is_none(),
                            egui::TextEdit::singleline(&mut quick_form.listen_bind)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(inner_w)
                                .align(egui::Align2::LEFT_CENTER)
                                .margin(egui::Margin::symmetric(7, 4)),
                        );
                        ui.add_space(4.0);
                        let listen_btn = if view.listening_addr.is_some() {
                            danger_button(pal, tr(loc, TextKey::StopListening))
                                .min_size(egui::vec2(inner_w, 26.0))
                        } else {
                            secondary_button(pal, tr(loc, TextKey::StartListening))
                                .min_size(egui::vec2(inner_w, 26.0))
                        };
                        if ui.add(listen_btn).clicked() {
                            actions.toggle_listen = true;
                        }
                    });
                if toggled {
                    tools.response.scroll_to_me(None);
                }
            }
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
                ui.add_sized(
                    [(ui.available_width() - 154.0).max(1.0), 26.0],
                    egui::Label::new(
                        egui::RichText::new(msg)
                            .strong()
                            .color(pal.accent_soft_text),
                    )
                    .wrap()
                    .halign(egui::Align::Min),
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
) {
    let loc = view.locale;
    let pal = view.palette;

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;

        let search_width = (ui.available_width() - 284.0).clamp(122.0, 260.0);
        let hint = if search_width < 208.0 {
            t(loc, "Cihaz ara", "Find device")
        } else {
            t(
                loc,
                "Cihaz, IP veya etiket ara...",
                "Search device, IP or label...",
            )
        };
        ui.add_sized(
            [search_width, 26.0],
            egui::TextEdit::singleline(&mut ab.search_query)
                .align(egui::Align2::LEFT_CENTER)
                .margin(egui::Margin::symmetric(9, 4))
                .hint_text(hint),
        );
        if !ab.search_query.is_empty()
            && ui
                .add(
                    ghost_button(pal, "")
                        .with_icon(ToolbarIcon::Disconnect)
                        .min_size(egui::vec2(24.0, 24.0)),
                )
                .on_hover_text(t(loc, "Aramayı temizle", "Clear search"))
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
            .width(145.0)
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

        for (layout, label) in [
            (ViewLayout::List, t(loc, "Liste", "List")),
            (ViewLayout::Grid, t(loc, "Kartlar", "Grid")),
        ] {
            if ui
                .add(toolbar_toggle(pal, ab.layout == layout, label))
                .clicked()
            {
                ab.layout = layout;
            }
        }
    });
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
            SidebarFilter::Scope(s) => {
                bm.scope.trim().eq_ignore_ascii_case(s)
                    || (bm.scope.trim().is_empty() && s == "Local")
            }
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
        ui.vertical_centered(|ui| {
            let room = ui.available_height();
            ui.add_space((room * 0.2).min(room - 170.0).clamp(0.0, 96.0));
            if room >= 170.0 {
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(80.0, 60.0), egui::Sense::hover());
                paint_monitor_glyph(
                    ui.painter(),
                    rect.center(),
                    1.6,
                    pal.text_secondary,
                    pal.accent,
                );
                ui.add_space(8.0);
            }
            let (title, hint) = if !q.is_empty() {
                (
                    t(loc, "Eşleşen cihaz yok", "No matching devices"),
                    t(
                        loc,
                        "Farklı bir ad, adres veya etiket deneyin.",
                        "Try a different name, address or label.",
                    ),
                )
            } else if ab.filter == SidebarFilter::Favorites {
                (
                    t(loc, "Henüz favori yok", "No favorites yet"),
                    t(
                        loc,
                        "Bir cihazı buraya eklemek için yanındaki yıldızı seçin.",
                        "Select the star next to a device to add it here.",
                    ),
                )
            } else if ab.filter != SidebarFilter::All {
                (
                    t(loc, "Bu grupta cihaz yok", "No devices in this group"),
                    t(
                        loc,
                        "Tüm cihazları görmek için filtreyi kaldırın.",
                        "Clear the filter to see all devices.",
                    ),
                )
            } else {
                (
                    t(loc, "Henüz kayıtlı cihaz yok", "No saved devices yet"),
                    t(
                        loc,
                        "Bağlanmak için yukarıya bir IP adresi veya cihaz adı girin.",
                        "Enter an IP address or hostname above to connect.",
                    ),
                )
            };
            ui.label(egui::RichText::new(title).size(18.0).strong());
            ui.label(egui::RichText::new(hint).color(pal.text_secondary));
            ui.add_space(10.0);
            if !q.is_empty() {
                if ui
                    .add(secondary_button(
                        pal,
                        t(loc, "Aramayı temizle", "Clear search"),
                    ))
                    .clicked()
                {
                    ab.search_query.clear();
                }
            } else if ab.filter != SidebarFilter::All {
                if ui
                    .add(secondary_button(pal, t(loc, "Tüm cihazlar", "All devices")))
                    .clicked()
                {
                    ab.filter = SidebarFilter::All;
                }
            } else if ui
                .add(secondary_button(
                    pal,
                    t(loc, "İlk cihazı ekle", "Add first device"),
                ))
                .clicked()
            {
                ab.editor = Some(BookmarkEditorState::new_for_target(ab.direct_target.trim()));
            }
        });
        return;
    }

    match ab.layout {
        ViewLayout::Grid => {
            // Explicit row-of-vertical-cards layout (avoids egui::Grid horizontal cell collapse!)
            let card_w = ui.available_width().clamp(1.0, 248.0);
            let gap = 8.0_f32;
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
            ui.spacing_mut().item_spacing.y = 0.0;
            if ui.available_width() >= 530.0 {
                let (rect, _) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), 30.0),
                    egui::Sense::hover(),
                );
                ui.painter().rect_filled(rect, 3.0, pal.sidebar_bg);
                device_columns(ui, rect, None, view);
            }
            for bm in filtered {
                render_bookmark_row(ui, bm, ab, view, actions);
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
    let inner_w = width - 24.0;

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
                    let thumb_resp = thumb_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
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
                        ui.add_sized(
                            [inner_w - 32.0, 24.0],
                            egui::Label::new(
                                egui::RichText::new(&bm.friendly_name)
                                    .size(14.5)
                                    .strong()
                                    .color(pal.text_primary),
                            )
                            .truncate(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if favorite_star_button(ui, pal, bm.favorite, loc).clicked() {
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
                        badge_pill(ui, pal.sidebar_bg, pal.text_secondary, &bm.encryption);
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
                                secondary_button(pal, tr(loc, TextKey::Connect))
                                    .min_size(egui::vec2(82.0, 26.0)),
                            )
                            .clicked()
                        {
                            actions.connect_bookmark = Some(bm.clone());
                        }
                        if ui
                            .add(
                                ghost_button(pal, t(loc, "Özellikler", "Properties"))
                                    .min_size(egui::vec2(72.0, 26.0)),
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

/// Use the same column stops for the headings and the clickable data in each row.
fn device_columns(
    ui: &egui::Ui,
    rect: egui::Rect,
    device: Option<&BookmarkEntry>,
    view: &AddressBookView<'_>,
) {
    let pal = view.palette;
    let loc = view.locale;
    let cell = |x: f32, end: f32, y: f32, value: &str, primary: bool| {
        let mut text = egui::RichText::new(value)
            .monospace()
            .size(if device.is_some() { 14.0 } else { 12.0 });
        if primary {
            text = text.variation(b"wght", 650.0).strong();
        }
        let color = if device.is_none() {
            pal.text_muted
        } else if primary {
            pal.text_primary
        } else {
            pal.text_secondary
        };
        let galley = egui::WidgetText::from(text).into_galley(
            ui,
            Some(egui::TextWrapMode::Truncate),
            (end - x - 12.0).max(1.0),
            egui::TextStyle::Monospace,
        );
        let pos = egui::pos2(rect.left() + x, rect.center().y + y - galley.size().y * 0.5);
        ui.painter()
            .galley_with_override_text_color(pos, galley, color);
    };
    let end = rect.width() - 86.0;
    let start = 38.0;
    if rect.width() < 530.0 {
        if let Some(bm) = device {
            cell(start, end, -10.0, &bm.friendly_name, true);
            cell(start, end, 10.0, &bm.target_string(), false);
        }
        return;
    }
    let extra = rect.width() >= 770.0;
    let port = if extra { end * 0.70 } else { end - 68.0 };
    let host = start + (port - start) * 0.46;
    let tags = port + 68.0;
    if let Some(bm) = device {
        cell(start, host, 0.0, &bm.friendly_name, true);
        cell(host, port, 0.0, &bm.host, false);
        cell(port, tags, 0.0, &bm.port.to_string(), false);
        if extra {
            cell(tags, end, 0.0, &bm.labels, false);
        }
    } else {
        cell(start, host, 0.0, t(loc, "CİHAZ", "DEVICE"), false);
        cell(host, port, 0.0, t(loc, "ADRES", "ADDRESS"), false);
        cell(port, tags, 0.0, "PORT", false);
        if extra {
            cell(tags, end, 0.0, t(loc, "ETİKETLER", "LABELS"), false);
        }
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

    let resp = ui
        .push_id(&bm.id, |ui| {
            let width = ui.available_width();
            let height = if width < 530.0 { 58.0 } else { 44.0 };
            let row =
                egui::Rect::from_min_size(ui.next_widget_position(), egui::vec2(width, height));
            if ui.rect_contains_pointer(row) {
                ui.painter().rect_filled(row, 4.0, pal.sidebar_bg);
            }
            ui.allocate_ui_with_layout(
                row.size(),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.add_space(2.0);
                    if favorite_star_button(ui, pal, bm.favorite, loc).clicked() {
                        actions.toggle_favorite = Some(bm.id.clone());
                    }
                    let (rect, response) = ui.allocate_exact_size(
                        egui::vec2((ui.available_width() - 74.0).max(1.0), height),
                        egui::Sense::click(),
                    );
                    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
                    if ui.is_rect_visible(rect) {
                        device_columns(ui, row, Some(bm), view);
                        if response.has_focus() {
                            ui.painter().rect_stroke(
                                rect,
                                4.0,
                                egui::Stroke::new(1.0, pal.accent),
                                egui::StrokeKind::Inside,
                            );
                        }
                    }
                    response.widget_info(|| {
                        egui::WidgetInfo::labeled(egui::Role::Button, true, &bm.friendly_name)
                    });
                    let launch = header_icon_button(
                        ui,
                        pal,
                        ToolbarIcon::Launch,
                        response.hovered(),
                        None,
                        tr(loc, TextKey::Connect),
                    );
                    if response.clicked() || launch.clicked() {
                        actions.connect_bookmark = Some(bm.clone());
                    }
                    response.on_hover_text(format!(
                        "{} · {}\n{}",
                        bm.friendly_name,
                        bm.target_string(),
                        tr(loc, TextKey::Connect)
                    ));
                    icon_menu_button(
                        ui,
                        "bookmark_actions",
                        pal,
                        ToolbarIcon::More,
                        false,
                        false,
                        t(loc, "Cihaz işlemleri", "Device actions"),
                        |ui| {
                            if render_bookmark_context_menu(ui, bm, ab, loc, actions) {
                                ui.close();
                            }
                        },
                    );
                },
            );
            paint_hairline(ui, pal.border_subtle);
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
                "Henüz bağlantı geçmişi yok.",
                "No recent connections yet.",
            ))
            .color(pal.text_secondary),
        );
        return;
    }
    for rec in view.recents {
        egui::Frame::NONE
            .inner_margin(egui::Margin::symmetric(6, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let width = (ui.available_width() - 174.0).max(1.0);
                    let detail = format!(
                        "{}×  {}",
                        rec.connect_count,
                        rec.username.as_deref().unwrap_or_default()
                    );
                    directory_entry(ui, pal, width, &rec.host_port, &detail);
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
        paint_hairline(ui, pal.border_subtle);
    }
}

fn directory_entry(ui: &mut egui::Ui, pal: &AppPalette, width: f32, title: &str, detail: &str) {
    ui.vertical(|ui| {
        ui.set_width(width);
        ui.spacing_mut().item_spacing.y = 1.0;
        ui.add(egui::Label::new(egui::RichText::new(title).monospace().strong()).truncate())
            .on_hover_text(title);
        ui.add(
            egui::Label::new(
                egui::RichText::new(detail)
                    .monospace()
                    .size(12.0)
                    .color(pal.text_secondary),
            )
            .truncate(),
        )
        .on_hover_text(detail);
    });
}

fn render_mdns_list(
    ui: &mut egui::Ui,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;

    // Action header for LAN Discovery so scanning is always 1 click away without opening Tools
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(t(loc, "Yerel ağdaki sunucular", "Local servers"))
                .size(13.0)
                .strong()
                .color(pal.text_primary),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if view.mdns_scanning {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(13.0).color(pal.accent));
                    ui.label(
                        egui::RichText::new(tr(loc, TextKey::ScanningLan))
                            .size(12.0)
                            .color(pal.text_secondary),
                    );
                });
            } else if ui
                .add(secondary_button(pal, tr(loc, TextKey::ScanLanMdns)))
                .clicked()
            {
                actions.scan_mdns = true;
            }
        });
    });
    ui.add_space(8.0);

    if view.discovered.is_empty() {
        if !view.mdns_scanning {
            ui.label(
                egui::RichText::new(t(
                    loc,
                    "Cihaz bulmak için yerel ağı tarayın.",
                    "Scan the local network to find devices.",
                ))
                .color(pal.text_secondary),
            );
        }
        return;
    }
    for srv in view.discovered {
        let target = srv.target_string();
        egui::Frame::NONE
            .inner_margin(egui::Margin::symmetric(6, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    directory_entry(
                        ui,
                        pal,
                        (ui.available_width() - 94.0).max(1.0),
                        &srv.name,
                        &target,
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(
                                secondary_button(pal, tr(loc, TextKey::Connect))
                                    .min_size(egui::vec2(72.0, 26.0)),
                            )
                            .clicked()
                        {
                            actions.connect_target = Some((target.clone(), None));
                        }
                    });
                });
            });
        paint_hairline(ui, pal.border_subtle);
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
                egui::RichText::new(if ed.id.is_empty() {
                    t(loc, "Yeni cihaz", "New device")
                } else {
                    t(loc, "Cihaz özellikleri", "Device properties")
                })
                .size(18.0)
                .strong()
                .color(pal.text_primary),
            );
            let compact = ui.available_height() < 520.0;
            let gap = if compact { 5.0 } else { 10.0 };
            ui.add_space(gap);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(gap);
            let field = [(ui.available_width() - 132.0).clamp(140.0, 285.0), 30.0];
            egui::Grid::new("bm_prop_grid")
                .num_columns(2)
                .spacing([14.0, if compact { 6.0 } else { 9.0 }])
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(t(loc, "Görünen Ad:", "Friendly Name:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        field,
                        egui::TextEdit::singleline(&mut ed.friendly_name)
                            .align(egui::Align2::LEFT_CENTER)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Sunucu / IP:", "Host / IP:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        field,
                        egui::TextEdit::singleline(&mut ed.host)
                            .font(egui::TextStyle::Monospace)
                            .align(egui::Align2::LEFT_CENTER)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(egui::RichText::new("Port:").color(pal.text_secondary));
                    ui.add_sized(
                        [96.0, 30.0],
                        egui::TextEdit::singleline(&mut ed.port_text)
                            .font(egui::TextStyle::Monospace)
                            .align(egui::Align2::LEFT_CENTER)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Kullanıcı Adı:", "Username:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        field,
                        egui::TextEdit::singleline(&mut ed.username)
                            .align(egui::Align2::LEFT_CENTER)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Yeni Parola:", "New Password:"))
                            .color(pal.text_secondary),
                    );
                    let pw_hint = if let Some(backend) = view.password_save_backend {
                        let backend_name = secret_backend_label(loc, backend);
                        match loc {
                            Locale::Tr => format!("(opsiyonel — {backend_name})"),
                            Locale::En => format!("(optional — {backend_name})"),
                        }
                    } else {
                        t(loc, "(parola kaydetme kapalı)", "(saving disabled)").to_owned()
                    };
                    ui.add_enabled(
                        view.password_save_backend.is_some(),
                        egui::TextEdit::singleline(&mut *ed.password)
                            .id(egui::Id::unique(BOOKMARK_PASSWORD_EDIT_ID))
                            .password(true)
                            .desired_width(field[0])
                            .align(egui::Align2::LEFT_CENTER)
                            .margin(egui::Margin::symmetric(8, 4))
                            .hint_text(pw_hint),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Etiketler:", "Labels:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        field,
                        egui::TextEdit::singleline(&mut ed.labels)
                            .align(egui::Align2::LEFT_CENTER)
                            .margin(egui::Margin::symmetric(8, 4))
                            .hint_text("home, linux, lab"),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Kapsam / Takım:", "Scope / Team:"))
                            .color(pal.text_secondary),
                    );
                    ui.add_sized(
                        field,
                        egui::TextEdit::singleline(&mut ed.scope)
                            .align(egui::Align2::LEFT_CENTER)
                            .margin(egui::Margin::symmetric(8, 4)),
                    );
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Güvenlik:", "Security:"))
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("bm_enc")
                        .width(215.0)
                        .selected_text(encryption_label(loc, ed.encryption))
                        .show_ui(ui, |ui| {
                            for level in [
                                EncryptionLevel::PreferOn,
                                EncryptionLevel::AlwaysMaximum,
                                EncryptionLevel::PreferOff,
                                EncryptionLevel::AlwaysOff,
                            ] {
                                ui.selectable_value(
                                    &mut ed.encryption,
                                    level,
                                    encryption_label(loc, level),
                                );
                            }
                        });
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Kalite:", "Quality:"))
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("bm_qual")
                        .width(215.0)
                        .selected_text(quality_label(loc, ed.quality))
                        .show_ui(ui, |ui| {
                            for q in [
                                QualityMode::Auto,
                                QualityMode::High,
                                QualityMode::Medium,
                                QualityMode::Low,
                            ] {
                                ui.selectable_value(&mut ed.quality, q, quality_label(loc, q));
                            }
                        });
                    ui.end_row();

                    ui.label(
                        egui::RichText::new(t(loc, "Ölçekleme:", "Scaling:"))
                            .color(pal.text_secondary),
                    );
                    egui::ComboBox::from_id_salt("bm_scale")
                        .width(215.0)
                        .selected_text(scaling_label(loc, ed.scaling))
                        .show_ui(ui, |ui| {
                            for sc in [
                                ScalingMode::Fit,
                                ScalingMode::Actual100,
                                ScalingMode::AspectFill,
                            ] {
                                ui.selectable_value(&mut ed.scaling, sc, scaling_label(loc, sc));
                            }
                        });
                    ui.end_row();
                });

            ui.add_space(gap);
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut ed.favorite, t(loc, "Favori", "Favorite"));
                ui.checkbox(&mut ed.shared, t(loc, "Paylaşımlı", "Shared"));
                ui.checkbox(&mut ed.view_only, t(loc, "Sadece İzle", "View Only"));
            });
            if !ed.password.is_empty() {
                ed.save_password_in_keyring = true;
            }

            ui.add_space(gap);
            paint_hairline(ui, pal.border_subtle);
            ui.add_space(gap);
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let valid = !ed.host.trim().is_empty();
                    if ui
                        .add_enabled(
                            valid,
                            primary_button(pal, tr(loc, TextKey::Save))
                                .min_size(egui::vec2(82.0, 28.0)),
                        )
                        .clicked()
                    {
                        let pw = if view.password_save_backend.is_some()
                            && ed.save_password_in_keyring
                            && !ed.password.is_empty()
                        {
                            Some(std::mem::replace(
                                &mut ed.password,
                                Zeroizing::new(String::new()),
                            ))
                        } else {
                            ed.password.zeroize();
                            None
                        };
                        actions.save_bookmark = Some((ed.to_bookmark(), pw));
                        *keep_open = false;
                    }
                    if ui
                        .add(
                            secondary_button(pal, tr(loc, TextKey::Cancel))
                                .min_size(egui::vec2(72.0, 28.0)),
                        )
                        .clicked()
                    {
                        ed.password.zeroize();
                        *keep_open = false;
                    }
                });
            });
        },
    );
    if escape {
        ed.password.zeroize();
        *keep_open = false;
    }
    if !*keep_open {
        ed.password.zeroize();
        clear_password_edit_state(ctx, egui::Id::unique(BOOKMARK_PASSWORD_EDIT_ID));
    }
}

fn favorite_star_button(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    favorite: bool,
    loc: Locale,
) -> egui::Response {
    let label = if favorite {
        t(loc, "Favorilerden çıkar", "Remove from favorites")
    } else {
        t(loc, "Favorilere ekle", "Add to favorites")
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::click());
    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    resp.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), favorite, label)
    });
    if ui.is_rect_visible(rect) {
        let hovered = resp.hovered();
        if hovered {
            ui.painter().rect_filled(rect, 4.0, pal.control_hover_bg);
        }
        let color = if favorite {
            pal.accent
        } else if hovered {
            pal.text_primary
        } else {
            pal.text_muted
        };
        let mut points = Vec::with_capacity(11);
        for tip in 0_u8..10 {
            let angle = f32::from(tip) * std::f32::consts::TAU / 10.0 - std::f32::consts::FRAC_PI_2;
            let radius = if tip % 2 == 0 { 6.5 } else { 3.1 };
            points.push(rect.center() + egui::vec2(angle.cos(), angle.sin()) * radius);
        }
        ui.painter().add(egui::Shape::closed_line(
            points,
            egui::Stroke::new(if favorite { 1.8 } else { 1.2 }, color),
        ));
        if resp.has_focus() {
            ui.painter().rect_stroke(
                rect,
                4.0,
                egui::Stroke::new(1.5, pal.accent),
                egui::StrokeKind::Inside,
            );
        }
    }
    resp.on_hover_text(label)
}

fn render_banner(ui: &mut egui::Ui, msg: &str, fg: egui::Color32, bg: egui::Color32) {
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(egui::CornerRadius::same(3))
        .inner_margin(egui::Margin::symmetric(8, 4))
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
