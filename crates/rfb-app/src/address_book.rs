//! Home screen: address field, saved devices, recent connections, discovery and this device.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use rfb_config::{BookmarkEntry, RecentEntry, SecretBackend};
use rfb_core::branding;
use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;
use rfb_transport::DiscoveredServer;
use zeroize::{Zeroize, Zeroizing};

use crate::dialogs::{
    clear_password_edit_state, modal_buttons, modal_title, password_field, show_modal,
};
use crate::i18n::{Locale, TextKey, encryption_label, quality_label, scaling_label, t, tr};
use crate::inbound_ui::{InboundPanelActions, InboundServerState, render_inbound_panel};
use crate::session_state::ScalingMode;
use crate::settings_ui::{ENCODINGS, ENCRYPTION_LEVELS, QUALITIES, SCALINGS};
use crate::theme::{
    AppPalette, CONTROL_HEIGHT, Icon, Notice, Trailing, block_row, caption, card, check, drop_down,
    form_group, form_row, hint, icon_button, icon_menu, medium, menu_row, menu_separator,
    menu_style, navigation_row, notice, paint_icon, paint_icon_sized, paint_key, plain_menu_row,
    primary_button, secondary_button, section_header, setting_row, strong, text_field, title,
};
use crate::viewer::LaunchOptions;

/// Stable egui widget ID for the quick-connect password field.
pub const QUICK_PASSWORD_EDIT_ID: &str = "quick_connect_password_edit";
/// Stable egui widget ID for the bookmark editor password field.
pub const BOOKMARK_PASSWORD_EDIT_ID: &str = "bookmark_editor_password_edit";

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

impl SidebarFilter {
    fn title(&self, locale: Locale) -> String {
        match self {
            Self::All => t(locale, "Cihazlar", "Devices").to_owned(),
            Self::Favorites => t(locale, "Favoriler", "Favorites").to_owned(),
            Self::Recents => t(locale, "Son bağlantılar", "Recent").to_owned(),
            Self::LocalNetwork => t(locale, "Yerel ağ", "Local network").to_owned(),
            Self::ThisDevice => t(locale, "Bu cihaz", "This device").to_owned(),
            Self::Scope(name) | Self::Label(name) => name.clone(),
        }
    }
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
    /// Text of the search and address field.
    pub query: String,
    /// Search result that Enter opens.
    selected: usize,
    /// Grid vs List mode.
    pub layout: ViewLayout,
    /// Sort order.
    pub sort: SortOrder,
    /// Whether the search field should take the keyboard focus next frame (`Ctrl+K`).
    pub focus_search: bool,
    /// Show quick connection options popover (username/password/encryption/proxy/encoding).
    pub show_quick_options: bool,
    /// Active Bookmark Properties modal, if open.
    pub editor: Option<BookmarkEditorState>,
}

impl Default for AddressBookState {
    fn default() -> Self {
        Self {
            filter: SidebarFilter::All,
            directory: SidebarFilter::All,
            query: String::new(),
            selected: 0,
            layout: ViewLayout::List,
            sort: SortOrder::FavoritesThenName,
            focus_search: false,
            show_quick_options: false,
            editor: None,
        }
    }
}

/// Actions emitted by one frame of the Address Book UI.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct AddressBookActions {
    /// Connect using the Direct Connection bar (`query`) + quick form options.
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
    /// Close the error message.
    pub dismiss_error: bool,
    /// Close the informational message.
    pub dismiss_note: bool,
    /// Open the standalone Settings popup dialog.
    pub open_settings: bool,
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
            .field("dismiss_error", &self.dismiss_error)
            .field("dismiss_note", &self.dismiss_note)
            .field("open_settings", &self.open_settings)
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
    /// Resolved color palette.
    pub palette: &'a AppPalette,
}

/// Below this window width the navigation moves into a menu.
const NAVIGATION_BREAKPOINT: f32 = 760.0;
/// Height of the search field.
const SEARCH_HEIGHT: f32 = 34.0;
/// Below this content width a row shows its address under its name.
const COLUMN_BREAKPOINT: f32 = 560.0;

/// Renders the home screen: navigation, the search field and the selected page.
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
    let wide = root_ui.available_width() >= NAVIGATION_BREAKPOINT;
    if ab.focus_search && ab.filter == SidebarFilter::ThisDevice {
        ab.filter = ab.directory.clone();
    }

    if wide {
        render_sidebar(root_ui, ab, inbound, view, &mut actions);
    }
    egui::CentralPanel::default()
        .frame(
            egui::Frame::NONE
                .fill(pal.canvas_bg)
                .inner_margin(egui::Margin {
                    left: if wide { 24 } else { 12 },
                    right: if wide { 24 } else { 12 },
                    top: if wide { 18 } else { 12 },
                    bottom: 0,
                }),
        )
        .show(root_ui, |ui| {
            let on_device = ab.filter == SidebarFilter::ThisDevice;
            let mut enter = false;
            let bar = |ui: &mut egui::Ui| {
                if !wide {
                    let label = t(loc, "Menü", "Menu");
                    icon_menu(ui, pal, Icon::Menu, label, |ui| {
                        let before = ab.filter.clone();
                        render_directory_navigation(ui, ab, view);
                        menu_separator(ui, pal);
                        let mut open = AddressBookActions::default();
                        render_application_navigation(ui, ab, inbound, view, &mut open, false);
                        if ab.filter != before || open.open_settings {
                            ui.close();
                        }
                        actions.open_settings |= open.open_settings;
                    });
                }
                if !on_device {
                    enter = render_search_field(ui, ab, view);
                }
            };
            // The wide "This device" page has neither a menu nor a search field.
            if !(wide && on_device) {
                let size = egui::vec2(ui.available_width(), SEARCH_HEIGHT);
                let layout = egui::Layout::left_to_right(egui::Align::Center);
                ui.allocate_ui_with_layout(size, layout, bar);
            }
            if on_device {
                if !wide {
                    ui.add_space(6.0);
                }
                actions.inbound = render_inbound_panel(ui, inbound, loc, pal);
                return;
            }
            ui.add_space(10.0);
            egui::ScrollArea::vertical()
                .id_salt("home_content")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if ab.show_quick_options {
                        render_connection_options(
                            ui,
                            ab,
                            quick_form,
                            show_password,
                            view,
                            &mut actions,
                        );
                        ui.add_space(6.0);
                    }
                    let top = ui.cursor().top();
                    render_notices(ui, view, &mut actions);
                    if ui.cursor().top() > top {
                        ui.add_space(8.0);
                    }
                    if ab.query.trim().is_empty() {
                        match &ab.filter {
                            SidebarFilter::Recents => render_recents(ui, ab, view, &mut actions),
                            SidebarFilter::LocalNetwork => {
                                render_local_network(ui, ab, quick_form, view, &mut actions);
                            }
                            _ => render_devices(ui, ab, view, &mut actions),
                        }
                    } else {
                        render_results(ui, ab, quick_form, view, &mut actions, enter);
                    }
                    ui.add_space(16.0);
                });
        });

    if let Some(mut editor) = ab.editor.take()
        && render_bookmark_editor(root_ui.ctx(), &mut editor, view, &mut actions)
    {
        ab.editor = Some(editor);
    }
    actions
}

fn render_sidebar(
    root_ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    inbound: &InboundServerState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let pal = view.palette;
    egui::Panel::left("home_navigation")
        .exact_size(216.0)
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::NONE.fill(pal.sidebar_bg).inner_margin(8))
        .show(root_ui, |ui| {
            let edge = ui.max_rect().expand(8.0);
            ui.painter().vline(
                edge.right() - 0.5,
                edge.y_range(),
                egui::Stroke::new(1.0, pal.border_subtle),
            );
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                render_application_navigation(ui, ab, inbound, view, actions, true);
                ui.add_space(8.0);
                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("directory_navigation")
                        .show(ui, |ui| render_directory_navigation(ui, ab, view));
                });
            });
        });
}

fn render_directory_navigation(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
) {
    let loc = view.locale;
    let pal = view.palette;
    ui.spacing_mut().item_spacing.y = 1.0;
    let mut entry = |ui: &mut egui::Ui,
                     icon: Option<Icon>,
                     filter: SidebarFilter,
                     label: &str,
                     count: usize| {
        let selected = ab.filter == filter && ab.query.trim().is_empty();
        if navigation_row(ui, pal, selected, icon, label, Some(count)).clicked() {
            ab.filter = filter;
            ab.query.clear();
        }
    };
    let favorites = view.bookmarks.iter().filter(|b| b.favorite).count();
    for (icon, filter, count) in [
        (Icon::Monitor, SidebarFilter::All, view.bookmarks.len()),
        (Icon::Star, SidebarFilter::Favorites, favorites),
        (Icon::Clock, SidebarFilter::Recents, view.recents.len()),
        (
            Icon::Network,
            SidebarFilter::LocalNetwork,
            view.discovered.len(),
        ),
    ] {
        let label = filter.title(loc);
        entry(ui, Some(icon), filter, &label, count);
    }

    let mut teams: BTreeMap<String, usize> = BTreeMap::new();
    let mut labels: BTreeMap<String, usize> = BTreeMap::new();
    for bookmark in view.bookmarks {
        let team = bookmark.scope.trim();
        if !team.is_empty() && team != "Local" {
            *teams.entry(team.to_owned()).or_default() += 1;
        }
        for label in bookmark.label_list().into_iter().collect::<BTreeSet<_>>() {
            *labels.entry(label).or_default() += 1;
        }
    }
    for (heading, entries, filter) in [
        (
            t(loc, "Takımlar", "Teams"),
            teams,
            SidebarFilter::Scope as fn(String) -> SidebarFilter,
        ),
        (t(loc, "Etiketler", "Labels"), labels, SidebarFilter::Label),
    ] {
        if entries.is_empty() {
            continue;
        }
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().interact_size.y = 20.0;
            ui.add_space(10.0);
            section_header(ui, pal, heading);
        });
        for (name, count) in entries {
            entry(ui, None, filter(name.clone()), &name, count);
        }
    }
}

/// This device and Settings. Added in reverse when the caller lays out from the bottom.
fn render_application_navigation(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    inbound: &InboundServerState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
    from_bottom: bool,
) {
    let loc = view.locale;
    let pal = view.palette;
    let mut settings = |ui: &mut egui::Ui| {
        let label = tr(loc, TextKey::SettingsTitle);
        if navigation_row(
            ui,
            pal,
            view.settings_open,
            Some(Icon::Settings),
            label,
            None,
        )
        .clicked()
        {
            actions.open_settings = true;
        }
    };
    let device = |ui: &mut egui::Ui, ab: &mut AddressBookState| {
        let selected = ab.filter == SidebarFilter::ThisDevice;
        let label = SidebarFilter::ThisDevice.title(loc);
        let row = navigation_row(ui, pal, selected, Some(Icon::ThisDevice), &label, None);
        if inbound.is_running() {
            let dot = egui::pos2(row.rect.right() - 14.0, row.rect.center().y);
            ui.painter().circle_filled(dot, 3.0, pal.success);
            let count = inbound.active_viewer_count() + inbound.pending_approval_count();
            if count > 0 {
                ui.painter().text(
                    dot - egui::vec2(10.0, 0.0),
                    egui::Align2::RIGHT_CENTER,
                    count,
                    egui::FontId::proportional(12.0),
                    pal.text_secondary,
                );
            }
        }
        if row.clicked() && !selected {
            ab.directory = std::mem::replace(&mut ab.filter, SidebarFilter::ThisDevice);
        }
    };
    if from_bottom {
        settings(ui);
        device(ui, ab);
    } else {
        device(ui, ab);
        settings(ui);
    }
}

/// One field for searching devices and for typing an address. Returns whether Enter was pressed.
fn render_search_field(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
) -> bool {
    let loc = view.locale;
    let pal = view.palette;
    let id = egui::Id::unique("home_search");
    if ui.memory(|memory| memory.has_focus(id)) && !ab.query.trim().is_empty() {
        let (up, down) = ui.input_mut(|input| {
            (
                input.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
                input.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
            )
        });
        if up {
            ab.selected = ab.selected.saturating_sub(1);
        } else if down {
            ab.selected += 1;
        }
    }
    let room = ui.available_width();
    let keys = room >= COLUMN_BREAKPOINT;
    let margin = egui::Margin {
        left: 32,
        right: if keys { 92 } else { 38 },
        top: 6,
        bottom: 6,
    };
    let field = ui.add_sized(
        [room, SEARCH_HEIGHT],
        egui::TextEdit::singleline(&mut ab.query)
            .id(id)
            .align(egui::Align2::LEFT_CENTER)
            .margin(margin)
            .hint_text(t(
                loc,
                "Cihaz ara ya da adres yaz",
                "Search devices or type an address",
            )),
    );
    if std::mem::take(&mut ab.focus_search) {
        field.request_focus();
    }
    if field.changed() {
        ab.selected = 0;
    }
    let y = field.rect.center().y;
    let color = pal.text_muted;
    let center = egui::pos2(field.rect.left() + 17.0, y);
    paint_icon_sized(ui.painter(), center, Icon::Search, color, 15.0);
    if keys && !field.has_focus() && ab.query.is_empty() {
        let end = egui::pos2(field.rect.right() - 40.0, y);
        paint_key(ui.painter(), pal, end, "Ctrl K");
    }
    let button = egui::Rect::from_center_size(
        egui::pos2(field.rect.right() - 18.0, y),
        egui::Vec2::splat(28.0),
    );
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(button));
    let label = t(loc, "Bağlantı seçenekleri", "Connection options");
    if icon_button(&mut child, pal, Icon::Sliders, ab.show_quick_options, label).clicked() {
        ab.show_quick_options = !ab.show_quick_options;
    }
    let (enter, escape) = ui.input(|input| {
        (
            input.key_pressed(egui::Key::Enter),
            input.key_pressed(egui::Key::Escape),
        )
    });
    if field.lost_focus() && escape {
        ab.query.clear();
    }
    field.lost_focus() && enter
}

/// Something the typed text can open.
#[derive(Clone, Copy)]
enum SearchHit<'a> {
    /// The typed text itself, as an address.
    Address(&'a str),
    Device(&'a BookmarkEntry),
    Recent(&'a RecentEntry),
    Discovered(&'a DiscoveredServer),
}

/// Entries that match the typed text, the most likely one first.
fn search_hits<'a>(query: &'a str, view: &AddressBookView<'a>) -> Vec<SearchHit<'a>> {
    let address = query.trim();
    let query = address.to_lowercase();
    let contains = |text: &str| text.to_lowercase().contains(&query);
    let mut hits: Vec<SearchHit<'a>> = Vec::new();
    let mut targets = BTreeSet::new();
    for bookmark in view.bookmarks {
        let target = bookmark.target_string();
        if [
            &bookmark.friendly_name,
            &target,
            &bookmark.labels,
            &bookmark.scope,
        ]
        .into_iter()
        .any(|text| contains(text))
        {
            hits.push(SearchHit::Device(bookmark));
            targets.insert(target);
        }
    }
    for recent in view.recents {
        if contains(&recent.host_port) && targets.insert(recent.host_port.clone()) {
            hits.push(SearchHit::Recent(recent));
        }
    }
    for server in view.discovered {
        let target = server.target_string();
        if (contains(&server.name) || contains(&target)) && targets.insert(target) {
            hits.push(SearchHit::Discovered(server));
        }
    }
    if !address.contains(char::is_whitespace) {
        // A name such as "raspi" most likely means a saved device, "10.0.0.7" an address.
        let first = hits.is_empty() || address.contains(['.', ':', '[']);
        let position = if first { 0 } else { hits.len() };
        hits.insert(position, SearchHit::Address(address));
    }
    hits
}

fn render_results(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    quick_form: &mut LaunchOptions,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
    enter: bool,
) {
    let loc = view.locale;
    let query = ab.query.clone();
    let hits = search_hits(&query, view);
    if hits.is_empty() {
        let text = t(loc, "Eşleşen cihaz yok", "No matching devices");
        render_empty(ui, view, Icon::Search, text, "");
        return;
    }
    ab.selected = ab.selected.min(hits.len() - 1);
    ui.spacing_mut().item_spacing.y = 1.0;
    for (index, hit) in hits.into_iter().enumerate() {
        let target;
        let connect;
        let mut bookmark = None;
        let row = match hit {
            SearchHit::Address(address) => {
                connect = match loc {
                    Locale::Tr => format!("{address} adresine bağlan"),
                    Locale::En => format!("Connect to {address}"),
                };
                RowText {
                    icon: Icon::Link,
                    name: &connect,
                    address: "",
                    note: "",
                    age: None,
                }
            }
            SearchHit::Device(entry) => {
                target = entry.target_string();
                bookmark = Some(entry);
                RowText {
                    icon: Icon::Monitor,
                    name: &entry.friendly_name,
                    address: &target,
                    note: &entry.labels,
                    age: None,
                }
            }
            SearchHit::Recent(recent) => RowText {
                icon: Icon::Clock,
                name: &recent.host_port,
                address: recent.username.as_deref().unwrap_or_default(),
                note: "",
                age: None,
            },
            SearchHit::Discovered(server) => {
                target = server.target_string();
                RowText {
                    icon: Icon::Network,
                    name: &server.name,
                    address: &target,
                    note: "",
                    age: None,
                }
            }
        };
        let selected = index == ab.selected;
        let clicked = ui
            .push_id(index, |ui| {
                let row = directory_row(ui, view, &row, selected, |_, _| {});
                if selected {
                    let end = egui::pos2(row.rect.right() - 10.0, row.rect.center().y);
                    paint_key(ui.painter(), view.palette, end, "Enter");
                }
                if let Some(bookmark) = bookmark {
                    row.context_menu(|ui| render_bookmark_menu(ui, bookmark, ab, view, actions));
                }
                row.clicked()
            })
            .inner;
        if clicked || (enter && selected) {
            match hit {
                SearchHit::Address(address) => connect_to(address, quick_form, actions),
                SearchHit::Device(entry) => actions.connect_bookmark = Some(entry.clone()),
                SearchHit::Recent(recent) => {
                    actions.connect_target =
                        Some((recent.host_port.clone(), recent.username.clone()));
                }
                SearchHit::Discovered(server) => {
                    actions.connect_target = Some((server.target_string(), None));
                }
            }
        }
    }
}

fn connect_to(address: &str, form: &mut LaunchOptions, actions: &mut AddressBookActions) {
    address.trim().clone_into(&mut form.target);
    actions.connect_direct = true;
}

/// Settings that apply to the address typed above.
fn render_connection_options(
    ui: &mut egui::Ui,
    ab: &AddressBookState,
    form: &mut LaunchOptions,
    show_password: &mut bool,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    const GAP: f32 = 14.0;
    let loc = view.locale;
    let pal = view.palette;
    card(ui, pal, |ui| {
        block_row(ui, pal, |ui| {
            let columns: u8 = match ui.available_width() {
                width if width >= 560.0 => 3,
                width if width >= 340.0 => 2,
                _ => 1,
            };
            let width = (ui.available_width() - GAP * f32::from(columns - 1)) / f32::from(columns);
            let labels = [
                t(loc, "Kullanıcı adı", "User name"),
                t(loc, "Parola", "Password"),
                tr(loc, TextKey::SettingsProxyLabel),
                tr(loc, TextKey::SettingsEncryptionLabel),
                tr(loc, TextKey::SettingsEncodingLabel),
            ];
            ui.spacing_mut().item_spacing.y = 10.0;
            for first in (0..labels.len()).step_by(usize::from(columns)) {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = GAP;
                    for (index, label) in labels
                        .iter()
                        .enumerate()
                        .skip(first)
                        .take(usize::from(columns))
                    {
                        ui.vertical(|ui| {
                            ui.set_width(width);
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.label(caption(pal, *label));
                            render_connection_option(ui, index, width, form, show_password, view);
                        });
                    }
                });
            }
        });
        block_row(ui, pal, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 18.0;
                if view.password_save_backend.is_some() {
                    let label = t(loc, "Parolayı kaydet", "Save password");
                    check(ui, pal, &mut form.remember_password, label);
                } else {
                    form.remember_password = false;
                }
                let label = t(loc, "Oturumu paylaş", "Share session");
                check(ui, pal, &mut form.shared, label);
                let label = t(loc, "Yalnızca izle", "View only");
                check(ui, pal, &mut form.view_only, label);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let ready = !ab.query.trim().is_empty();
                    let connect = primary_button(pal, tr(loc, TextKey::Connect));
                    if ui.add_enabled(ready, connect).clicked() {
                        connect_to(&ab.query, form, actions);
                    }
                });
            });
        });
    });
}

/// Control number `index` of the connection options.
fn render_connection_option(
    ui: &mut egui::Ui,
    index: usize,
    width: f32,
    form: &mut LaunchOptions,
    show_password: &mut bool,
    view: &AddressBookView<'_>,
) {
    let loc = view.locale;
    let pal = view.palette;
    match index {
        0 => {
            let field = egui::TextEdit::singleline(&mut form.username);
            text_field(ui, width, field);
        }
        1 => {
            password_field(
                ui,
                width,
                egui::Id::unique(QUICK_PASSWORD_EDIT_ID),
                &mut form.password,
                show_password,
                "",
                loc,
                pal,
            );
        }
        2 => {
            let field = egui::TextEdit::singleline(&mut form.proxy_setting).hint_text("direct");
            text_field(ui, width, field);
        }
        3 => {
            drop_down(
                ui,
                pal,
                "quick_encryption",
                width,
                &mut form.encryption,
                &ENCRYPTION_LEVELS,
                |level| encryption_label(loc, level),
            );
        }
        _ => {
            drop_down(
                ui,
                pal,
                "quick_encoding",
                width,
                &mut form.encoding,
                &ENCODINGS,
                |preset| preset.label(loc),
            );
        }
    }
}

fn render_notices(ui: &mut egui::Ui, view: &AddressBookView<'_>, actions: &mut AddressBookActions) {
    let loc = view.locale;
    let pal = view.palette;
    let close = t(loc, "Kapat", "Dismiss");
    if let Some(error) = view.last_error {
        notice(ui, pal, Notice::Error, error, |ui| {
            actions.dismiss_error = icon_button(ui, pal, Icon::Close, false, close).clicked();
        });
    }
    if let Some(note) = view.info_note {
        notice(ui, pal, Notice::Info, note, |ui| {
            actions.dismiss_note = icon_button(ui, pal, Icon::Close, false, close).clicked();
        });
    }
    if let Some(version) = view.update_available_version {
        let text = match loc {
            Locale::Tr => format!("Sürüm {version} indirilebilir."),
            Locale::En => format!("Version {version} is available."),
        };
        notice(ui, pal, Notice::Info, &text, |ui| {
            let label = t(loc, "Güncelle", "Update");
            actions.open_update_modal = ui.add(secondary_button(pal, label)).clicked();
        });
    }
    if let Some(address) = view.listening_addr {
        let text = match loc {
            Locale::Tr => format!("{address} adresinde sunucu bağlantısı bekleniyor."),
            Locale::En => format!("Waiting for a server to connect on {address}."),
        };
        notice(ui, pal, Notice::Success, &text, |ui| {
            let label = tr(loc, TextKey::StopListening);
            actions.toggle_listen = ui.add(secondary_button(pal, label)).clicked();
        });
    }
}

fn listed_bookmarks<'a>(
    ab: &AddressBookState,
    bookmarks: &'a [BookmarkEntry],
) -> Vec<&'a BookmarkEntry> {
    let mut listed: Vec<&BookmarkEntry> = bookmarks
        .iter()
        .filter(|bookmark| match &ab.filter {
            SidebarFilter::All => true,
            SidebarFilter::Favorites => bookmark.favorite,
            SidebarFilter::Scope(team) => bookmark.scope.trim().eq_ignore_ascii_case(team),
            SidebarFilter::Label(label) => bookmark
                .label_list()
                .iter()
                .any(|item| item.eq_ignore_ascii_case(label)),
            SidebarFilter::Recents | SidebarFilter::LocalNetwork | SidebarFilter::ThisDevice => {
                false
            }
        })
        .collect();
    let name = |bookmark: &BookmarkEntry| bookmark.friendly_name.to_lowercase();
    match ab.sort {
        SortOrder::FavoritesThenName => {
            listed.sort_by_cached_key(|bookmark| (!bookmark.favorite, name(bookmark)));
        }
        SortOrder::NameAsc => listed.sort_by_cached_key(|bookmark| name(bookmark)),
        SortOrder::LastConnected => {
            listed.sort_by_key(|bookmark| std::cmp::Reverse(bookmark.last_connected_unix));
        }
    }
    listed
}

fn render_devices(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    render_devices_header(ui, ab, view);
    ui.add_space(4.0);
    let listed = listed_bookmarks(ab, view.bookmarks);
    if listed.is_empty() {
        render_no_devices(ui, ab, view);
        return;
    }
    let now = unix_now();
    match ab.layout {
        ViewLayout::List => {
            ui.spacing_mut().item_spacing.y = 1.0;
            for bookmark in listed {
                let row = RowText {
                    icon: Icon::Monitor,
                    name: &bookmark.friendly_name,
                    address: &bookmark.target_string(),
                    note: &bookmark.labels,
                    age: bookmark.last_connected_unix.map(|unix| now - unix),
                };
                ui.push_id(&bookmark.id, |ui| {
                    let row = directory_row(ui, view, &row, false, |ui, hovered| {
                        render_bookmark_buttons(ui, bookmark, ab, view, actions, hovered);
                    });
                    if row.clicked() {
                        actions.connect_bookmark = Some(bookmark.clone());
                    }
                    row.context_menu(|ui| render_bookmark_menu(ui, bookmark, ab, view, actions));
                });
            }
        }
        ViewLayout::Grid => {
            const GAP: f32 = 16.0;
            let width = ui.available_width();
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let columns = (((width + GAP) / (210.0 + GAP)) as u8).max(1);
            let card = (width - GAP * f32::from(columns - 1)) / f32::from(columns);
            for row in listed.chunks(usize::from(columns)) {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = GAP;
                    for bookmark in row {
                        ui.push_id(&bookmark.id, |ui| {
                            render_bookmark_card(ui, bookmark, card.min(320.0), ab, view, actions);
                        });
                    }
                });
                ui.add_space(8.0);
            }
        }
    }
}

fn render_devices_header(ui: &mut egui::Ui, ab: &mut AddressBookState, view: &AddressBookView<'_>) {
    let loc = view.locale;
    let pal = view.palette;
    page_header(ui, &ab.filter.title(loc), |ui| {
        let label = t(loc, "Yeni cihaz", "New device");
        if ui
            .add(secondary_button(pal, label).with_icon(Icon::Plus))
            .clicked()
        {
            ab.editor = Some(BookmarkEditorState::new_for_target(""));
        }
        if view.bookmarks.is_empty() {
            return;
        }
        ui.spacing_mut().item_spacing.x = 4.0;
        ui.add_space(4.0);
        let (icon, label, other) = match ab.layout {
            ViewLayout::List => (
                Icon::Grid,
                t(loc, "Kart görünümü", "Card view"),
                ViewLayout::Grid,
            ),
            ViewLayout::Grid => (
                Icon::List,
                t(loc, "Liste görünümü", "List view"),
                ViewLayout::List,
            ),
        };
        if icon_button(ui, pal, icon, false, label).clicked() {
            ab.layout = other;
        }
        let label = t(loc, "Sırala", "Sort");
        icon_menu(ui, pal, Icon::Sort, label, |ui| {
            for (order, label) in [
                (
                    SortOrder::FavoritesThenName,
                    t(loc, "Önce favoriler", "Favorites first"),
                ),
                (SortOrder::NameAsc, t(loc, "Ada göre", "By name")),
                (
                    SortOrder::LastConnected,
                    t(loc, "Son bağlantıya göre", "By last connection"),
                ),
            ] {
                let selected = ab.sort == order;
                if menu_row(ui, pal, Some(selected), label, Trailing::None).clicked() {
                    ab.sort = order;
                    ui.close();
                }
            }
        });
    });
}

/// Page title on the left and `actions` from the right edge.
fn page_header(ui: &mut egui::Ui, text: &str, actions: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            actions(ui);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(title(text)).truncate());
            });
        });
    });
}

fn render_no_devices(ui: &mut egui::Ui, ab: &mut AddressBookState, view: &AddressBookView<'_>) {
    let loc = view.locale;
    if ab.filter == SidebarFilter::Favorites {
        render_empty(
            ui,
            view,
            Icon::Star,
            t(loc, "Henüz favori yok", "No favorites yet"),
            t(
                loc,
                "Bir cihazın satırındaki yıldızla buraya ekleyebilirsiniz.",
                "Use the star in a device's row to add it here.",
            ),
        );
        return;
    }
    render_empty(
        ui,
        view,
        Icon::Monitor,
        t(loc, "Henüz kayıtlı cihaz yok", "No saved devices yet"),
        t(
            loc,
            "Bağlanmak için yukarıya bir adres yazın ya da bir cihaz kaydedin.",
            "Type an address above to connect, or save a device.",
        ),
    );
}

/// Centered message of a page without entries.
fn render_empty(
    ui: &mut egui::Ui,
    view: &AddressBookView<'_>,
    icon: Icon,
    text: &str,
    detail: &str,
) {
    ui.vertical_centered(|ui| {
        ui.add_space((ui.available_height() * 0.25).clamp(12.0, 130.0));
        let (rect, _) = ui.allocate_exact_size(egui::Vec2::splat(32.0), egui::Sense::hover());
        let color = view.palette.border_hover;
        paint_icon_sized(ui.painter(), rect.center(), icon, color, 28.0);
        ui.add_space(4.0);
        ui.label(strong(text));
        if !detail.is_empty() {
            ui.label(caption(view.palette, detail));
        }
    });
}

struct RowText<'a> {
    icon: Icon,
    name: &'a str,
    address: &'a str,
    note: &'a str,
    /// Seconds since the last connection.
    age: Option<i64>,
}

fn paint_cell(
    ui: &egui::Ui,
    text: impl Into<egui::WidgetText>,
    color: egui::Color32,
    x: f32,
    end: f32,
    y: f32,
) {
    let galley = text.into().into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        (end - x - 12.0).max(1.0),
        egui::TextStyle::Body,
    );
    let pos = egui::pos2(x, y - galley.size().y * 0.5);
    ui.painter()
        .galley_with_override_text_color(pos, galley, color);
}

/// One clickable line of a list. `buttons` are laid out from the right edge.
fn directory_row(
    ui: &mut egui::Ui,
    view: &AddressBookView<'_>,
    text: &RowText<'_>,
    selected: bool,
    buttons: impl FnOnce(&mut egui::Ui, bool),
) -> egui::Response {
    let pal = view.palette;
    let loc = view.locale;
    let columns = ui.available_width() >= COLUMN_BREAKPOINT;
    let height = if columns { 36.0 } else { 48.0 };
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), height),
        egui::Sense::click(),
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, text.name));
    let hovered = ui.rect_contains_pointer(rect);
    if ui.is_rect_visible(rect) {
        if selected || hovered {
            let fill = if selected {
                pal.row_selected
            } else {
                pal.row_hover
            };
            ui.painter().rect_filled(rect, 5.0, fill);
        }
        if response.has_focus() {
            ui.painter().rect_stroke(
                rect,
                5.0,
                egui::Stroke::new(1.5, pal.accent),
                egui::StrokeKind::Inside,
            );
        }
        let y = rect.center().y;
        let center = egui::pos2(rect.left() + 19.0, y);
        paint_icon(ui.painter(), center, text.icon, pal.text_muted);
        let name = rect.left() + 38.0;
        let end = rect.right() - 72.0;
        let width = end - name;
        if text.address.is_empty() && text.note.is_empty() {
            paint_cell(ui, medium(text.name), pal.text_primary, name, end, y);
        } else if columns {
            let address = name + width * 0.34;
            let note = name + width * 0.64;
            let date = name + width * 0.84;
            paint_cell(ui, medium(text.name), pal.text_primary, name, address, y);
            paint_cell(ui, text.address, pal.text_secondary, address, note, y);
            paint_cell(ui, text.note, pal.text_muted, note, date, y);
            if let Some(age) = text.age {
                let age = age_label(loc, age);
                paint_cell(ui, age, pal.text_muted, date, end + 12.0, y);
            }
        } else {
            paint_cell(ui, medium(text.name), pal.text_primary, name, end, y - 9.0);
            let detail = caption(pal, text.address);
            paint_cell(ui, detail, pal.text_secondary, name, end, y + 9.0);
        }
    }
    let area = egui::Rect::from_min_max(
        egui::pos2(rect.right() - 68.0, rect.top()),
        egui::pos2(rect.right() - 6.0, rect.bottom()),
    );
    ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(area)
            .layout(egui::Layout::right_to_left(egui::Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            buttons(ui, hovered);
        },
    );
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// The star is hidden on rows that are neither favorite nor hovered; the menu always has it.
fn render_bookmark_buttons(
    ui: &mut egui::Ui,
    bookmark: &BookmarkEntry,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
    hovered: bool,
) {
    let loc = view.locale;
    let label = t(loc, "Cihaz işlemleri", "Device actions");
    icon_menu(ui, view.palette, Icon::More, label, |ui| {
        render_bookmark_menu(ui, bookmark, ab, view, actions);
    });
    if (bookmark.favorite || hovered)
        && favorite_button(ui, view.palette, bookmark.favorite, loc).clicked()
    {
        actions.toggle_favorite = Some(bookmark.id.clone());
    }
}

fn render_bookmark_menu(
    ui: &mut egui::Ui,
    bookmark: &BookmarkEntry,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    ui.set_width(220.0);
    menu_style(ui.style_mut());
    let item = |ui: &mut egui::Ui, label: &str| {
        let clicked = plain_menu_row(ui, view.palette, label, Trailing::None).clicked();
        if clicked {
            ui.close();
        }
        clicked
    };
    if item(ui, tr(loc, TextKey::Connect)) {
        actions.connect_bookmark = Some(bookmark.clone());
    }
    if item(ui, t(loc, "Düzenle…", "Edit…")) {
        ab.editor = Some(BookmarkEditorState::from_bookmark(bookmark));
    }
    if item(ui, favorite_label(bookmark.favorite, loc)) {
        actions.toggle_favorite = Some(bookmark.id.clone());
    }
    if item(
        ui,
        t(loc, ".vnc dosyası olarak kaydet", "Save as .vnc file"),
    ) {
        actions.export_vnc_file = Some(bookmark.clone());
    }
    menu_separator(ui, view.palette);
    if item(ui, t(loc, "Sil", "Delete")) {
        actions.delete_bookmark = Some((bookmark.id.clone(), false));
    }
    if item(
        ui,
        t(
            loc,
            "Kayıtlı parolasıyla birlikte sil",
            "Delete with saved password",
        ),
    ) {
        actions.delete_bookmark = Some((bookmark.id.clone(), true));
    }
}

fn render_bookmark_card(
    ui: &mut egui::Ui,
    bookmark: &BookmarkEntry,
    width: f32,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    const TEXT_HEIGHT: f32 = 44.0;
    const RADIUS: f32 = 7.0;
    let pal = view.palette;
    let picture = (width * 9.0 / 16.0).round();
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(width, picture + TEXT_HEIGHT),
        egui::Sense::click(),
    );
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::Role::Button, true, &bookmark.friendly_name)
    });
    let hovered = ui.rect_contains_pointer(rect);
    let screen = egui::Rect::from_min_size(rect.min, egui::vec2(width, picture));
    if ui.is_rect_visible(rect) {
        let stroke = if response.has_focus() {
            egui::Stroke::new(1.5, pal.accent)
        } else if hovered {
            egui::Stroke::new(1.0, pal.border_hover)
        } else {
            egui::Stroke::new(1.0, pal.border_subtle)
        };
        let painter = ui.painter();
        if let Some(texture) = view.thumbnails.get(&bookmark.id) {
            egui::Image::new((texture.id(), screen.size()))
                .corner_radius(RADIUS)
                .paint_at(ui, screen);
        } else {
            painter.rect_filled(screen, RADIUS, pal.sidebar_bg);
            let color = pal.card_stroke;
            paint_icon_sized(painter, screen.center(), Icon::Monitor, color, 28.0);
        }
        painter.rect_stroke(screen, RADIUS, stroke, egui::StrokeKind::Inside);
        let end = rect.right() - 52.0;
        let y = screen.bottom() + 15.0;
        let name = medium(&bookmark.friendly_name);
        paint_cell(ui, name, pal.text_primary, rect.left() + 2.0, end, y);
        let address = caption(pal, bookmark.target_string());
        let left = rect.left() + 2.0;
        paint_cell(ui, address, pal.text_secondary, left, end, y + 18.0);
    }
    let area = egui::Rect::from_min_max(
        egui::pos2(rect.right() - 60.0, screen.bottom() + 6.0),
        egui::pos2(rect.right(), screen.bottom() + 34.0),
    );
    ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(area)
            .layout(egui::Layout::right_to_left(egui::Align::Center)),
        |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            render_bookmark_buttons(ui, bookmark, ab, view, actions, hovered);
        },
    );
    if response.clicked() {
        actions.connect_bookmark = Some(bookmark.clone());
    }
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .context_menu(|ui| render_bookmark_menu(ui, bookmark, ab, view, actions));
}

fn render_recents(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    page_header(ui, &SidebarFilter::Recents.title(loc), |_| {});
    ui.add_space(4.0);
    if view.recents.is_empty() {
        render_empty(
            ui,
            view,
            Icon::Clock,
            t(loc, "Henüz bağlantı yok", "No connections yet"),
            t(
                loc,
                "Bağlandığınız adresler burada görünür.",
                "Addresses you connect to appear here.",
            ),
        );
        return;
    }
    let now = unix_now();
    ui.spacing_mut().item_spacing.y = 1.0;
    for recent in view.recents {
        let times = match loc {
            Locale::Tr => format!("{} bağlantı", recent.connect_count),
            Locale::En if recent.connect_count == 1 => "1 connection".to_owned(),
            Locale::En => format!("{} connections", recent.connect_count),
        };
        let row = RowText {
            icon: Icon::Monitor,
            name: &recent.host_port,
            address: recent.username.as_deref().unwrap_or_default(),
            note: &times,
            age: Some(now - recent.last_connected_unix),
        };
        ui.push_id(&recent.host_port, |ui| {
            let row = directory_row(ui, view, &row, false, |ui, _| {
                if save_device_button(ui, view) {
                    let mut editor = BookmarkEditorState::new_for_target(&recent.host_port);
                    editor.username = recent.username.clone().unwrap_or_default();
                    ab.editor = Some(editor);
                }
            });
            if row.clicked() {
                actions.connect_target = Some((recent.host_port.clone(), recent.username.clone()));
            }
        });
    }
}

fn save_device_button(ui: &mut egui::Ui, view: &AddressBookView<'_>) -> bool {
    let label = t(view.locale, "Cihazlara kaydet", "Save to devices");
    icon_button(ui, view.palette, Icon::Plus, false, label).clicked()
}

fn render_local_network(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    quick_form: &mut LaunchOptions,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    page_header(ui, &SidebarFilter::LocalNetwork.title(loc), |ui| {
        let button = secondary_button(pal, tr(loc, TextKey::ScanLanMdns)).with_icon(Icon::Refresh);
        if ui.add_enabled(!view.mdns_scanning, button).clicked() {
            actions.scan_mdns = true;
        }
        if view.mdns_scanning {
            ui.add(egui::Spinner::new().size(16.0).color(pal.accent));
        }
    });
    ui.add_space(4.0);
    if view.discovered.is_empty() {
        let text = if view.mdns_scanning {
            tr(loc, TextKey::ScanningLan)
        } else {
            t(
                loc,
                "Kendini ağda duyuran VNC sunucularını bulmak için ağı tarayın.",
                "Scan to find VNC servers that announce themselves on the network.",
            )
        };
        hint(ui, pal, text);
    }
    ui.scope(|ui| {
        ui.spacing_mut().item_spacing.y = 1.0;
        for (index, server) in view.discovered.iter().enumerate() {
            let target = server.target_string();
            let row = RowText {
                icon: Icon::Monitor,
                name: &server.name,
                address: &target,
                note: "",
                age: None,
            };
            ui.push_id(index, |ui| {
                let row = directory_row(ui, view, &row, false, |ui, _| {
                    if save_device_button(ui, view) {
                        let mut editor = BookmarkEditorState::new_for_target(&target);
                        editor.friendly_name.clone_from(&server.name);
                        ab.editor = Some(editor);
                    }
                });
                if row.clicked() {
                    actions.connect_target = Some((target.clone(), None));
                }
            });
        }
    });

    form_group(ui, tr(loc, TextKey::ReverseVnc));
    let listening = view.listening_addr.is_some();
    card(ui, pal, |ui| {
        let label = t(loc, "Gelen sunucuyu bekle", "Wait for a server");
        let description = t(
            loc,
            "Uzak sunucu bu bilgisayara kendisi bağlanır.",
            "The remote server connects to this computer.",
        );
        setting_row(ui, pal, label, Some(description), |ui, _| {
            let label = if listening {
                TextKey::StopListening
            } else {
                TextKey::StartListening
            };
            let button = ui.add(secondary_button(pal, tr(loc, label)));
            if button.clicked() {
                actions.toggle_listen = true;
            }
            ui.add_enabled_ui(!listening, |ui| {
                let field = egui::TextEdit::singleline(&mut quick_form.listen_bind);
                text_field(ui, 124.0, field);
            });
            button
        });
    });
}

/// Returns whether the editor stays open.
fn render_bookmark_editor(
    ctx: &egui::Context,
    ed: &mut BookmarkEditorState,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) -> bool {
    let loc = view.locale;
    let pal = view.palette;
    let password_id = egui::Id::unique(BOOKMARK_PASSWORD_EDIT_ID);
    let (closed, escape) = show_modal(ctx, "bookmark_properties_modal", 460.0, pal, |ui| {
        let heading = if ed.id.is_empty() {
            t(loc, "Yeni cihaz", "New device")
        } else {
            t(loc, "Cihazı düzenle", "Edit device")
        };
        modal_title(ui, pal, heading, None);
        render_editor_fields(ui, ed, view, password_id);
        let mut closed = false;
        modal_buttons(ui, |ui| {
            let valid = !ed.host.trim().is_empty();
            if ui
                .add_enabled(valid, primary_button(pal, tr(loc, TextKey::Save)))
                .clicked()
            {
                let password = std::mem::take(&mut ed.password);
                let save = view.password_save_backend.is_some() && !password.is_empty();
                actions.save_bookmark = Some((ed.to_bookmark(), save.then_some(password)));
                closed = true;
            }
            if ui
                .add(secondary_button(pal, tr(loc, TextKey::Cancel)))
                .clicked()
            {
                closed = true;
            }
        });
        closed
    });
    if closed || escape {
        ed.password.zeroize();
        clear_password_edit_state(ctx, password_id);
        return false;
    }
    true
}

fn render_editor_fields(
    ui: &mut egui::Ui,
    ed: &mut BookmarkEditorState,
    view: &AddressBookView<'_>,
    password_id: egui::Id,
) {
    let loc = view.locale;
    let pal = view.palette;
    let single = egui::TextEdit::singleline;
    form_row(ui, pal, t(loc, "Ad", "Name"), None, |ui, width| {
        text_field(ui, width, single(&mut ed.friendly_name))
    });
    let label = t(loc, "Adres ve port", "Address and port");
    form_row(ui, pal, label, None, |ui, width| {
        ui.allocate_ui_with_layout(
            egui::vec2(width, CONTROL_HEIGHT),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                let host = text_field(ui, width - 74.0, single(&mut ed.host));
                text_field(ui, 66.0, single(&mut ed.port_text));
                host
            },
        )
        .inner
    });
    let label = t(loc, "Kullanıcı adı", "User name");
    form_row(ui, pal, label, None, |ui, width| {
        text_field(ui, width, single(&mut ed.username))
    });
    form_row(ui, pal, t(loc, "Parola", "Password"), None, |ui, width| {
        let can_save = view.password_save_backend.is_some();
        let hint = match (can_save, ed.id.is_empty()) {
            (false, _) => t(loc, "Parola kaydetme kapalı", "Saving is turned off"),
            (true, false) => t(
                loc,
                "Değiştirmek için yazın",
                "Type to replace the saved one",
            ),
            (true, true) => t(loc, "İsteğe bağlı", "Optional"),
        };
        ui.add_enabled_ui(can_save, |ui| {
            let field = single(&mut *ed.password)
                .id(password_id)
                .password(true)
                .hint_text(hint);
            text_field(ui, width, field)
        })
        .inner
    });
    form_row(ui, pal, t(loc, "Etiketler", "Labels"), None, |ui, width| {
        let hint = t(loc, "Virgülle ayırın", "Separate with commas");
        text_field(ui, width, single(&mut ed.labels).hint_text(hint))
    });
    form_row(ui, pal, t(loc, "Takım", "Team"), None, |ui, width| {
        text_field(ui, width, single(&mut ed.scope))
    });
    ui.add_space(6.0);
    let label = tr(loc, TextKey::SettingsEncryptionLabel);
    form_row(ui, pal, label, None, |ui, width| {
        drop_down(
            ui,
            pal,
            "device_encryption",
            width,
            &mut ed.encryption,
            &ENCRYPTION_LEVELS,
            |level| encryption_label(loc, level),
        )
    });
    let label = tr(loc, TextKey::SettingsQualityLabel);
    form_row(ui, pal, label, None, |ui, width| {
        drop_down(
            ui,
            pal,
            "device_quality",
            width,
            &mut ed.quality,
            &QUALITIES,
            |quality| quality_label(loc, quality),
        )
    });
    let label = tr(loc, TextKey::SettingsScalingLabel);
    form_row(ui, pal, label, None, |ui, width| {
        drop_down(
            ui,
            pal,
            "device_scaling",
            width,
            &mut ed.scaling,
            &SCALINGS,
            |scaling| scaling_label(loc, scaling),
        )
    });
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 20.0;
        check(ui, pal, &mut ed.favorite, t(loc, "Favori", "Favorite"));
        let label = t(loc, "Oturumu paylaş", "Share session");
        check(ui, pal, &mut ed.shared, label);
        let label = t(loc, "Yalnızca izle", "View only");
        check(ui, pal, &mut ed.view_only, label);
    });
}

const fn favorite_label(favorite: bool, loc: Locale) -> &'static str {
    if favorite {
        t(loc, "Favorilerden çıkar", "Remove from favorites")
    } else {
        t(loc, "Favorilere ekle", "Add to favorites")
    }
}

fn favorite_button(
    ui: &mut egui::Ui,
    pal: &AppPalette,
    favorite: bool,
    loc: Locale,
) -> egui::Response {
    let icon = if favorite {
        Icon::StarFilled
    } else {
        Icon::Star
    };
    icon_button(ui, pal, icon, false, favorite_label(favorite, loc))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or_default()
}

/// Rough time since a connection, such as "3 days ago".
fn age_label(loc: Locale, seconds: i64) -> String {
    const HOUR: i64 = 3600;
    const DAY: i64 = 24 * HOUR;
    let (count, tr_unit, en_unit) = match seconds {
        ..HOUR => return t(loc, "Az önce", "Just now").to_owned(),
        HOUR..DAY => (seconds / HOUR, "saat", "hour"),
        DAY..2_592_000 => (seconds / DAY, "gün", "day"),
        2_592_000..31_536_000 => (seconds / (30 * DAY), "ay", "month"),
        _ => (seconds / (365 * DAY), "yıl", "year"),
    };
    match loc {
        Locale::Tr => format!("{count} {tr_unit} önce"),
        Locale::En if count == 1 => format!("1 {en_unit} ago"),
        Locale::En => format!("{count} {en_unit}s ago"),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn first_hit(query: &str) -> String {
        let mut device = BookmarkEditorState::new_for_target("192.168.1.205:5900").to_bookmark();
        device.friendly_name = "raspi".into();
        let recents = [RecentEntry {
            host_port: "10.0.0.7:5901".into(),
            last_connected_unix: 0,
            username: None,
            connect_count: 1,
        }];
        let view = AddressBookView {
            bookmarks: &[device],
            recents: &recents,
            discovered: &[],
            thumbnails: &HashMap::new(),
            mdns_scanning: false,
            update_available_version: None,
            settings_open: false,
            listening_addr: None,
            last_error: None,
            info_note: None,
            password_save_backend: None,
            locale: Locale::En,
            palette: &AppPalette::for_mode(true),
        };
        match search_hits(query, &view).first() {
            Some(SearchHit::Address(address)) => format!("address {address}"),
            Some(SearchHit::Device(device)) => format!("device {}", device.friendly_name),
            Some(SearchHit::Recent(recent)) => format!("recent {}", recent.host_port),
            Some(SearchHit::Discovered(server)) => format!("found {}", server.name),
            None => "nothing".into(),
        }
    }

    #[test]
    fn enter_opens_a_matching_device_but_never_replaces_a_typed_address() {
        assert_eq!(first_hit("ras"), "device raspi");
        // Part of the saved address, but also a complete address of its own.
        assert_eq!(first_hit(" 192.168.1.20 "), "address 192.168.1.20");
        assert_eq!(first_hit("10.0.0.7:5901"), "address 10.0.0.7:5901");
        assert_eq!(first_hit("server"), "address server");
        assert_eq!(first_hit("two words"), "nothing");
    }
}
