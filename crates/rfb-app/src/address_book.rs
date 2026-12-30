//! Home screen: address field, saved devices, recent connections, discovery and this device.

mod devices;
mod editor;
mod search;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use devices::{render_devices, render_local_network, render_recents};
pub use editor::BookmarkEditorState;
use editor::render_bookmark_editor;
use rfb_config::{BookmarkEntry, RecentEntry, SecretBackend};
use rfb_transport::DiscoveredServer;
use search::{SEARCH_HEIGHT, render_connection_options, render_results, render_search_field};
use zeroize::Zeroizing;

use crate::i18n::{Locale, t};
use crate::inbound_ui::{InboundPanelActions, InboundServerState, render_inbound_panel};
use crate::launch::LaunchOptions;
use crate::theme::{
    AppPalette, Icon, Notice, icon_button, icon_menu, menu_separator, navigation_row, notice,
    secondary_button, section_header, title,
};

/// Stable egui widget ID for the quick-connect password field.
pub const QUICK_PASSWORD_EDIT_ID: &str = "quick_connect_password_edit";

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
        let label = t(loc, "Ayarlar", "Settings");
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
            let label = t(loc, "Beklemeyi durdur", "Stop waiting");
            actions.toggle_listen = ui.add(secondary_button(pal, label)).clicked();
        });
    }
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rfb_config::RecentEntry;

    use super::AddressBookView;
    use super::editor::BookmarkEditorState;
    use super::search::{SearchHit, search_hits};
    use crate::i18n::Locale;
    use crate::theme::AppPalette;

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
