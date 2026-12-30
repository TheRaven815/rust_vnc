//! Lists of saved devices, recent connections and devices in the local network.

use rfb_config::BookmarkEntry;

use super::editor::BookmarkEditorState;
use super::{
    AddressBookActions, AddressBookState, AddressBookView, SidebarFilter, SortOrder, ViewLayout,
    page_header,
};
use crate::i18n::{Locale, t};
use crate::launch::LaunchOptions;
use crate::theme::{
    AppPalette, Icon, Trailing, caption, card, form_group, hint, icon_button, icon_menu, medium,
    menu_row, menu_separator, menu_style, paint_icon, paint_icon_sized, plain_menu_row,
    secondary_button, setting_row, strong, text_field,
};

/// Below this content width a row shows its address under its name.
pub(super) const COLUMN_BREAKPOINT: f32 = 560.0;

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

pub(super) fn render_devices(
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
pub(super) fn render_empty(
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

pub(super) struct RowText<'a> {
    pub(super) icon: Icon,
    pub(super) name: &'a str,
    pub(super) address: &'a str,
    pub(super) note: &'a str,
    /// Seconds since the last connection.
    pub(super) age: Option<i64>,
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
pub(super) fn directory_row(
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

pub(super) fn render_bookmark_menu(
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
    if item(ui, t(loc, "Bağlan", "Connect")) {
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

pub(super) fn render_recents(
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

pub(super) fn render_local_network(
    ui: &mut egui::Ui,
    ab: &mut AddressBookState,
    quick_form: &mut LaunchOptions,
    view: &AddressBookView<'_>,
    actions: &mut AddressBookActions,
) {
    let loc = view.locale;
    let pal = view.palette;
    page_header(ui, &SidebarFilter::LocalNetwork.title(loc), |ui| {
        let button =
            secondary_button(pal, t(loc, "Ağı tara", "Scan network")).with_icon(Icon::Refresh);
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
            t(loc, "Taranıyor…", "Scanning…")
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

    form_group(ui, t(loc, "Ters bağlantı", "Reverse connection"));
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
                t(loc, "Beklemeyi durdur", "Stop waiting")
            } else {
                t(loc, "Beklemeye başla", "Start waiting")
            };
            let button = ui.add(secondary_button(pal, label));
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
