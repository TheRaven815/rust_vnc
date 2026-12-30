//! Address field with its search results and connection options.

use std::collections::BTreeSet;

use rfb_config::{BookmarkEntry, RecentEntry};
use rfb_transport::DiscoveredServer;

use super::devices::{
    COLUMN_BREAKPOINT, RowText, directory_row, render_bookmark_menu, render_empty,
};
use super::{AddressBookActions, AddressBookState, AddressBookView, QUICK_PASSWORD_EDIT_ID};
use crate::dialogs::password_field;
use crate::i18n::{Locale, encryption_label, t};
use crate::launch::LaunchOptions;
use crate::settings_ui::{ENCODINGS, ENCRYPTION_LEVELS};
use crate::theme::{
    Icon, block_row, caption, card, check, drop_down, icon_button, paint_icon_sized, paint_key,
    primary_button, text_field,
};

/// Height of the search field.
pub(super) const SEARCH_HEIGHT: f32 = 34.0;

/// One field for searching devices and for typing an address. Returns whether Enter was pressed.
pub(super) fn render_search_field(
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
pub(super) enum SearchHit<'a> {
    /// The typed text itself, as an address.
    Address(&'a str),
    Device(&'a BookmarkEntry),
    Recent(&'a RecentEntry),
    Discovered(&'a DiscoveredServer),
}

/// Entries that match the typed text, the most likely one first.
pub(super) fn search_hits<'a>(query: &'a str, view: &AddressBookView<'a>) -> Vec<SearchHit<'a>> {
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

pub(super) fn render_results(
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
pub(super) fn render_connection_options(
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
                t(loc, "Proxy", "Proxy"),
                t(loc, "Şifreleme", "Encryption"),
                t(loc, "Kodlama", "Encoding"),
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
                    let connect = primary_button(pal, t(loc, "Bağlan", "Connect"));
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
