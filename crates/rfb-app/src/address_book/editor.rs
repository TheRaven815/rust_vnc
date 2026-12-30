//! Dialog for adding or changing a saved device.

use std::fmt;

use rfb_config::BookmarkEntry;
use rfb_core::branding;
use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;
use zeroize::{Zeroize, Zeroizing};

use super::{AddressBookActions, AddressBookView};
use crate::dialogs::{clear_password_edit_state, modal_buttons, modal_title, show_modal};
use crate::i18n::{encryption_label, quality_label, scaling_label, t};
use crate::launch::{quality_from_name, quality_name};
use crate::session_state::ScalingMode;
use crate::settings_ui::{ENCRYPTION_LEVELS, QUALITIES, SCALINGS};
use crate::theme::{
    CONTROL_HEIGHT, check, drop_down, form_row, primary_button, secondary_button, text_field,
};

/// Stable egui widget ID for the bookmark editor password field.
pub const BOOKMARK_PASSWORD_EDIT_ID: &str = "bookmark_editor_password_edit";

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
        let quality = quality_from_name(&bm.quality);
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
        let quality_str = quality_name(self.quality);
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

/// Returns whether the editor stays open.
pub(super) fn render_bookmark_editor(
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
                .add_enabled(valid, primary_button(pal, t(loc, "Kaydet", "Save")))
                .clicked()
            {
                let password = std::mem::take(&mut ed.password);
                let save = view.password_save_backend.is_some() && !password.is_empty();
                actions.save_bookmark = Some((ed.to_bookmark(), save.then_some(password)));
                closed = true;
            }
            if ui
                .add(secondary_button(pal, t(loc, "İptal", "Cancel")))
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
    let label = t(loc, "Şifreleme", "Encryption");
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
    let label = t(loc, "Görüntü kalitesi", "Image quality");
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
    let label = t(loc, "Ölçekleme", "Scaling");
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
