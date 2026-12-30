//! File transfer window.

use super::tools::ToolWindow;
use crate::dialogs::progress_bar;
use crate::file_manager::{
    FileManagerState, TransferDirection, TransferItem, TransferStatus, join_remote, parent_remote,
};
use crate::i18n::{Locale, t};
use crate::session_state::SessionTab;
use crate::theme::{
    AppPalette, Icon, Notice, caption, check, danger_button, ghost_button, hint, icon_button,
    notice, paint_icon, secondary_button, strong, text_field,
};
use crate::updater::format_bytes;

pub(super) fn render_file_manager_window(
    ctx: &egui::Context,
    session: &mut SessionTab,
    viewport: egui::Rect,
    locale: Locale,
    palette: &AppPalette,
) {
    session.file_manager.transfers.locale = locale;
    let mut open = session.file_manager.open;
    let window = ToolWindow {
        id: egui::Id::unique(("session_files_win", session.id)),
        title: t(locale, "Dosyalar", "Files"),
        viewport,
        size: egui::vec2(760.0, 480.0),
        min_size: egui::vec2(300.0, 220.0),
        resizable: true,
    };
    window.show(ctx, &mut open, locale, palette, |ui| {
        let files = &mut session.file_manager;
        render_file_notices(ui, files, locale, palette);
        // On short windows only the two lists shrink, then the whole window scrolls.
        let queue = match u8::try_from(files.transfers.items.len().min(4)).unwrap_or(4) {
            0 => 0.0,
            count => f32::from(count + 1) * 38.0,
        };
        let fixed = 38.0 * 3.0 + 30.0 + queue;
        let list_height = (ui.available_height() - fixed).max(70.0);
        egui::ScrollArea::vertical()
            .id_salt("files_window")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.columns(2, |columns| {
                    let [local, remote] = columns else { return };
                    // Columns justify their content, which would stretch wrapped text.
                    let layout = egui::Layout::top_down(egui::Align::Min);
                    local.with_layout(layout, |ui| {
                        render_local_files(ui, files, list_height, locale, palette);
                    });
                    remote.with_layout(layout, |ui| {
                        render_remote_files(ui, files, list_height, locale, palette);
                    });
                });
                render_transfers(ui, files, locale, palette);
                ui.horizontal_wrapped(|ui| {
                    let label = t(locale, "Dosya aktarımına izin ver", "Allow file transfer");
                    check(ui, palette, &mut files.enabled, label);
                });
            });
    });
    session.file_manager.open = open;
}

fn render_file_notices(
    ui: &mut egui::Ui,
    files: &mut FileManagerState,
    locale: Locale,
    palette: &AppPalette,
) {
    if !files.remote_supported {
        let text = t(
            locale,
            "Sunucu dosya aktarımını desteklemiyor.",
            "The server does not support file transfer.",
        );
        notice(ui, palette, Notice::Warning, text, |_| {});
    }
    if let Some(message) = &files.status_message {
        let mut dismiss = false;
        notice(ui, palette, Notice::Warning, message, |ui| {
            let label = t(locale, "Kapat", "Dismiss");
            dismiss = icon_button(ui, palette, Icon::Close, false, label).clicked();
        });
        if dismiss {
            files.status_message = None;
        }
    }
    let Some(pending) = files.pending_overwrites.front() else {
        return;
    };
    let name = &pending.name;
    let text = match (locale, pending.is_dir) {
        (Locale::Tr, false) => format!("{name} zaten var. Üzerine yazılsın mı?"),
        (Locale::En, false) => format!("{name} already exists. Replace it?"),
        (Locale::Tr, true) => {
            format!("{name} klasörü zaten var. İçindeki aynı adlı dosyaların üzerine yazılsın mı?")
        }
        (Locale::En, true) => {
            format!("The folder {name} already exists. Replace files with the same name in it?")
        }
    };
    let path = match pending.direction {
        TransferDirection::Upload => pending.remote_path.clone(),
        TransferDirection::Download => pending.local_path.display().to_string(),
    };
    let mut confirm = None;
    ui.scope(|ui| {
        notice(ui, palette, Notice::Warning, &text, |ui| {
            let label = t(locale, "Üzerine yaz", "Replace");
            if ui.add(danger_button(palette, label)).clicked() {
                confirm = Some(true);
            }
            let label = t(locale, "Vazgeç", "Cancel");
            if ui.add(ghost_button(palette, label)).clicked() {
                confirm = Some(false);
            }
        });
    })
    .response
    .on_hover_text(path);
    if let Some(replace) = confirm
        && let Err(error) = files.answer_overwrite(replace)
    {
        files.status_message = Some(error);
    }
}

/// Folder navigation above a file list. Returns `(go to parent, refresh)`.
fn file_pane_header(
    ui: &mut egui::Ui,
    path: &str,
    locale: Locale,
    palette: &AppPalette,
) -> (bool, bool) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let label = t(locale, "Üst klasör", "Parent folder");
        let up = icon_button(ui, palette, Icon::ArrowUp, false, label).clicked();
        let refresh = ui
            .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let label = t(locale, "Yenile", "Refresh");
                let refresh = icon_button(ui, palette, Icon::Refresh, false, label).clicked();
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.add(egui::Label::new(caption(palette, path)).truncate())
                        .on_hover_text(path);
                });
                refresh
            })
            .inner;
        (up, refresh)
    })
    .inner
}

/// Pane title with its action buttons on the right.
fn file_pane_title(ui: &mut egui::Ui, title: &str, buttons: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            buttons(ui);
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(strong(title)).truncate());
            });
        });
    });
}

fn file_list(
    ui: &mut egui::Ui,
    id: &str,
    height: f32,
    palette: &AppPalette,
    rows: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::NONE
        .fill(palette.input_bg)
        .stroke(egui::Stroke::new(1.0, palette.border_subtle))
        .corner_radius(5)
        .inner_margin(4)
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt(id)
                .auto_shrink([false, false])
                .max_height(height)
                .min_scrolled_height(height)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    rows(ui);
                });
        });
}

fn file_row(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    name: &str,
    size: Option<u64>,
    selected: bool,
) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 26.0), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, name)
    });
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let fill = if selected {
        palette.accent_soft
    } else if response.hovered() || response.has_focus() {
        palette.control_hover_bg.gamma_multiply(0.7)
    } else {
        egui::Color32::TRANSPARENT
    };
    let painter = ui.painter();
    painter.rect_filled(rect, 4.0, fill);
    let (icon, color) = if size.is_none() {
        (Icon::Folder, palette.accent)
    } else {
        (Icon::File, palette.text_muted)
    };
    let center = egui::pos2(rect.left() + 14.0, rect.center().y);
    paint_icon(painter, center, icon, color);
    let mut right = rect.right() - 8.0;
    if let Some(size) = size {
        right = painter
            .text(
                egui::pos2(right, rect.center().y),
                egui::Align2::RIGHT_CENTER,
                format_bytes(size),
                egui::FontId::proportional(12.5),
                palette.text_secondary,
            )
            .left()
            - 8.0;
    }
    let left = rect.left() + 28.0;
    let galley = egui::WidgetText::from(name).into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        (right - left).max(1.0),
        egui::TextStyle::Body,
    );
    let pos = egui::pos2(left, rect.center().y - galley.size().y * 0.5);
    let elided = galley.elided;
    painter.galley(pos, galley, palette.text_primary);
    if elided {
        response.on_hover_text(name)
    } else {
        response
    }
}

fn render_local_files(
    ui: &mut egui::Ui,
    files: &mut FileManagerState,
    height: f32,
    locale: Locale,
    palette: &AppPalette,
) {
    let can_transfer = files.remote_supported && files.enabled;
    let mut upload = None;
    let mut open_folder = None;
    file_pane_title(ui, t(locale, "Bu bilgisayar", "This computer"), |ui| {
        let button = secondary_button(palette, t(locale, "Yükle", "Upload"));
        if ui
            .add_enabled(can_transfer && files.selected_local.is_some(), button)
            .clicked()
        {
            upload.clone_from(&files.selected_local);
        }
    });
    let path = files.local_dir.display().to_string();
    let (up, refresh) = file_pane_header(ui, &path, locale, palette);
    if up {
        open_folder = files.local_dir.parent().map(std::path::Path::to_path_buf);
    }
    file_list(ui, "local_files", height, palette, |ui| {
        for entry in &files.local_entries {
            let selected = files.selected_local.as_ref() == Some(&entry.path);
            let size = (!entry.is_dir).then_some(entry.size);
            let row = file_row(ui, palette, &entry.name, size, selected);
            if row.clicked() {
                files.selected_local = Some(entry.path.clone());
            }
            if row.double_clicked() {
                if entry.is_dir {
                    open_folder = Some(entry.path.clone());
                } else if can_transfer {
                    upload = Some(entry.path.clone());
                }
            }
        }
    });
    hint(
        ui,
        palette,
        t(
            locale,
            "Dosya ve klasörleri pencereye sürükleyerek de yükleyebilirsiniz.",
            "You can also drop files and folders on the window to upload them.",
        ),
    );
    if let Some(folder) = open_folder {
        files.local_dir = folder;
        files.refresh_local();
    } else if refresh {
        files.refresh_local();
    }
    if let Some(path) = upload
        && let Err(error) = files.enqueue_upload(&path)
    {
        files.status_message = Some(error);
    }
}

fn render_remote_files(
    ui: &mut egui::Ui,
    files: &mut FileManagerState,
    height: f32,
    locale: Locale,
    palette: &AppPalette,
) {
    let can_transfer = files.remote_supported && files.enabled;
    let selected = files
        .selected_remote
        .as_ref()
        .and_then(|name| {
            files
                .remote_entries
                .iter()
                .find(|entry| entry.name == *name)
        })
        .cloned();
    let mut download = None;
    let mut open_folder = None;
    file_pane_title(ui, t(locale, "Uzak bilgisayar", "Remote computer"), |ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        let enabled = can_transfer && selected.is_some();
        let button = secondary_button(palette, t(locale, "İndir", "Download"));
        if ui.add_enabled(enabled, button).clicked() {
            download.clone_from(&selected);
        }
        let button = ghost_button(palette, t(locale, "Sil", "Delete"));
        if ui.add_enabled(enabled, button).clicked()
            && let Some(entry) = &selected
        {
            files.delete_remote(entry);
        }
    });
    let remote_dir = files.remote_dir.clone();
    let (up, refresh) = ui
        .add_enabled_ui(files.remote_supported, |ui| {
            file_pane_header(ui, &remote_dir, locale, palette)
        })
        .inner;
    if up {
        open_folder = Some(parent_remote(&files.remote_dir));
    }
    file_list(ui, "remote_files", height, palette, |ui| {
        if files.remote_supported && files.remote_entries.is_empty() {
            hint(
                ui,
                palette,
                t(locale, "Klasör boş.", "The folder is empty."),
            );
        }
        for entry in &files.remote_entries {
            let selected = files.selected_remote.as_deref() == Some(entry.name.as_str());
            let size = (!entry.is_dir).then_some(entry.size);
            let row = file_row(ui, palette, &entry.name, size, selected);
            if row.clicked() {
                files.selected_remote = Some(entry.name.clone());
            }
            if row.double_clicked() {
                if entry.is_dir {
                    open_folder = Some(join_remote(&files.remote_dir, &entry.name));
                } else if can_transfer {
                    download = Some(entry.clone());
                }
            }
        }
    });
    ui.add_enabled_ui(can_transfer, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            let width = (ui.available_width() - 32.0).min(240.0);
            let field = text_field(
                ui,
                width,
                egui::TextEdit::singleline(&mut files.new_folder_name).hint_text(t(
                    locale,
                    "Yeni klasör adı",
                    "New folder name",
                )),
            );
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let label = t(locale, "Klasör oluştur", "Create folder");
            let create = icon_button(ui, palette, Icon::FolderPlus, false, label).clicked();
            let name = files.new_folder_name.trim().to_owned();
            if (create || enter) && !name.is_empty() {
                files.new_folder_name.clear();
                files.create_remote_folder(&name);
            }
        });
    });
    if let Some(folder) = open_folder {
        files.open_remote(folder);
    } else if refresh {
        files.refresh_remote();
    }
    if let Some(entry) = download
        && let Err(error) = files.enqueue_download(&entry)
    {
        files.status_message = Some(error);
    }
}

fn progress_text(item: &TransferItem, locale: Locale) -> String {
    match item.folder {
        Some(folder) if !folder.scanned => {
            t(locale, "Klasör okunuyor", "Reading the folder").to_owned()
        }
        Some(folder) => format!("{} / {}", folder.files_done, folder.files_total),
        None => format!("{:.0}%", item.progress() * 100.0),
    }
}

fn render_transfers(
    ui: &mut egui::Ui,
    files: &mut FileManagerState,
    locale: Locale,
    palette: &AppPalette,
) {
    if files.transfers.items.is_empty() {
        return;
    }
    ui.add_space(6.0);
    ui.label(strong(t(locale, "Aktarımlar", "Transfers")));
    let mut cancel = None;
    for item in &mut files.transfers.items {
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let running = matches!(
                    item.status,
                    TransferStatus::Active
                        | TransferStatus::Paused
                        | TransferStatus::AwaitingConfirmation
                );
                if running {
                    let label = t(locale, "İptal et", "Cancel");
                    if icon_button(ui, palette, Icon::Close, false, label).clicked() {
                        cancel = Some(item.id);
                    }
                }
                match &item.status {
                    // The protocol cannot pause a download.
                    TransferStatus::Active if item.direction == TransferDirection::Download => {}
                    TransferStatus::Active => {
                        let label = t(locale, "Duraklat", "Pause");
                        if ui.add(ghost_button(palette, label)).clicked() {
                            item.status = TransferStatus::Paused;
                        }
                    }
                    TransferStatus::Paused => {
                        let label = t(locale, "Sürdür", "Resume");
                        if ui.add(ghost_button(palette, label)).clicked() {
                            item.status = TransferStatus::Active;
                        }
                    }
                    TransferStatus::AwaitingConfirmation => {
                        let text = t(locale, "Sunucu bekleniyor", "Waiting for server");
                        ui.label(caption(palette, text));
                    }
                    TransferStatus::Completed => {
                        ui.label(caption(palette, t(locale, "Tamamlandı", "Done")));
                    }
                    TransferStatus::Cancelled => {
                        ui.label(caption(palette, t(locale, "İptal edildi", "Cancelled")));
                    }
                    TransferStatus::Failed(error) => {
                        let text = t(locale, "Başarısız", "Failed");
                        ui.label(caption(palette, text).color(palette.danger))
                            .on_hover_text(error);
                    }
                }
                if running {
                    ui.label(caption(palette, progress_text(item, locale)));
                    let width = (ui.available_width() * 0.4).min(200.0);
                    ui.allocate_ui(egui::vec2(width, 4.0), |ui| {
                        progress_bar(ui, palette, item.progress());
                    });
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let kind = match item.direction {
                        TransferDirection::Upload => t(locale, "Yükleme", "Upload"),
                        TransferDirection::Download => t(locale, "İndirme", "Download"),
                    };
                    ui.add(egui::Label::new(&item.name).truncate())
                        .on_hover_text(format!("{kind}: {}", item.name));
                });
            });
        });
    }
    if let Some(id) = cancel {
        files.transfers.cancel(id);
    }
}
