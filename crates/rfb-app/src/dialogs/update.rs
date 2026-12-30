//! Dialog for a new version.

use rfb_config::UpdateInstallKind;

use super::{modal_buttons, modal_text, modal_title, progress_bar, show_modal};
use crate::i18n::{Locale, t};
use crate::theme::{AppPalette, Notice, caption, notice, primary_button, secondary_button};
use crate::updater::{AvailableUpdate, StagedUpdate, format_bytes};

/// Interactive state for the Software Update modal dialog.
#[derive(Debug, Clone)]
pub enum UpdateDialogState {
    /// Actively querying GitHub Releases over HTTPS.
    Checking,
    /// Already running the latest version (or no release published yet).
    UpToDate {
        /// Installed application version.
        current_version: String,
        /// Latest GitHub release version, if any.
        latest_version: Option<String>,
        /// Releases web page URL.
        release_url: String,
    },
    /// A newer version is available for download.
    Available(Box<AvailableUpdate>),
    /// Streaming the verified update artifact from GitHub Releases.
    Downloading {
        /// Target release info.
        update: Box<AvailableUpdate>,
        /// Bytes received so far.
        downloaded: u64,
        /// Expected total byte count, if known.
        total: Option<u64>,
    },
    /// Artifact downloaded and verified (SHA-256); ready to apply & restart.
    ReadyToInstall {
        /// Verified local staged artifact.
        staged: StagedUpdate,
    },
    /// Network, HTTP, or integrity verification failure.
    Error {
        /// Human-readable error message.
        message: String,
        /// Optional release URL fallback.
        release_url: String,
    },
}

/// User action emitted by [`render_update_dialog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateDialogAction {
    /// Dialog still open, no button pressed.
    None,
    /// Re-run the GitHub Releases check.
    CheckAgain,
    /// Start downloading & verifying the available update artifact.
    Download,
    /// Apply the verified staged update (launch MSI or Windows portable swap & restart).
    ApplyAndRestart,
    /// Open the GitHub release page in the default browser.
    OpenReleasePage(String),
    /// Dismiss the update modal.
    Close,
}

/// Shows the software update dialog.
#[allow(clippy::too_many_lines)]
pub fn render_update_dialog(
    ctx: &egui::Context,
    state: &UpdateDialogState,
    locale: Locale,
    palette: &AppPalette,
) -> UpdateDialogAction {
    let (mut action, escape) =
        show_modal(
            ctx,
            "software_update_modal",
            440.0,
            palette,
            |ui| match state {
                UpdateDialogState::Checking => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().size(16.0).color(palette.accent));
                        ui.label(t(
                            locale,
                            "Güncellemeler denetleniyor…",
                            "Checking for updates…",
                        ));
                    });
                    update_buttons(
                        ui,
                        palette,
                        None,
                        &[(t(locale, "Kapat", "Close"), UpdateDialogAction::Close)],
                    )
                }
                UpdateDialogState::UpToDate {
                    current_version,
                    latest_version,
                    release_url,
                } => {
                    modal_title(
                        ui,
                        palette,
                        t(locale, "Uygulama güncel", "You're up to date"),
                        None,
                    );
                    let mut text = match locale {
                        Locale::Tr => format!("Kurulu sürüm: {current_version}."),
                        Locale::En => format!("Installed version: {current_version}."),
                    };
                    if latest_version.is_none() {
                        text.push(' ');
                        text.push_str(t(
                            locale,
                            "GitHub'da yayınlanmış bir sürüm yok.",
                            "No release has been published on GitHub.",
                        ));
                    }
                    modal_text(ui, &text);
                    update_buttons(
                        ui,
                        palette,
                        Some((t(locale, "Tamam", "Done"), UpdateDialogAction::Close)),
                        &[
                            (
                                t(locale, "Yeniden denetle", "Check again"),
                                UpdateDialogAction::CheckAgain,
                            ),
                            (
                                t(locale, "GitHub'da aç", "Open on GitHub"),
                                UpdateDialogAction::OpenReleasePage(release_url.clone()),
                            ),
                        ],
                    )
                }
                UpdateDialogState::Available(update) => {
                    render_update_available(ui, update, locale, palette)
                }
                UpdateDialogState::Downloading {
                    update,
                    downloaded,
                    total,
                } => {
                    render_update_progress(ui, update, *downloaded, *total, locale, palette);
                    UpdateDialogAction::None
                }
                UpdateDialogState::ReadyToInstall { staged } => {
                    render_update_ready(ui, staged, locale, palette)
                }
                UpdateDialogState::Error {
                    message,
                    release_url,
                } => {
                    modal_title(
                        ui,
                        palette,
                        t(locale, "Güncelleme başarısız", "Update failed"),
                        None,
                    );
                    notice(ui, palette, Notice::Error, message, |_| {});
                    update_buttons(
                        ui,
                        palette,
                        Some((
                            t(locale, "Yeniden dene", "Try again"),
                            UpdateDialogAction::CheckAgain,
                        )),
                        &[
                            (t(locale, "Kapat", "Close"), UpdateDialogAction::Close),
                            (
                                t(locale, "GitHub'da aç", "Open on GitHub"),
                                UpdateDialogAction::OpenReleasePage(release_url.clone()),
                            ),
                        ],
                    )
                }
            },
        );

    if action == UpdateDialogAction::None
        && escape
        && !matches!(state, UpdateDialogState::Downloading { .. })
    {
        action = UpdateDialogAction::Close;
    }
    action
}

fn update_buttons(
    ui: &mut egui::Ui,
    palette: &AppPalette,
    main: Option<(&str, UpdateDialogAction)>,
    others: &[(&str, UpdateDialogAction)],
) -> UpdateDialogAction {
    let mut chosen = UpdateDialogAction::None;
    modal_buttons(ui, |ui| {
        if let Some((label, action)) = main
            && ui.add(primary_button(palette, label)).clicked()
        {
            chosen = action;
        }
        for (label, action) in others {
            if ui.add(secondary_button(palette, *label)).clicked() {
                chosen = action.clone();
            }
        }
    });
    chosen
}

fn render_update_available(
    ui: &mut egui::Ui,
    update: &AvailableUpdate,
    locale: Locale,
    palette: &AppPalette,
) -> UpdateDialogAction {
    let mut detail = match locale {
        Locale::Tr => format!(
            "Sürüm {} · kurulu {}",
            update.latest_version, update.current_version
        ),
        Locale::En => format!(
            "Version {} · installed {}",
            update.latest_version, update.current_version
        ),
    };
    if let Some(asset) = &update.asset {
        detail.push_str(" · ");
        detail.push_str(&format_bytes(asset.size_bytes));
    }
    modal_title(
        ui,
        palette,
        t(locale, "Yeni sürüm var", "Update available"),
        Some(&detail),
    );
    if let Err(reason) = &update.expected_sha256 {
        ui.scope(|ui| {
            notice(
                ui,
                palette,
                Notice::Warning,
                t(
                    locale,
                    "Bu sürümün doğrulama özeti alınamadı. Kurulumu GitHub'dan indirin.",
                    "The checksum of this release is not available. Download it from GitHub instead.",
                ),
                |_| {},
            );
        })
        .response
        .on_hover_text(reason);
        ui.add_space(4.0);
    }
    let notes = update.release_notes.trim();
    if !notes.is_empty() {
        let text = egui::RichText::new(notes).color(palette.text_secondary);
        // Leave room for the buttons. On short screens scroll only the dialog.
        let height = ui.available_height() - 70.0;
        if height >= 100.0 {
            egui::ScrollArea::vertical()
                .id_salt("release_notes")
                .max_height(height.min(280.0))
                .show(ui, |ui| ui.label(text));
        } else {
            ui.label(text);
        }
    }
    let download = update.expected_sha256.is_ok().then_some((
        t(locale, "İndir ve güncelle", "Download and update"),
        UpdateDialogAction::Download,
    ));
    update_buttons(
        ui,
        palette,
        download,
        &[
            (t(locale, "Sonra", "Later"), UpdateDialogAction::Close),
            (
                t(locale, "GitHub'da aç", "Open on GitHub"),
                UpdateDialogAction::OpenReleasePage(update.html_url.clone()),
            ),
        ],
    )
}

fn render_update_progress(
    ui: &mut egui::Ui,
    update: &AvailableUpdate,
    downloaded: u64,
    total: Option<u64>,
    locale: Locale,
    palette: &AppPalette,
) {
    let version = match locale {
        Locale::Tr => format!("Sürüm {}", update.latest_version),
        Locale::En => format!("Version {}", update.latest_version),
    };
    modal_title(
        ui,
        palette,
        t(locale, "Güncelleme indiriliyor", "Downloading update"),
        Some(&version),
    );
    let total = total.filter(|&total| total > 0);
    if let Some(total) = total {
        #[allow(clippy::cast_precision_loss)]
        progress_bar(ui, palette, downloaded as f32 / total as f32);
    }
    ui.horizontal(|ui| {
        if total.is_none() {
            ui.add(egui::Spinner::new().size(16.0).color(palette.accent));
        }
        ui.label(caption(
            palette,
            match total {
                Some(total) => format!("{} / {}", format_bytes(downloaded), format_bytes(total)),
                None => format_bytes(downloaded),
            },
        ));
    });
    ui.ctx()
        .request_repaint_after(std::time::Duration::from_millis(100));
}

fn render_update_ready(
    ui: &mut egui::Ui,
    staged: &StagedUpdate,
    locale: Locale,
    palette: &AppPalette,
) -> UpdateDialogAction {
    let version = match locale {
        Locale::Tr => format!("Sürüm {}", staged.version),
        Locale::En => format!("Version {}", staged.version),
    };
    modal_title(
        ui,
        palette,
        t(locale, "Güncelleme hazır", "Update ready"),
        Some(&version),
    );
    let (text, label, action) = match staged.install_kind {
        UpdateInstallKind::WindowsMsi => (
            t(
                locale,
                "Paket indirildi ve doğrulandı. Kurulum başlayınca uygulama kapanır.",
                "The package was downloaded and verified. The app closes when the installer starts.",
            ),
            t(locale, "Kurulumu başlat", "Start installer"),
            UpdateDialogAction::ApplyAndRestart,
        ),
        UpdateInstallKind::WindowsPortableExe => (
            t(
                locale,
                "Paket indirildi ve doğrulandı. Uygulama yeni sürümle yeniden açılır.",
                "The package was downloaded and verified. The app reopens with the new version.",
            ),
            t(locale, "Yeniden başlat", "Restart"),
            UpdateDialogAction::ApplyAndRestart,
        ),
        UpdateInstallKind::ManualArchive => (
            t(
                locale,
                "Paket indirildi ve doğrulandı. Önbellek klasöründen kurabilirsiniz.",
                "The package was downloaded and verified. You can install it from the cache folder.",
            ),
            t(locale, "Tamam", "Done"),
            UpdateDialogAction::Close,
        ),
    };
    modal_text(ui, text);
    let later = [(t(locale, "Sonra", "Later"), UpdateDialogAction::Close)];
    let others: &[_] = if action == UpdateDialogAction::Close {
        &[]
    } else {
        &later
    };
    update_buttons(ui, palette, Some((label, action)), others)
}
