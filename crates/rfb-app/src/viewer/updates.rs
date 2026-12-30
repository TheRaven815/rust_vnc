//! Searching for, downloading and installing a new version.

use std::time::{Duration, Instant};

use rfb_core::branding;

use super::{UserEvent, ViewerApp};
use crate::dialogs::{UpdateDialogAction, UpdateDialogState};
use crate::i18n::t;
use crate::updater::{
    ApplyOutcome, AvailableUpdate, apply_staged_update, check_for_updates, download_update,
    open_release_url,
};

impl ViewerApp {
    pub(super) fn start_update_check(&mut self, silent: bool) {
        if self.update_checking {
            if !silent && self.update_dialog.is_none() {
                self.update_dialog = Some(UpdateDialogState::Checking);
            }
            return;
        }
        self.update_checking = true;
        if !silent {
            self.update_dialog = Some(UpdateDialogState::Checking);
        }
        let proxy = self.proxy.clone();
        self.rt_handle.spawn(async move {
            let result = check_for_updates(branding::GITHUB_REPO).await;
            let _ = proxy.send_event(UserEvent::UpdateCheckFinished { silent, result });
        });
        self.request_redraw_all();
    }

    fn start_update_download(&mut self, update: AvailableUpdate) {
        let total = update
            .asset
            .as_ref()
            .map(|a| a.size_bytes)
            .filter(|&s| s > 0);
        self.update_dialog = Some(UpdateDialogState::Downloading {
            update: Box::new(update.clone()),
            downloaded: 0,
            total,
        });
        let proxy = self.proxy.clone();
        self.rt_handle.spawn(async move {
            let mut last_emit = Instant::now();
            let res = download_update(&update, |downloaded, total_bytes| {
                if downloaded == 0
                    || total_bytes.is_some_and(|t| downloaded >= t)
                    || last_emit.elapsed() >= Duration::from_millis(80)
                {
                    last_emit = Instant::now();
                    let _ = proxy.send_event(UserEvent::UpdateDownloadProgress {
                        downloaded,
                        total: total_bytes,
                    });
                }
            })
            .await;
            let _ = proxy.send_event(UserEvent::UpdateDownloadFinished(res));
        });
        self.request_redraw_all();
    }

    pub(super) fn handle_update_dialog_action(&mut self, action: UpdateDialogAction) {
        match action {
            UpdateDialogAction::None => {}
            UpdateDialogAction::Close => {
                self.update_dialog = None;
            }
            UpdateDialogAction::CheckAgain => {
                self.start_update_check(false);
            }
            UpdateDialogAction::OpenReleasePage(url) => {
                if let Err(err) = open_release_url(&url) {
                    self.last_error = Some(err);
                }
            }
            UpdateDialogAction::Download => {
                if let Some(UpdateDialogState::Available(update)) = self.update_dialog.clone() {
                    self.start_update_download(*update);
                }
            }
            UpdateDialogAction::ApplyAndRestart => {
                if let Some(UpdateDialogState::ReadyToInstall { staged }) =
                    self.update_dialog.clone()
                {
                    match apply_staged_update(&staged) {
                        Ok(ApplyOutcome::Restarting) => {
                            self.update_dialog = None;
                            self.pending_exit_for_update = true;
                        }
                        Ok(ApplyOutcome::SavedOnly(path)) => {
                            self.update_dialog = None;
                            self.info_note = Some(format!(
                                "{}: {}",
                                t(
                                    self.locale,
                                    "Güncelleme dosyası kaydedildi",
                                    "Update package saved"
                                ),
                                path.display()
                            ));
                        }
                        Err(err) => {
                            self.update_dialog = Some(UpdateDialogState::Error {
                                message: err,
                                release_url: self.available_update.as_ref().map_or_else(
                                    || branding::GITHUB_RELEASES_URL.to_owned(),
                                    |u| u.html_url.clone(),
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
}
