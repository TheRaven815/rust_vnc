//! Saved data: devices, known servers, settings, thumbnails and exported files.

use std::sync::Arc;

use rfb_client::SharedFramebuffer;
use rfb_config::{
    AppPaths, AppStore, BookmarkEntry, ConfigPriority, ConfigRegistry, DiagnosticsBundleInput,
    HistoryEntry, TofuIdentityRecord, UnencryptedApprovalRecord, VncConnectionFile,
    decode_rgba_png, encode_rgba_thumbnail_png, format_vnc_file, write_redacted_diagnostics_zip,
};
use rfb_core::branding;
use rfb_ipc::logging::current_hostname;
use rfb_ipc::read_recent_log;
use rfb_platform::{associate, association_status, dissociate};

use super::{ViewerApp, send_apply};
use crate::i18n::{Locale, t};
use crate::launch::quality_name;

/// Most of the log file that goes into a diagnostics package.
pub(crate) const MAX_EXPORTED_LOG_BYTES: u64 = 1024 * 1024;

/// Produces a safe Unicode filename stem for exporting a `.vnc` profile without turning all
/// non-ASCII letters into `_` (which would cause names like "Şube" and "Çube" to collide).
fn sanitize_vnc_export_stem(name: &str) -> String {
    let stem: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = stem.trim_matches(|c| c == '.' || c == ' ').to_owned();
    let stem = trimmed;
    let upper = stem.to_ascii_uppercase();
    let reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if stem.is_empty() || reserved {
        format!("profile_{stem}")
    } else {
        stem
    }
}

/// Reads and decodes the previews of the address book.
pub(super) fn load_thumbnails(store: &AppStore) -> Vec<(String, egui::ColorImage)> {
    store
        .list_thumbnails()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(id, png)| {
            let (w, h, rgba) = decode_rgba_png(&png).ok()?;
            let size = [w as usize, h as usize];
            Some((id, egui::ColorImage::from_rgba_unmultiplied(size, &rgba)))
        })
        .collect()
}

/// Saves a preview of `screen` for the address book entries of `host:port`.
pub(super) fn save_thumbnail(store: &AppStore, screen: &SharedFramebuffer, host: &str, port: u16) {
    let Some((w, h, rgba)) = screen.snapshot_rgba() else {
        return;
    };
    let saved = encode_rgba_thumbnail_png(u32::from(w), u32::from(h), &rgba, 320, 180)
        .and_then(|png| store.save_thumbnail_for_target(host, port, &png));
    if let Err(err) = saved {
        tracing::warn!(target: "Viewer", %err, "Failed to save session thumbnail");
    }
}

/// Servers whose identity or security exceptions are remembered.
#[derive(Default)]
pub(super) struct KnownServers {
    pub(super) identities: Vec<TofuIdentityRecord>,
    pub(super) unencrypted_approvals: Vec<UnencryptedApprovalRecord>,
    /// Hosts known only from encrypted sessions.
    pub(super) encrypted_only: Vec<String>,
}

impl KnownServers {
    fn load(store: &AppStore) -> Self {
        let identities = store.list_tofu_identities().unwrap_or_default();
        let unencrypted_approvals = store.list_unencrypted_approvals().unwrap_or_default();
        let mut encrypted_only = store.list_encrypted_hosts().unwrap_or_default();
        encrypted_only.retain(|host| {
            !identities
                .iter()
                .any(|id| id.host_port.eq_ignore_ascii_case(host))
                && !unencrypted_approvals
                    .iter()
                    .any(|u| u.host_port.eq_ignore_ascii_case(host))
        });
        Self {
            identities,
            unencrypted_approvals,
            encrypted_only,
        }
    }
}

/// Writes `bm` as a new `.vnc` profile and returns the message for the user.
pub(super) fn export_vnc_profile(bm: &BookmarkEntry, locale: Locale) -> Result<String, String> {
    let paths = AppPaths::resolve_default().map_err(|err| {
        format!(
            "{}: {err}",
            t(
                locale,
                "Ayar klasörü bulunamadı",
                "Could not resolve config directory"
            )
        )
    })?;
    paths.ensure_dirs().map_err(|err| {
        format!(
            "{}: {err}",
            t(
                locale,
                ".vnc profil klasörü oluşturulamadı",
                "Failed to create .vnc profile directory"
            )
        )
    })?;
    let base = sanitize_vnc_export_stem(&bm.friendly_name);
    let first = paths.config_dir.join(format!("{base}.vnc"));
    let file_path = std::iter::once(first.clone())
        .chain((2..10_000).map(|n| paths.config_dir.join(format!("{base}_{n}.vnc"))))
        .find(|path| !path.exists())
        .unwrap_or(first);
    let vnc = VncConnectionFile {
        host: bm.host.clone(),
        port: Some(bm.port),
        friendly_name: Some(bm.friendly_name.clone()),
        username: bm.username.clone(),
        encryption: Some(bm.encryption.clone()),
        view_only: Some(bm.view_only),
        shared: Some(bm.shared),
        ..VncConnectionFile::default()
    };
    match std::fs::write(&file_path, format_vnc_file(&vnc, false)) {
        Ok(()) => Ok(format!(
            "{}: {}",
            t(locale, ".vnc profili kaydedildi", ".vnc profile exported"),
            file_path.display()
        )),
        Err(err) => Err(format!(
            "{}: {err}",
            t(
                locale,
                ".vnc profili kaydedilemedi",
                "Failed to export .vnc profile"
            )
        )),
    }
}

/// Limit for reading every known server.
pub(super) const ALL_RECENTS: usize = 10_000;

pub(super) fn open_persistent_store() -> (Arc<AppStore>, Option<String>) {
    let err_detail = match AppPaths::resolve_default() {
        Ok(paths) => match paths.ensure_dirs() {
            Ok(()) => match AppStore::open(&paths.sqlite_db_path()) {
                Ok(store) => return (Arc::new(store), None),
                Err(err) => err.to_string(),
            },
            Err(err) => err.to_string(),
        },
        Err(err) => err.to_string(),
    };
    tracing::warn!(
        target: "Viewer",
        %err_detail,
        "Falling back to in-memory SQLite store; changes will not persist across restarts"
    );
    let store = Arc::new(
        AppStore::open_in_memory()
            .unwrap_or_else(|err| panic!("in-memory SQLite initialization failed: {err}")),
    );
    let notice = format!(
        "Database unavailable ({err_detail}); running with temporary in-memory storage (changes will not be saved)."
    );
    (store, Some(notice))
}

impl ViewerApp {
    /// Runs `job` on the database thread, after the jobs that were given before, and `done` with
    /// its result on the window thread.
    pub(super) fn store_job<R: Send + 'static>(
        &self,
        job: impl FnOnce(&AppStore) -> R + Send + 'static,
        done: impl FnOnce(&mut Self, R) + Send + 'static,
    ) {
        let proxy = self.proxy.clone();
        self.store_worker.run(move |store| {
            let result = job(store);
            send_apply(&proxy, move |app| done(app, result));
        });
    }

    /// Runs `export` in the background and shows its message.
    pub(super) fn export_in_background(
        &self,
        export: impl FnOnce() -> Result<String, String> + Send + 'static,
    ) {
        self.background_job(export, |app, result| match result {
            Ok(note) => app.info_note = Some(note),
            Err(err) => app.last_error = Some(err),
        });
    }

    pub(super) fn export_diagnostics_bundle(&self) {
        let locale = self.locale;
        let log_buf = self.log_buf.clone();
        let bookmarks = self.bookmarks.clone();
        let hardening_report_json = serde_json::to_string(&self.hardening_report).ok();
        self.export_in_background(move || {
            let paths = AppPaths::resolve_default().map_err(|_| {
                t(
                    locale,
                    "Uygulama veri klasörü bulunamadı",
                    "Could not resolve application data directory",
                )
                .to_owned()
            })?;
            let _ = paths.ensure_dirs();

            let mut reg = ConfigRegistry::with_standard_defaults();
            if let Ok(raw_toml) = std::fs::read_to_string(paths.config_toml_path()) {
                let _ = reg.load_toml_str(&raw_toml, ConfigPriority::UserSetting, "config.toml");
            }
            let config_summary = reg.export_user_toml().unwrap_or_default();

            let mut log_bytes =
                read_recent_log(&paths.log_path(), MAX_EXPORTED_LOG_BYTES).into_bytes();
            let _ = log_buf.snapshot_into(
                &mut log_bytes,
                &current_hostname(),
                branding::APP_NAME,
                std::process::id(),
            );
            let logs_text = String::from_utf8_lossy(&log_bytes).into_owned();
            let bookmarks_json =
                serde_json::to_string_pretty(&bookmarks).unwrap_or_else(|_| "[]".to_owned());

            let stamp = time::OffsetDateTime::now_utc().unix_timestamp();
            let out_path = paths
                .data_dir
                .join(format!("rustvnc-diagnostics-{stamp}.zip"));

            let input = DiagnosticsBundleInput {
                app_version: branding::APP_VERSION.to_owned(),
                os: std::env::consts::OS.to_owned(),
                arch: std::env::consts::ARCH.to_owned(),
                hardening_report_json,
                config_summary,
                logs_text,
                bookmarks_json,
            };

            match write_redacted_diagnostics_zip(&out_path, &input) {
                Ok(bytes) => Ok(format!(
                    "{}: {} ({bytes} B)",
                    t(
                        locale,
                        "Tanılama paketi oluşturuldu",
                        "Diagnostics bundle written"
                    ),
                    out_path.display()
                )),
                Err(err) => Err(format!(
                    "{}: {err}",
                    t(
                        locale,
                        "Tanılama paketi oluşturulamadı",
                        "Failed to export diagnostics"
                    )
                )),
            }
        });
    }

    pub(super) fn persist_setting(&self, key: &'static str, value: &str) {
        self.persist_settings(vec![(key, value.to_owned())]);
    }

    fn persist_settings(&self, settings: Vec<(&'static str, String)>) {
        let proxy = self.proxy.clone();
        self.store_worker.run(move |store| {
            for (key, value) in settings {
                if let Err(err) = store.set_setting(key, &value) {
                    tracing::warn!(target: "Viewer", key, %err, "Failed to persist setting");
                    send_apply(&proxy, move |app| {
                        app.last_error = Some(format!(
                            "{} ({key}): {err}",
                            t(app.locale, "Ayar kaydedilemedi", "Failed to save setting")
                        ));
                    });
                }
            }
        });
    }

    pub(super) fn persist_connection_defaults(&self) {
        let q = &self.quick_form;
        let quality = quality_name(q.quality_mode);
        self.persist_settings(vec![
            ("default_encryption", format!("{:?}", q.encryption)),
            ("default_encoding", q.encoding.as_storage_str().to_owned()),
            ("default_quality", quality.to_owned()),
            ("default_scaling", q.scaling.to_bookmark_str()),
            ("default_proxy", q.proxy_setting.trim().to_owned()),
            ("default_shared", q.shared.to_string()),
            ("default_view_only", q.view_only.to_string()),
        ]);
    }

    /// Finds out whether links and `.vnc` files open with this program.
    pub(super) fn load_association(&self) {
        self.background_job(
            || std::env::current_exe().map(|exe| association_status(&exe)),
            |app, status| app.association = status.ok(),
        );
    }

    pub(super) fn set_association(&mut self, enabled: bool) {
        // The switch waits for the result.
        self.association = None;
        self.background_job(
            move || {
                let exe = std::env::current_exe()?;
                if enabled {
                    associate(&exe)
                } else {
                    dissociate()
                }
            },
            |app, result| {
                if let Err(err) = result {
                    app.last_error = Some(format!(
                        "{}: {err}",
                        t(
                            app.locale,
                            "Bağlantı ve dosya ayarı değiştirilemedi",
                            "Could not change how links and files open"
                        )
                    ));
                }
                app.load_association();
            },
        );
    }

    /// Reads the address book again.
    pub(super) fn reload_store_lists(&self) {
        self.store_job(
            |store| {
                (
                    store.list_bookmarks().unwrap_or_default(),
                    store.list_recents(25).unwrap_or_default(),
                    KnownServers::load(store),
                    load_thumbnails(store),
                )
            },
            |app, (bookmarks, recents, known_servers, thumbnails)| {
                app.bookmarks = bookmarks;
                app.recents = recents;
                app.known_servers = known_servers;
                app.show_thumbnails(thumbnails);
            },
        );
    }

    pub(super) fn reload_known_servers(&self) {
        self.store_job(KnownServers::load, |app, known| app.known_servers = known);
    }

    pub(super) fn reload_history(&self) {
        self.store_job(
            |store| store.list_history().unwrap_or_default(),
            |app, history| {
                app.history = history;
                app.request_redraw_all();
            },
        );
    }

    /// Saves connections that have ended, if the user wants a history.
    pub(super) fn add_history(&self, ended: impl IntoIterator<Item = HistoryEntry>) {
        if !self.keep_history {
            return;
        }
        let ended: Vec<HistoryEntry> = ended.into_iter().collect();
        if ended.is_empty() {
            return;
        }
        self.store_worker.run(move |store| {
            for entry in &ended {
                if let Err(err) = store.add_history(entry) {
                    tracing::warn!(target: "Viewer", %err, "Failed to save the connection history");
                }
            }
        });
        if self.settings_window_id.is_some() {
            self.reload_history();
        }
    }

    pub(super) fn show_thumbnails(&mut self, images: Vec<(String, egui::ColorImage)>) {
        if let Some(main_id) = self.main_window_id
            && let Some(surf) = self.windows.get_mut(&main_id)
        {
            surf.show_thumbnails(images);
        }
    }

    pub(super) fn delete_bookmark(&self, id: String) {
        self.store_worker.run(move |store| {
            let _ = store.delete_bookmark(&id);
        });
        self.reload_store_lists();
    }
}
