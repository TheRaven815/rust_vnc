//! Saved passwords and the vault with a master password.

use std::sync::Arc;
use std::time::Instant;

use rfb_config::{
    AppStore, ConfigError, ConnectCredentialLookup, CredentialManager, MasterPasswordVault,
    MigrationReport, OsKeyringStore, PreparedPasswordChange, PreparedVaultInit, SecretBackend,
    UnlockedVaultData,
};
use zeroize::Zeroizing;

use super::connection::PendingConnect;
use super::storage::ALL_RECENTS;
use super::{UserEvent, ViewerApp, send_apply};
use crate::dialogs::{VaultUnlockDialogState, VaultUnlockPurpose};
use crate::i18n::{Locale, t};
use crate::launch::LaunchOptions;
use crate::settings_ui::{VaultSettingsAction, VaultStatus};

/// Outcome of applying a [`ConnectCredentialLookup`] to [`LaunchOptions`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum CredentialPrefillOutcome {
    /// Proceed with connecting using the (possibly updated) options.
    Proceed,
    /// Master Password vault is locked; ask the user to unlock or continue without.
    NeedsVaultUnlock,
    /// Non-fatal read error; show warning and still proceed with connecting.
    ProceedWithWarning(String),
}

/// Applies the result of a credential store lookup to `opts` before dialing.
pub(super) fn apply_credential_lookup_to_launch_options(
    opts: &mut LaunchOptions,
    lookup: ConnectCredentialLookup,
    is_redirect: bool,
    locale: Locale,
) -> CredentialPrefillOutcome {
    match lookup {
        ConnectCredentialLookup::Found {
            password,
            resolved_username,
            legacy_key_to_migrate,
        } => {
            opts.password = password;
            if is_redirect {
                if let Some(user) = opts.redirect_prefill_username.take().or(resolved_username) {
                    opts.username = user;
                }
            } else if opts.username.trim().is_empty()
                && let Some(user) = resolved_username
            {
                opts.username = user;
            }
            opts.remember_password = true;
            opts.legacy_key_to_migrate = legacy_key_to_migrate;
            CredentialPrefillOutcome::Proceed
        }
        ConnectCredentialLookup::NotFound | ConnectCredentialLookup::Ambiguous => {
            CredentialPrefillOutcome::Proceed
        }
        ConnectCredentialLookup::VaultLocked => CredentialPrefillOutcome::NeedsVaultUnlock,
        ConnectCredentialLookup::ReadError(err) => {
            CredentialPrefillOutcome::ProceedWithWarning(format!(
                "{}: {}",
                t(
                    locale,
                    "Kayıtlı parola okunamadı",
                    "Could not read saved password"
                ),
                format_vault_error(locale, &err)
            ))
        }
    }
}

/// Formats a credential/vault error into a clear, localized message without ever exposing secrets.
pub(super) fn format_vault_error(locale: Locale, err: &ConfigError) -> String {
    match err {
        ConfigError::VaultWrongPasswordOrCorrupt => t(
            locale,
            "Ana parola yanlış veya kasa dosyası bozulmuş.",
            "Wrong master password or damaged vault file.",
        )
        .to_owned(),
        ConfigError::VaultNotFound => {
            t(locale, "Kasa dosyası bulunamadı.", "Vault file not found.").to_owned()
        }
        ConfigError::VaultAlreadyExists => t(
            locale,
            "Kasa dosyası zaten mevcut.",
            "A vault file already exists.",
        )
        .to_owned(),
        ConfigError::VaultUnsupportedVersion(v) => match locale {
            Locale::Tr => format!("Desteklenmeyen kasa sürümü ({v})."),
            Locale::En => format!("Unsupported vault file version ({v})."),
        },
        ConfigError::VaultInvalidParameters(detail) => match locale {
            Locale::Tr => format!("Geçersiz kasa dosyası veya parametreleri: {detail}"),
            Locale::En => format!("Invalid vault file or parameters: {detail}"),
        },
        ConfigError::VaultExternallyChanged => t(
            locale,
            "Kasa başka bir örnek tarafından değiştirildi veya silindi; kilidi yeniden açın.",
            "Vault was modified or wiped by another process; please unlock it again.",
        )
        .to_owned(),
        ConfigError::VaultLocked => t(
            locale,
            "Ana Parola Kasası kilitli.",
            "Master Password Vault is locked.",
        )
        .to_owned(),
        ConfigError::RememberPasswordsDisabled => t(
            locale,
            "Parola kaydetme yapılandırma ile devre dışı bırakılmış.",
            "Saving passwords is disabled by configuration.",
        )
        .to_owned(),
        ConfigError::KeyringUnavailable(_) => t(
            locale,
            "OS Anahtarlığı servisi kullanılamıyor.",
            "OS Keyring service is unavailable.",
        )
        .to_owned(),
        other => other.to_string(),
    }
}

/// Formats a cross-backend migration summary without ever including secrets.
pub(super) fn format_migration_report(locale: Locale, report: &MigrationReport) -> String {
    if report.failed.is_empty() {
        match locale {
            Locale::Tr => format!("{} parola taşındı ve doğrulandı.", report.moved),
            Locale::En => format!("Moved and verified {} password(s).", report.moved),
        }
    } else {
        let failed_list: Vec<String> = report
            .failed
            .iter()
            .map(|f| format!("{} ({})", f.target_label, f.reason))
            .collect();
        match locale {
            Locale::Tr => format!(
                "{} parola taşındı; {} başarısız (tekrar denenebilir): {}",
                report.moved,
                report.failed.len(),
                failed_list.join(", ")
            ),
            Locale::En => format!(
                "Moved {} password(s); {} failed (safe to retry): {}",
                report.moved,
                report.failed.len(),
                failed_list.join(", ")
            ),
        }
    }
}

/// The password store, which may wait for the user or a system service. It lives on its own
/// thread; the window works with [`CredentialStatus`].
pub(super) struct PasswordStore {
    pub(super) credentials: CredentialManager<OsKeyringStore>,
    pub(super) store: Arc<AppStore>,
}

/// State of the password store after its last job.
#[derive(Debug, Clone, Copy)]
pub(super) struct CredentialStatus {
    pub(super) backend: SecretBackend,
    pub(super) remember_passwords_allowed: bool,
    pub(super) vault: VaultStatus,
    pub(super) vault_timeout_secs: u64,
    pub(super) auto_lock_deadline: Option<Instant>,
}

impl CredentialStatus {
    pub(super) fn read(credentials: &mut CredentialManager<OsKeyringStore>) -> Self {
        let vault = if !credentials.vault_exists() {
            VaultStatus::NotCreated
        } else if credentials.vault_is_unlocked() {
            VaultStatus::Unlocked {
                entry_count: credentials.vault_entry_count(),
            }
        } else {
            VaultStatus::Locked
        };
        Self {
            backend: credentials.backend(),
            remember_passwords_allowed: credentials.remember_passwords_allowed(),
            vault,
            vault_timeout_secs: credentials.vault_timeout_secs(),
            auto_lock_deadline: credentials.auto_lock_deadline(),
        }
    }

    fn active_vault_is_locked(&self) -> bool {
        self.backend == SecretBackend::MasterVault && self.vault == VaultStatus::Locked
    }
}

/// Background Argon2id vault operation kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum VaultOpKind {
    Create,
    UnlockForSettings,
    UnlockForModal,
    ChangeMasterPassword,
    /// Not a key derivation: passwords move to the other store.
    MovePasswords,
}

/// Output delivered from a background Argon2id worker thread.
pub(super) enum VaultOpResult {
    Created(Result<PreparedVaultInit, ConfigError>),
    Unlocked(Result<UnlockedVaultData, ConfigError>),
    PasswordChanged(Result<PreparedPasswordChange, ConfigError>),
}

/// Pending action paused while the Master Password vault is locked.
pub(super) enum PendingVaultAction {
    Connect(PendingConnect),
    Save(PasswordToSave),
}

/// Password of a server for the active password store.
pub(super) struct PasswordToSave {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) username: Option<String>,
    pub(super) password: Zeroizing<String>,
    pub(super) legacy_key_to_migrate: Option<String>,
    pub(super) target_display: String,
    /// Whether to tell the user that it was saved.
    pub(super) announce: bool,
}

impl ViewerApp {
    /// Like [`Self::store_job`] for the password store.
    pub(super) fn password_job<R: Send + 'static>(
        &self,
        job: impl FnOnce(&mut CredentialManager<OsKeyringStore>, &AppStore) -> R + Send + 'static,
        done: impl FnOnce(&mut Self, R) + Send + 'static,
    ) {
        let proxy = self.proxy.clone();
        self.password_worker.run(move |passwords| {
            let result = job(&mut passwords.credentials, &passwords.store);
            let status = CredentialStatus::read(&mut passwords.credentials);
            send_apply(&proxy, move |app| {
                app.credential_status = status;
                done(app, result);
            });
        });
    }

    pub(super) fn enqueue_vault_unlock_action(&mut self, action: PendingVaultAction) {
        if self.vault_unlock_dialog.is_some() {
            self.pending_vault_queue.push_back(action);
            return;
        }
        self.open_vault_unlock_for(action);
    }

    fn open_vault_unlock_for(&mut self, action: PendingVaultAction) {
        let purpose = match &action {
            PendingVaultAction::Connect(PendingConnect { opts, .. }) => {
                VaultUnlockPurpose::Connect {
                    target: opts.target.clone(),
                }
            }
            PendingVaultAction::Save(save) => VaultUnlockPurpose::Save {
                target: save.target_display.clone(),
            },
        };
        self.pending_vault_action = Some(action);
        self.vault_unlock_dialog = Some(VaultUnlockDialogState {
            purpose,
            master_password: Zeroizing::new(String::new()),
            show_password: false,
            error: None,
            busy: false,
        });
        self.request_redraw_all();
    }

    pub(super) fn drain_next_vault_unlock_action(&mut self) {
        while self.vault_unlock_dialog.is_none()
            && let Some(next) = self.pending_vault_queue.pop_front()
        {
            if self.credential_status.active_vault_is_locked() {
                self.open_vault_unlock_for(next);
                return;
            }
            self.execute_pending_vault_action(next);
        }
    }

    /// Continues requests that waited for the vault once nothing is left to unlock, for example
    /// after it was unlocked, wiped or replaced by the keyring in Settings.
    fn resume_after_vault_change(&mut self) {
        if self.vault_unlock_dialog.is_none() || self.credential_status.active_vault_is_locked() {
            return;
        }
        self.vault_unlock_dialog = None;
        if let Some(action) = self.pending_vault_action.take() {
            self.execute_pending_vault_action(action);
        }
        self.drain_next_vault_unlock_action();
    }

    /// Makes the result of a running unlock started from the modal irrelevant.
    pub(super) fn abandon_modal_unlock(&mut self) {
        if self.vault_op_in_flight == Some(VaultOpKind::UnlockForModal) {
            self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
            self.vault_op_in_flight = None;
        }
    }

    fn execute_pending_vault_action(&mut self, action: PendingVaultAction) {
        match action {
            PendingVaultAction::Connect(PendingConnect {
                opts,
                replace_session_id,
                is_redirect,
            }) => {
                self.start_connect(opts, replace_session_id, is_redirect);
            }
            PendingVaultAction::Save(save) => self.save_password(save),
        }
    }

    /// Saves a password in the background; asks to unlock the vault if that is needed.
    pub(super) fn save_password(&self, save: PasswordToSave) {
        self.password_job(
            move |credentials, store| {
                let result = credentials.save_after_connect(
                    &save.host,
                    save.port,
                    save.username.as_deref(),
                    save.password.as_str(),
                    save.legacy_key_to_migrate.as_deref(),
                    store,
                );
                (save, result)
            },
            |app, (save, result)| match result {
                Ok(Some(warn)) => {
                    app.info_note = Some(format!(
                        "{} ({}): {warn}",
                        t(
                            app.locale,
                            "Parola kaydedildi ancak eski kayıt silinemedi",
                            "Password saved, but removing old entry failed",
                        ),
                        save.target_display
                    ));
                }
                Ok(None) => {
                    if save.announce {
                        app.info_note = Some(format!(
                            "{}: {}",
                            t(app.locale, "Parola kaydedildi", "Password saved"),
                            save.target_display
                        ));
                    }
                }
                Err(ConfigError::VaultLocked) => {
                    app.enqueue_vault_unlock_action(PendingVaultAction::Save(PasswordToSave {
                        announce: true,
                        ..save
                    }));
                }
                Err(err) => {
                    app.last_error = Some(format!(
                        "{}: {}",
                        t(
                            app.locale,
                            "Parola kaydedilemedi",
                            "Could not save password"
                        ),
                        format_vault_error(app.locale, &err)
                    ));
                }
            },
        );
    }

    fn spawn_vault_create(&mut self, master_password: Zeroizing<String>) {
        self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
        let generation = self.vault_op_generation;
        self.vault_op_in_flight = Some(VaultOpKind::Create);
        self.vault_error = None;
        self.vault_notice = None;
        let proxy = self.proxy.clone();
        self.rt_handle.spawn_blocking(move || {
            let res = MasterPasswordVault::prepare_initialize(master_password.as_str());
            drop(master_password);
            let _ = proxy.send_event(UserEvent::VaultOpFinished {
                generation,
                kind: VaultOpKind::Create,
                result: VaultOpResult::Created(res),
            });
        });
        self.request_redraw_all();
    }

    pub(super) fn spawn_vault_unlock(
        &mut self,
        master_password: Zeroizing<String>,
        kind: VaultOpKind,
    ) {
        self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
        let generation = self.vault_op_generation;
        self.vault_op_in_flight = Some(kind);
        if kind == VaultOpKind::UnlockForSettings {
            self.vault_error = None;
            self.vault_notice = None;
        }
        let path = self.vault_path.clone();
        let proxy = self.proxy.clone();
        self.rt_handle.spawn_blocking(move || {
            let res = MasterPasswordVault::prepare_unlock(&path, master_password.as_str());
            drop(master_password);
            let _ = proxy.send_event(UserEvent::VaultOpFinished {
                generation,
                kind,
                result: VaultOpResult::Unlocked(res),
            });
        });
        self.request_redraw_all();
    }

    fn spawn_vault_change_password(
        &mut self,
        current: Zeroizing<String>,
        new_password: Zeroizing<String>,
    ) {
        self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
        let generation = self.vault_op_generation;
        self.vault_op_in_flight = Some(VaultOpKind::ChangeMasterPassword);
        self.vault_error = None;
        self.vault_notice = None;
        let path = self.vault_path.clone();
        let proxy = self.proxy.clone();
        self.rt_handle.spawn_blocking(move || {
            let res = MasterPasswordVault::prepare_change_master_password(
                &path,
                current.as_str(),
                new_password.as_str(),
            );
            drop(current);
            drop(new_password);
            let _ = proxy.send_event(UserEvent::VaultOpFinished {
                generation,
                kind: VaultOpKind::ChangeMasterPassword,
                result: VaultOpResult::PasswordChanged(res),
            });
        });
        self.request_redraw_all();
    }

    /// Starts a job that moves passwords or replaces the vault. Results of vault operations
    /// that are still running no longer count.
    fn begin_vault_change(&mut self, kind: Option<VaultOpKind>) -> u64 {
        self.vault_op_generation = self.vault_op_generation.wrapping_add(1);
        self.vault_op_in_flight = kind;
        self.vault_op_generation
    }

    /// Ends operation `generation` unless a newer one took its place.
    fn end_vault_op(&mut self, generation: u64) {
        if self.vault_op_generation == generation {
            self.vault_op_in_flight = None;
        }
    }

    /// Shows the outcome of a vault job and continues what waited for it.
    fn finish_vault_change(&mut self, outcome: Result<Option<String>, ConfigError>) {
        match outcome {
            Ok(Some(notice)) => self.vault_notice = Some(notice),
            Ok(None) => {}
            Err(err) => self.vault_error = Some(format_vault_error(self.locale, &err)),
        }
        self.resume_after_vault_change();
    }

    fn switch_credential_backend(&mut self, target: SecretBackend, migrate_passwords: bool) {
        let generation = self.begin_vault_change(Some(VaultOpKind::MovePasswords));
        let bookmarks = self.bookmarks.clone();
        let shown_recents = self.recents.clone();
        self.password_job(
            move |credentials, store| {
                let report = if migrate_passwords {
                    let recents = store.list_recents(ALL_RECENTS).unwrap_or(shown_recents);
                    let from = credentials.backend();
                    Some(
                        credentials
                            .migrate_known_passwords(from, target, &bookmarks, &recents, store)?,
                    )
                } else {
                    None
                };
                credentials.set_backend(target, store)?;
                Ok(report)
            },
            move |app, switched: Result<_, ConfigError>| {
                app.end_vault_op(generation);
                let locale = app.locale;
                app.finish_vault_change(switched.map(|report| {
                    let msg = match target {
                        SecretBackend::OsKeyring => t(
                            locale,
                            "Etkin depo OS Anahtarlığı olarak değiştirildi.",
                            "Switched active backend to OS Keyring.",
                        ),
                        SecretBackend::MasterVault => t(
                            locale,
                            "Etkin depo Ana Parola Kasası olarak değiştirildi.",
                            "Switched active backend to Master Password Vault.",
                        ),
                    };
                    Some(match report {
                        Some(report) => {
                            format!("{msg} {}", format_migration_report(locale, &report))
                        }
                        None => msg.to_owned(),
                    })
                }));
            },
        );
    }

    pub(super) fn apply_vault_settings_action(&mut self, action: VaultSettingsAction) {
        self.vault_error = None;
        match action {
            VaultSettingsAction::SwitchBackend {
                target,
                migrate_passwords,
            } => self.switch_credential_backend(target, migrate_passwords),
            VaultSettingsAction::MigratePasswords { from, to } => {
                let generation = self.begin_vault_change(Some(VaultOpKind::MovePasswords));
                let bookmarks = self.bookmarks.clone();
                let shown_recents = self.recents.clone();
                self.password_job(
                    move |credentials, store| {
                        let recents = store.list_recents(ALL_RECENTS).unwrap_or(shown_recents);
                        credentials.migrate_known_passwords(from, to, &bookmarks, &recents, store)
                    },
                    move |app, moved| {
                        app.end_vault_op(generation);
                        let locale = app.locale;
                        app.finish_vault_change(
                            moved.map(|report| Some(format_migration_report(locale, &report))),
                        );
                    },
                );
            }
            VaultSettingsAction::CreateVault { master_password } => {
                self.spawn_vault_create(master_password);
            }
            VaultSettingsAction::UnlockVault { master_password } => {
                self.spawn_vault_unlock(master_password, VaultOpKind::UnlockForSettings);
            }
            VaultSettingsAction::LockVault => {
                self.begin_vault_change(None);
                self.password_job(
                    |credentials, _| credentials.lock_vault(),
                    |app, ()| {
                        let notice = t(
                            app.locale,
                            "Kasa kilitlendi ve anahtar bellekten silindi.",
                            "Vault locked and key wiped from memory.",
                        );
                        app.finish_vault_change(Ok(Some(notice.to_owned())));
                    },
                );
            }
            VaultSettingsAction::ChangeMasterPassword {
                current,
                new_password,
            } => {
                self.spawn_vault_change_password(current, new_password);
            }
            VaultSettingsAction::SetTimeoutSecs(secs) => {
                self.password_job(
                    move |credentials, store| credentials.set_vault_timeout_secs(secs, store),
                    |app, changed| app.finish_vault_change(changed.map(|()| None)),
                );
            }
            VaultSettingsAction::WipeVault => {
                self.begin_vault_change(None);
                self.password_job(
                    |credentials, _| credentials.wipe_vault(),
                    |app, wiped| {
                        let notice = t(
                            app.locale,
                            "Ana Parola Kasası ve kayıtlı parolaları silindi.",
                            "Master Password Vault and its stored passwords were wiped.",
                        );
                        app.finish_vault_change(wiped.map(|()| Some(notice.to_owned())));
                    },
                );
            }
        }
        if self.vault_op_in_flight != Some(VaultOpKind::UnlockForModal)
            && let Some(ref mut dlg) = self.vault_unlock_dialog
        {
            dlg.busy = false;
        }
        self.request_redraw_all();
    }

    /// Hands the result of a key derivation to the password store. The operation stays in
    /// flight until the store has taken it over.
    pub(super) fn commit_vault_op(
        &mut self,
        generation: u64,
        kind: VaultOpKind,
        result: VaultOpResult,
    ) {
        let notice = match kind {
            VaultOpKind::Create => t(
                self.locale,
                "Ana Parola Kasası oluşturuldu ve açıldı.",
                "Master Password Vault created and unlocked.",
            ),
            VaultOpKind::ChangeMasterPassword => t(
                self.locale,
                "Ana parola güncellendi.",
                "Master password updated.",
            ),
            _ => t(self.locale, "Kasa kilidi açıldı.", "Vault unlocked."),
        };
        self.password_job(
            move |credentials, _| match result {
                VaultOpResult::Created(prepared) => credentials.commit_vault_initialize(prepared?),
                VaultOpResult::Unlocked(data) => {
                    credentials.apply_vault_unlocked(data?);
                    Ok(())
                }
                VaultOpResult::PasswordChanged(prepared) => {
                    credentials.commit_vault_password_change(prepared?)
                }
            },
            move |app, committed| {
                if generation != app.vault_op_generation {
                    return;
                }
                app.vault_op_in_flight = None;
                if kind != VaultOpKind::UnlockForModal {
                    if committed.is_ok() {
                        app.vault_error = None;
                    }
                    app.finish_vault_change(committed.map(|()| Some(notice.to_owned())));
                } else if let Err(err) = committed {
                    let msg = format_vault_error(app.locale, &err);
                    if let Some(ref mut dlg) = app.vault_unlock_dialog {
                        dlg.busy = false;
                        dlg.error = Some(msg);
                    }
                } else {
                    app.vault_unlock_dialog = None;
                    if let Some(action) = app.pending_vault_action.take() {
                        app.execute_pending_vault_action(action);
                    }
                    app.drain_next_vault_unlock_action();
                }
            },
        );
    }
}
