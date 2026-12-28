//! Single credential-management facade over OS Keyring and the optional Master Password vault,
//! with unambiguous `(host, port, username)` account keys, safe legacy migration, and
//! verified cross-backend password transfer.

#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rfb_core::branding;
use zeroize::Zeroizing;

use crate::secrets::{
    MasterPasswordVault, OsKeyringStore, PreparedPasswordChange, PreparedVaultInit, SecretStore,
    UnlockedVaultData,
};
use crate::{AppStore, BookmarkEntry, ConfigError, ConfigRegistry, RecentEntry};

/// `app_settings` key storing the active password backend (`"keyring"` or `"vault"`).
pub const SETTING_SECRET_BACKEND: &str = "secret_backend";
/// `app_settings` key storing the user-selected vault auto-lock timeout in seconds (`"0"` = never).
pub const SETTING_VAULT_TIMEOUT_SECS: &str = "vault_timeout_secs";
/// `app_settings` key recording whether the user has ever saved a password in the OS keyring.
pub const SETTING_KEYRING_HAS_SAVED: &str = "keyring_has_saved";
/// `app_settings` key prefix recording which v2 account claimed a host's legacy `host:port` entry
/// when deletion of the legacy entry failed, so it is never offered to another account.
const LEGACY_OWNER_PREFIX: &str = "legacy_secret_owner:";
/// Owner value for a legacy entry that several accounts could claim; it is offered to none.
const LEGACY_OWNER_UNKNOWN: &str = "unknown";

/// Active password storage backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecretBackend {
    /// Native OS credential store (default).
    #[default]
    OsKeyring,
    /// Local Argon2id + AES-256-GCM Master Password vault (`vault.json`).
    MasterVault,
}

impl SecretBackend {
    /// Persisted string value for `app_settings`.
    #[must_use]
    pub const fn as_storage_str(self) -> &'static str {
        match self {
            Self::OsKeyring => "keyring",
            Self::MasterVault => "vault",
        }
    }

    /// Parses a persisted `app_settings` value (defaults to [`Self::OsKeyring`]).
    #[must_use]
    pub fn from_storage_str(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("vault") {
            Self::MasterVault
        } else {
            Self::OsKeyring
        }
    }
}

/// Normalizes a hostname or IPv6 literal the same way `parse_target` does:
/// trims whitespace, strips outer `[` / `]` brackets, and lowercases ASCII characters.
#[must_use]
pub fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.to_ascii_lowercase()
}

/// Formats a normalized canonical `host:port` (bracketing IPv6 literals, e.g. `[::1]:5900`).
#[must_use]
pub fn canonical_host_port(host: &str, port: u16) -> String {
    let h = normalize_host(host);
    if h.contains(':') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

/// Builds the single canonical, unambiguous credential account key for `(host, port, username)`.
///
/// - Host is normalized (ASCII lowercase, IPv6 brackets canonicalized).
/// - Username is preserved case-sensitively and percent-encoded so characters such as `@`, `:`,
///   `/`, and `%` never collide or cross component boundaries.
/// - `None` and empty usernames map to the password-only key `v2/<host>:<port>`, distinct from
///   any named account `v2/<host>:<port>/<encoded-username>`.
#[must_use]
pub fn account_key(host: &str, port: u16, username: Option<&str>) -> String {
    let norm = normalize_host(host);
    let safe_host = percent_encode_host(&norm);
    let hp = if norm.contains(':') {
        format!("[{safe_host}]:{port}")
    } else {
        format!("{safe_host}:{port}")
    };
    match username.filter(|u| !u.is_empty()) {
        Some(user) => format!("v2/{hp}/{}", percent_encode_component(user)),
        None => format!("v2/{hp}"),
    }
}

/// Returns candidate legacy (`host:port`) keys written by earlier versions of `RustVNC`.
///
/// Covers both bracketed (`[::1]:5900`) and unbracketed (`::1:5900`) IPv6 spellings as well as
/// original-case host spellings when the caller supplies mixed case.
#[must_use]
pub fn legacy_account_keys(host: &str, port: u16) -> Vec<String> {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let norm = unbracketed.to_ascii_lowercase();
    let mut keys = Vec::new();
    let mut push_unique = |k: String| {
        if !k.is_empty() && !keys.contains(&k) {
            keys.push(k);
        }
    };

    if norm.contains(':') {
        push_unique(format!("[{norm}]:{port}"));
        push_unique(format!("{norm}:{port}"));
        if unbracketed != norm {
            push_unique(format!("[{unbracketed}]:{port}"));
            push_unique(format!("{unbracketed}:{port}"));
        }
    } else {
        push_unique(format!("{norm}:{port}"));
        if unbracketed != norm {
            push_unique(format!("{unbracketed}:{port}"));
        }
    }
    keys
}

fn percent_encode_host(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b == b'%' || b == b'/' || b.is_ascii_control() || b.is_ascii_whitespace() {
            push_pct(&mut out, b);
        } else {
            out.push(char::from(b));
        }
    }
    out
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(char::from(b));
        } else {
            push_pct(&mut out, b);
        }
    }
    out
}

fn push_pct(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('%');
    out.push(char::from(HEX[usize::from(byte >> 4)]));
    out.push(char::from(HEX[usize::from(byte & 0x0F)]));
}

/// Parses a stored `host:port` string (such as `RecentEntry.host_port`) into `(host, port)`.
#[must_use]
pub fn parse_stored_host_port(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        if after.is_empty() {
            return Some((addr.to_owned(), default_port));
        }
        let port_str = after
            .strip_prefix("::")
            .or_else(|| after.strip_prefix(':'))?;
        let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        return Some((addr.to_owned(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once("::")
        && !host.is_empty()
        && !host.contains(':')
        && !port_str.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
        && port > 0
    {
        return Some((host.to_owned(), port));
    }
    // Legacy unbracketed IPv6 + port (e.g. `::1:5900`) or bare IPv6 (`::1`).
    if trimmed.matches(':').count() > 1 {
        if let Some((h, p)) = trimmed.rsplit_once(':')
            && let Ok(port) = p.parse::<u16>()
            && port >= 100
            && h.contains(':')
        {
            return Some((h.to_owned(), port));
        }
        return Some((trimmed.to_owned(), default_port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        let raw_port = port_str.parse::<u16>().ok()?;
        let port = if raw_port < 100 {
            branding::DEFAULT_RFB_PORT.checked_add(raw_port)?
        } else {
            raw_port
        };
        return Some((host.to_owned(), port));
    }
    Some((trimmed.to_owned(), default_port))
}

/// Result of looking up saved credentials before opening a VNC connection.
pub enum ConnectCredentialLookup {
    /// A unique saved password was found.
    Found {
        /// Stored secret.
        password: Zeroizing<String>,
        /// Username to fill in if the caller did not specify one.
        resolved_username: Option<String>,
        /// Legacy `host:port` key that supplied this password and should be migrated after
        /// a successful login (never on failure).
        legacy_key_to_migrate: Option<String>,
    },
    /// No saved password matches this target/account.
    NotFound,
    /// Multiple accounts exist for this host and no username was given; ask the user.
    Ambiguous,
    /// The active backend is the Master Password vault and it is currently locked.
    VaultLocked,
    /// Reading from the backend failed with a non-fatal error (connection may still proceed).
    ReadError(ConfigError),
}

impl fmt::Debug for ConnectCredentialLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Found {
                resolved_username,
                legacy_key_to_migrate,
                ..
            } => f
                .debug_struct("Found")
                .field("password", &"[REDACTED]")
                .field("resolved_username", resolved_username)
                .field("legacy_key_to_migrate", legacy_key_to_migrate)
                .finish(),
            Self::NotFound => f.write_str("NotFound"),
            Self::Ambiguous => f.write_str("Ambiguous"),
            Self::VaultLocked => f.write_str("VaultLocked"),
            Self::ReadError(err) => f.debug_tuple("ReadError").field(err).finish(),
        }
    }
}

/// One failure recorded during cross-backend credential migration (never contains a secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationFailure {
    /// Human-readable label of the target/account that failed.
    pub target_label: String,
    /// Short error description (never includes password material).
    pub reason: String,
}

/// Summary returned by [`CredentialManager::migrate_known_passwords`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    /// Number of passwords written, verified, and removed from the source backend.
    pub moved: usize,
    /// Number of candidate entries that had no saved password in the source backend.
    pub skipped: usize,
    /// Entries whose write, verification, or source deletion failed.
    pub failed: Vec<MigrationFailure>,
}

/// In-memory [`SecretStore`] for tests (with optional fault injection, never touching the OS).
#[cfg(test)]
#[derive(Default)]
pub struct InMemorySecretStore {
    entries: BTreeMap<String, Zeroizing<String>>,
    /// When set, all `get_secret` calls fail with this error.
    pub fail_reads: Option<fn() -> ConfigError>,
    /// When set, all `set_secret` calls fail with this error.
    pub fail_writes: Option<fn() -> ConfigError>,
    /// When set, all `delete_secret` calls fail with this error.
    pub fail_deletes: Option<fn() -> ConfigError>,
    /// Specific keys that fail on `set_secret`.
    pub fail_write_keys: BTreeSet<String>,
    /// Specific keys that fail on `delete_secret`.
    pub fail_delete_keys: BTreeSet<String>,
}

#[cfg(test)]
impl fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemorySecretStore")
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
impl InMemorySecretStore {
    /// Creates an empty in-memory secret store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the store has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns whether `key` exists in the store.
    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.entries.contains_key(key)
    }

    /// Reads an entry directly for test assertions.
    #[must_use]
    pub fn raw_get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(|s| s.as_str())
    }

    /// Inserts an entry directly for test setup.
    pub fn raw_insert(&mut self, key: impl Into<String>, secret: impl Into<String>) {
        self.entries
            .insert(key.into(), Zeroizing::new(secret.into()));
    }
}

#[cfg(test)]
impl SecretStore for InMemorySecretStore {
    fn get_secret(&mut self, account_key: &str) -> Result<Option<Zeroizing<String>>, ConfigError> {
        if let Some(f) = self.fail_reads {
            return Err(f());
        }
        Ok(self.entries.get(account_key).cloned())
    }

    fn set_secret(&mut self, account_key: &str, secret: &str) -> Result<(), ConfigError> {
        if let Some(f) = self.fail_writes {
            return Err(f());
        }
        if self.fail_write_keys.contains(account_key) {
            return Err(ConfigError::Secret("simulated write failure".to_owned()));
        }
        self.entries
            .insert(account_key.to_owned(), Zeroizing::new(secret.to_owned()));
        Ok(())
    }

    fn delete_secret(&mut self, account_key: &str) -> Result<(), ConfigError> {
        if let Some(f) = self.fail_deletes {
            return Err(f());
        }
        if self.fail_delete_keys.contains(account_key) {
            return Err(ConfigError::Secret("simulated delete failure".to_owned()));
        }
        self.entries.remove(account_key);
        Ok(())
    }
}

/// Single owner of the active password backend (OS Keyring or Master Password Vault).
///
/// All application password reads, saves, deletes, auto-lock ticks, and cross-backend migrations
/// go through this type.
#[derive(Debug)]
pub struct CredentialManager<K: SecretStore = OsKeyringStore> {
    backend: SecretBackend,
    keyring: K,
    vault: MasterPasswordVault,
    remember_passwords_allowed: bool,
    keyring_has_saved: bool,
}

impl<K: SecretStore> CredentialManager<K> {
    /// Constructs a [`CredentialManager`] from explicit components.
    #[must_use]
    pub const fn new(
        keyring: K,
        vault: MasterPasswordVault,
        backend: SecretBackend,
        remember_passwords_allowed: bool,
        keyring_has_saved: bool,
    ) -> Self {
        Self {
            backend,
            keyring,
            vault,
            remember_passwords_allowed,
            keyring_has_saved,
        }
    }

    /// Loads backend, timeout, and policy settings from `store` and `registry`.
    #[must_use]
    pub fn from_store(
        keyring: K,
        vault_path: PathBuf,
        store: &AppStore,
        registry: &ConfigRegistry,
    ) -> Self {
        let backend = store
            .get_setting(SETTING_SECRET_BACKEND)
            .ok()
            .flatten()
            .map_or(SecretBackend::OsKeyring, |s| {
                SecretBackend::from_storage_str(&s)
            });

        let registry_timeout_secs = registry
            .get_i64("PasswordMasterTimeout")
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(900);
        let timeout_secs = store
            .get_setting(SETTING_VAULT_TIMEOUT_SECS)
            .ok()
            .flatten()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(registry_timeout_secs)
            .min(86_400);
        let timeout = (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs));

        let remember_passwords_allowed = registry.get_bool("RememberPasswords").unwrap_or(true);
        let keyring_has_saved = store
            .get_setting(SETTING_KEYRING_HAS_SAVED)
            .ok()
            .flatten()
            .is_some_and(|s| s == "1" || s.eq_ignore_ascii_case("true"));

        Self {
            backend,
            keyring,
            vault: MasterPasswordVault::new(vault_path, timeout),
            remember_passwords_allowed,
            keyring_has_saved,
        }
    }

    /// Returns the active backend.
    #[must_use]
    pub const fn backend(&self) -> SecretBackend {
        self.backend
    }

    /// Switches the active backend and persists the selection to `app_settings`.
    pub fn set_backend(
        &mut self,
        backend: SecretBackend,
        store: &AppStore,
    ) -> Result<(), ConfigError> {
        store.set_setting(SETTING_SECRET_BACKEND, backend.as_storage_str())?;
        self.backend = backend;
        Ok(())
    }

    /// Returns whether saving passwords is allowed (`RememberPasswords` registry setting).
    #[must_use]
    pub const fn remember_passwords_allowed(&self) -> bool {
        self.remember_passwords_allowed
    }

    /// Returns whether the Master Password vault file exists on disk.
    #[must_use]
    pub fn vault_exists(&self) -> bool {
        self.vault.exists()
    }

    /// Returns the filesystem path of the Master Password vault file.
    #[must_use]
    pub fn vault_path(&self) -> &std::path::Path {
        self.vault.path()
    }

    /// Returns `true` if the Master Password vault is currently unlocked.
    pub fn vault_is_unlocked(&mut self) -> bool {
        self.vault.is_unlocked()
    }

    /// Returns the number of entries cached in the unlocked vault (`0` when locked).
    #[must_use]
    pub fn vault_entry_count(&self) -> usize {
        self.vault.entry_count()
    }

    /// Returns the current vault auto-lock timeout in seconds (`0` = never).
    #[must_use]
    pub fn vault_timeout_secs(&self) -> u64 {
        self.vault.timeout().map_or(0, |d| d.as_secs())
    }

    /// Updates and persists the vault auto-lock timeout in seconds (`0` = never).
    pub fn set_vault_timeout_secs(
        &mut self,
        secs: u64,
        store: &AppStore,
    ) -> Result<(), ConfigError> {
        let clamped = secs.min(86_400);
        store.set_setting(SETTING_VAULT_TIMEOUT_SECS, &clamped.to_string())?;
        let duration = (clamped > 0).then(|| Duration::from_secs(clamped));
        self.vault.set_timeout(duration);
        Ok(())
    }

    /// Returns the `Instant` when the currently unlocked vault will auto-lock, if any.
    #[must_use]
    pub fn auto_lock_deadline(&self) -> Option<Instant> {
        self.vault.auto_lock_deadline()
    }

    /// Enforces vault idle timeout; returns `true` if the vault just transitioned to locked.
    pub fn tick_auto_lock(&mut self) -> bool {
        self.vault.tick_auto_lock()
    }

    /// Locks the Master Password vault immediately and wipes secrets from memory.
    pub fn lock_vault(&mut self) {
        self.vault.lock();
    }

    /// Synchronously initializes a new Master Password vault.
    pub fn initialize_vault(&mut self, master_password: &str) -> Result<(), ConfigError> {
        self.vault.initialize(master_password)
    }

    /// Commits a vault prepared off-thread via [`MasterPasswordVault::prepare_initialize`].
    pub fn commit_vault_initialize(
        &mut self,
        prepared: PreparedVaultInit,
    ) -> Result<(), ConfigError> {
        self.vault.commit_initialize(prepared)
    }

    /// Synchronously unlocks the Master Password vault.
    pub fn unlock_vault(&mut self, master_password: &str) -> Result<(), ConfigError> {
        self.vault.unlock(master_password)
    }

    /// Installs vault data decrypted off-thread via [`MasterPasswordVault::prepare_unlock`].
    pub fn apply_vault_unlocked(&mut self, data: UnlockedVaultData) {
        self.vault.apply_unlocked(data);
    }

    /// Synchronously changes the vault master password.
    pub fn change_vault_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), ConfigError> {
        self.vault
            .change_master_password(current_password, new_password)
    }

    /// Commits a password change prepared off-thread via
    /// [`MasterPasswordVault::prepare_change_master_password`].
    pub fn commit_vault_password_change(
        &mut self,
        prepared: PreparedPasswordChange,
    ) -> Result<(), ConfigError> {
        self.vault.commit_change_master_password(prepared)
    }

    /// Wipes the Master Password vault from memory and removes its file from disk.
    pub fn wipe_vault(&mut self) -> Result<(), ConfigError> {
        self.vault.wipe_all()
    }

    /// Returns `true` if the active backend is the Master Password vault, the vault file exists,
    /// and it is currently locked.
    pub fn active_vault_is_locked(&mut self) -> bool {
        self.backend == SecretBackend::MasterVault
            && self.vault.exists()
            && !self.vault.is_unlocked()
    }

    /// Resolves saved credentials for connecting to `(host, port)` with optional `explicit_username`.
    ///
    /// Legacy entry safety rule:
    /// Earlier versions stored passwords under bare `host:port` (without a username). Because an
    /// old entry does not record which user owns it, it is ONLY offered when:
    /// 1. No v2 entry exists for the requested `(host, port, username)`.
    /// 2. No `legacy_secret_owner:<host:port>` marker assigns the legacy entry to a different v2 key.
    /// 3. Known bookmarks/recents for `(host, port)` do not contain a conflicting username (or
    ///    multiple distinct usernames when connecting without an explicit username).
    /// 4. No other known account on `(host, port)` already has a saved v2 entry in the active store.
    ///
    /// When a legacy entry is returned, `legacy_key_to_migrate` carries its key so
    /// [`Self::save_after_connect`] can write the new v2 key and remove the legacy key ONLY after
    /// authentication succeeds.
    pub fn resolve_for_connect(
        &mut self,
        host: &str,
        port: u16,
        explicit_username: Option<&str>,
        bookmarks: &[BookmarkEntry],
        recents: &[RecentEntry],
        store: &AppStore,
    ) -> ConnectCredentialLookup {
        if self.backend == SecretBackend::MasterVault {
            if !self.vault.exists() {
                return ConnectCredentialLookup::NotFound;
            }
            if !self.vault.is_unlocked() {
                return ConnectCredentialLookup::VaultLocked;
            }
        }

        let explicit_user = explicit_username.map(str::trim).filter(|u| !u.is_empty());
        let known_users = collect_known_usernames_for_host(host, port, bookmarks, recents);

        if let Some(user) = explicit_user {
            let v2_key = account_key(host, port, Some(user));
            match self.read_active_secret(&v2_key) {
                Ok(Some(pw)) => {
                    return ConnectCredentialLookup::Found {
                        password: pw,
                        resolved_username: None,
                        legacy_key_to_migrate: None,
                    };
                }
                Ok(None) => {}
                Err(ConfigError::VaultLocked) => return ConnectCredentialLookup::VaultLocked,
                Err(err) => return ConnectCredentialLookup::ReadError(err),
            }

            return self.try_legacy_lookup(host, port, Some(user), &known_users, store);
        }

        // No explicit username given: gather unambiguous candidate accounts for this host:port.
        // Candidates: password-only (`None`) + every known username from bookmarks & recents.
        let mut candidates: Vec<Option<String>> = vec![None];
        for u in &known_users {
            candidates.push(Some(u.clone()));
        }

        let mut matches: Vec<(Option<String>, Zeroizing<String>)> = Vec::new();
        for cand in &candidates {
            let k = account_key(host, port, cand.as_deref());
            match self.read_active_secret(&k) {
                Ok(Some(pw)) => matches.push((cand.clone(), pw)),
                Ok(None) => {}
                Err(ConfigError::VaultLocked) => return ConnectCredentialLookup::VaultLocked,
                Err(err) => return ConnectCredentialLookup::ReadError(err),
            }
        }

        match matches.len() {
            1 => {
                let (resolved_username, password) = matches.remove(0);
                ConnectCredentialLookup::Found {
                    password,
                    resolved_username,
                    legacy_key_to_migrate: None,
                }
            }
            n if n > 1 => ConnectCredentialLookup::Ambiguous,
            _ => {
                // Zero v2 entries matched: check legacy entry only if unambiguous.
                let inferred_user = match known_users.len() {
                    0 => None,
                    1 => Some(known_users[0].as_str()),
                    _ => return ConnectCredentialLookup::Ambiguous,
                };
                self.try_legacy_lookup(host, port, inferred_user, &known_users, store)
            }
        }
    }

    fn try_legacy_lookup(
        &mut self,
        host: &str,
        port: u16,
        target_user: Option<&str>,
        known_users: &[String],
        store: &AppStore,
    ) -> ConnectCredentialLookup {
        let hp = canonical_host_port(host, port);
        let target_v2_key = account_key(host, port, target_user);

        // Rule 2: if a previous migration recorded ownership for another account, never reuse it.
        if let Ok(Some(owner)) = store.get_setting(&format!("{LEGACY_OWNER_PREFIX}{hp}"))
            && owner != target_v2_key
        {
            return ConnectCredentialLookup::NotFound;
        }

        // Rule 3: if known bookmarks/recents record another user on this host, do not guess that
        // the unlabelled legacy entry belongs to `target_user`.
        if let Some(other) = known_users.iter().find(|u| target_user != Some(u.as_str())) {
            // Recents keep only the last user of a host. Record the conflict now, or this account
            // would look like the only one (and get the entry) after its next login.
            let owner = if known_users.len() == 1 {
                account_key(host, port, Some(other))
            } else {
                LEGACY_OWNER_UNKNOWN.to_owned()
            };
            self.record_legacy_owner(host, port, &owner, store);
            return ConnectCredentialLookup::NotFound;
        }

        // Rule 4: if another account on this host already has a v2 entry (e.g. password-only
        // when `target_user` is Some), do not hand the legacy entry to a second account.
        let mut other_accounts: Vec<Option<&str>> = Vec::new();
        if target_user.is_some() {
            other_accounts.push(None);
        }
        for u in known_users {
            if target_user != Some(u.as_str()) {
                other_accounts.push(Some(u.as_str()));
            }
        }
        for other in other_accounts {
            let other_key = account_key(host, port, other);
            match self.read_active_secret(&other_key) {
                Ok(Some(_)) => return ConnectCredentialLookup::NotFound,
                Ok(None) => {}
                Err(ConfigError::VaultLocked) => return ConnectCredentialLookup::VaultLocked,
                Err(err) => return ConnectCredentialLookup::ReadError(err),
            }
        }

        for legacy_key in legacy_account_keys(host, port) {
            match self.read_active_secret(&legacy_key) {
                Ok(Some(pw)) => {
                    return ConnectCredentialLookup::Found {
                        password: pw,
                        resolved_username: target_user.map(ToOwned::to_owned),
                        legacy_key_to_migrate: Some(legacy_key),
                    };
                }
                Ok(None) => {}
                Err(ConfigError::VaultLocked) => return ConnectCredentialLookup::VaultLocked,
                Err(err) => return ConnectCredentialLookup::ReadError(err),
            }
        }

        ConnectCredentialLookup::NotFound
    }

    /// Remembers who may use the legacy entry of `(host, port)`, if there is one and no owner yet.
    fn record_legacy_owner(&mut self, host: &str, port: u16, owner: &str, store: &AppStore) {
        let setting = format!("{LEGACY_OWNER_PREFIX}{}", canonical_host_port(host, port));
        if matches!(store.get_setting(&setting), Ok(None))
            && legacy_account_keys(host, port)
                .iter()
                .any(|key| matches!(self.read_active_secret(key), Ok(Some(_))))
        {
            let _ = store.set_setting(&setting, owner);
        }
    }

    /// Saves a password AFTER a successful login under the exact `(host, port, username)` used.
    ///
    /// If `legacy_key_to_migrate` is provided, the legacy entry is deleted ONLY after the new v2
    /// entry has been written. If deleting the legacy entry fails, ownership is persisted in
    /// `app_settings` so the leftover entry is never offered to a second account, and a short
    /// non-secret warning message is returned in `Ok(Some(...))`.
    pub fn save_after_connect(
        &mut self,
        host: &str,
        port: u16,
        username: Option<&str>,
        password: &str,
        legacy_key_to_migrate: Option<&str>,
        store: &AppStore,
    ) -> Result<Option<String>, ConfigError> {
        if !self.remember_passwords_allowed {
            return Err(ConfigError::RememberPasswordsDisabled);
        }
        let user = username.map(str::trim).filter(|u| !u.is_empty());
        let new_key = account_key(host, port, user);
        self.write_active_secret(&new_key, password, store)?;

        let mut cleanup_warning = None;
        if let Some(old_key) = legacy_key_to_migrate
            && old_key != new_key
        {
            let hp = canonical_host_port(host, port);
            let owner_setting = format!("{LEGACY_OWNER_PREFIX}{hp}");
            if let Err(err) = self.delete_active_secret(old_key) {
                cleanup_warning = Some(err.to_string());
            }
            let _ = store.set_setting(&owner_setting, &new_key);
        }
        Ok(cleanup_warning)
    }

    /// Saves a password explicitly entered for a bookmark.
    pub fn save_bookmark_password(
        &mut self,
        host: &str,
        port: u16,
        username: Option<&str>,
        password: &str,
        store: &AppStore,
    ) -> Result<(), ConfigError> {
        if !self.remember_passwords_allowed {
            return Err(ConfigError::RememberPasswordsDisabled);
        }
        let user = username.map(str::trim).filter(|u| !u.is_empty());
        let key = account_key(host, port, user);
        self.write_active_secret(&key, password, store)
    }

    /// Deletes the saved password for `bm` when deleting a bookmark with "forget password".
    ///
    /// Keeps the password intact if another bookmark in `all_bookmarks` shares the exact same
    /// `(normalized_host, port, username)`. Also removes any leftover legacy `host:port` entry
    /// when it belongs to `bm` and no other bookmark shares `(host, port)`.
    pub fn delete_for_bookmark(
        &mut self,
        bm: &BookmarkEntry,
        all_bookmarks: &[BookmarkEntry],
        store: &AppStore,
    ) -> Result<(), ConfigError> {
        let user = bm
            .username
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty());
        let target_key = account_key(&bm.host, bm.port, user);
        let shared_by_other = all_bookmarks.iter().any(|other| {
            other.id != bm.id
                && account_key(
                    &other.host,
                    other.port,
                    other
                        .username
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty()),
                ) == target_key
        });
        if !shared_by_other {
            self.forget_secret(&target_key)?;
        }

        let norm_host = normalize_host(&bm.host);
        let any_other_same_host = all_bookmarks.iter().any(|other| {
            other.id != bm.id && other.port == bm.port && normalize_host(&other.host) == norm_host
        });
        if !any_other_same_host {
            let hp = canonical_host_port(&bm.host, bm.port);
            let owner_ok = store
                .get_setting(&format!("{LEGACY_OWNER_PREFIX}{hp}"))
                .ok()
                .flatten()
                .is_none_or(|owner| owner == target_key || owner == LEGACY_OWNER_UNKNOWN);
            if owner_ok {
                for legacy_key in legacy_account_keys(&bm.host, bm.port) {
                    self.forget_secret(&legacy_key)?;
                }
            }
        }
        Ok(())
    }

    /// Moves saved passwords of known servers (address book + recents, plus all vault entries
    /// when moving out of the vault) from `from` to `to`.
    ///
    /// For every secret: writes to `to`, reads back and verifies exact equality, and ONLY then
    /// deletes from `from`. Safe to repeat after a partial failure.
    pub fn migrate_known_passwords(
        &mut self,
        from: SecretBackend,
        to: SecretBackend,
        bookmarks: &[BookmarkEntry],
        recents: &[RecentEntry],
        store: &AppStore,
    ) -> Result<MigrationReport, ConfigError> {
        if from == to {
            return Ok(MigrationReport::default());
        }
        if (from == SecretBackend::MasterVault || to == SecretBackend::MasterVault)
            && !self.vault.is_unlocked()
        {
            return Err(ConfigError::VaultLocked);
        }

        let extra_vault_keys = if from == SecretBackend::MasterVault {
            self.vault.list_keys()?
        } else {
            Vec::new()
        };
        let candidates = collect_migration_candidates(bookmarks, recents, extra_vault_keys);

        let mut report = MigrationReport::default();
        for (key, label) in candidates {
            let secret = match self.read_from(from, &key) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    report.skipped += 1;
                    continue;
                }
                Err(err) => {
                    report.failed.push(MigrationFailure {
                        target_label: label,
                        reason: format!("read failed: {err}"),
                    });
                    continue;
                }
            };

            // Moving leftovers into the active backend must not replace a newer password there.
            if to == self.backend {
                match self.read_from(to, &key) {
                    Ok(Some(current)) if current.as_str() != secret.as_str() => {
                        report.failed.push(MigrationFailure {
                            target_label: label,
                            reason: "a different password is already saved there; both kept"
                                .to_owned(),
                        });
                        continue;
                    }
                    Ok(_) => {}
                    Err(err) => {
                        report.failed.push(MigrationFailure {
                            target_label: label,
                            reason: format!("read failed: {err}"),
                        });
                        continue;
                    }
                }
            }

            if let Err(err) = self.write_to(to, &key, secret.as_str(), store) {
                report.failed.push(MigrationFailure {
                    target_label: label,
                    reason: format!("write failed: {err}"),
                });
                continue;
            }

            // Verify the destination really persisted the exact secret before deleting the source.
            match self.read_from(to, &key) {
                Ok(Some(verified)) if verified.as_str() == secret.as_str() => {}
                Ok(_) => {
                    report.failed.push(MigrationFailure {
                        target_label: label,
                        reason: "verification mismatch after write".to_owned(),
                    });
                    continue;
                }
                Err(err) => {
                    report.failed.push(MigrationFailure {
                        target_label: label,
                        reason: format!("verify failed: {err}"),
                    });
                    continue;
                }
            }

            if let Err(err) = self.delete_from(from, &key) {
                report.failed.push(MigrationFailure {
                    target_label: label,
                    reason: format!("saved to new store, but removing old entry failed: {err}"),
                });
                continue;
            }

            report.moved += 1;
        }

        Ok(report)
    }

    fn read_active_secret(&mut self, key: &str) -> Result<Option<Zeroizing<String>>, ConfigError> {
        match self.read_from(self.backend, key) {
            Err(ConfigError::KeyringUnavailable(_))
                if self.backend == SecretBackend::OsKeyring && !self.keyring_has_saved =>
            {
                // Avoid spamming a missing-keyring error on every connection on headless/minimal
                // Linux setups when the user has never saved a password.
                Ok(None)
            }
            other => other,
        }
    }

    fn write_active_secret(
        &mut self,
        key: &str,
        secret: &str,
        store: &AppStore,
    ) -> Result<(), ConfigError> {
        self.write_to(self.backend, key, secret, store)
    }

    fn delete_active_secret(&mut self, key: &str) -> Result<(), ConfigError> {
        self.delete_from(self.backend, key)
    }

    /// Deletes `key` from the active backend and any copy left in the other one, which exists
    /// when the user switched backends without moving the passwords.
    fn forget_secret(&mut self, key: &str) -> Result<(), ConfigError> {
        self.delete_active_secret(key)?;
        match self.backend {
            SecretBackend::MasterVault => match self.keyring.delete_secret(key) {
                Err(ConfigError::KeyringUnavailable(_)) => Ok(()),
                other => other,
            },
            SecretBackend::OsKeyring if self.vault.is_unlocked() => self.vault.delete_secret(key),
            SecretBackend::OsKeyring => Ok(()),
        }
    }

    fn vault_is_missing(&mut self) -> bool {
        !self.vault.is_unlocked() && !self.vault.exists()
    }

    fn read_from(
        &mut self,
        backend: SecretBackend,
        key: &str,
    ) -> Result<Option<Zeroizing<String>>, ConfigError> {
        match backend {
            SecretBackend::OsKeyring => self.keyring.get_secret(key),
            SecretBackend::MasterVault => self.vault.get_secret(key),
        }
    }

    fn write_to(
        &mut self,
        backend: SecretBackend,
        key: &str,
        secret: &str,
        store: &AppStore,
    ) -> Result<(), ConfigError> {
        match backend {
            SecretBackend::OsKeyring => {
                self.keyring.set_secret(key, secret)?;
                if !self.keyring_has_saved {
                    self.keyring_has_saved = true;
                    let _ = store.set_setting(SETTING_KEYRING_HAS_SAVED, "1");
                }
                Ok(())
            }
            // Asking to unlock a vault that does not exist would lead nowhere.
            SecretBackend::MasterVault if self.vault_is_missing() => {
                Err(ConfigError::VaultNotFound)
            }
            SecretBackend::MasterVault => self.vault.set_secret(key, secret),
        }
    }

    fn delete_from(&mut self, backend: SecretBackend, key: &str) -> Result<(), ConfigError> {
        match backend {
            SecretBackend::OsKeyring => self.keyring.delete_secret(key),
            SecretBackend::MasterVault if self.vault_is_missing() => Ok(()),
            SecretBackend::MasterVault => self.vault.delete_secret(key),
        }
    }
}

fn collect_migration_candidates(
    bookmarks: &[BookmarkEntry],
    recents: &[RecentEntry],
    extra_keys: Vec<String>,
) -> Vec<(String, String)> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut add_key = |key: String, label: String| {
        if seen_keys.insert(key.clone()) {
            candidates.push((key, label));
        }
    };

    for k in extra_keys {
        let label = k.clone();
        add_key(k, label);
    }

    let mut hosts_seen: BTreeSet<(String, u16)> = BTreeSet::new();
    for bm in bookmarks {
        let user = bm
            .username
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty());
        let hp = canonical_host_port(&bm.host, bm.port);
        let label = user.map_or_else(|| hp.clone(), |u| format!("{u}@{hp}"));
        add_key(account_key(&bm.host, bm.port, user), label);
        if hosts_seen.insert((normalize_host(&bm.host), bm.port)) {
            add_key(account_key(&bm.host, bm.port, None), hp.clone());
            for lk in legacy_account_keys(&bm.host, bm.port) {
                add_key(lk, hp.clone());
            }
        }
    }
    for rec in recents {
        if let Some((host, port)) =
            parse_stored_host_port(&rec.host_port, branding::DEFAULT_RFB_PORT)
        {
            let user = rec
                .username
                .as_deref()
                .map(str::trim)
                .filter(|u| !u.is_empty());
            let hp = canonical_host_port(&host, port);
            let label = user.map_or_else(|| hp.clone(), |u| format!("{u}@{hp}"));
            add_key(account_key(&host, port, user), label);
            if hosts_seen.insert((normalize_host(&host), port)) {
                add_key(account_key(&host, port, None), hp.clone());
                for lk in legacy_account_keys(&host, port) {
                    add_key(lk, hp.clone());
                }
            }
        }
    }
    candidates
}

fn collect_known_usernames_for_host(
    host: &str,
    port: u16,
    bookmarks: &[BookmarkEntry],
    recents: &[RecentEntry],
) -> Vec<String> {
    let norm_host = normalize_host(host);
    let mut users: Vec<String> = Vec::new();
    let mut push_unique = |u: &str| {
        let trimmed = u.trim();
        if !trimmed.is_empty() && !users.iter().any(|existing| existing == trimmed) {
            users.push(trimmed.to_owned());
        }
    };

    for bm in bookmarks {
        if bm.port == port
            && normalize_host(&bm.host) == norm_host
            && let Some(u) = bm.username.as_deref()
        {
            push_unique(u);
        }
    }
    for rec in recents {
        if let Some((rh, rp)) = parse_stored_host_port(&rec.host_port, branding::DEFAULT_RFB_PORT)
            && rp == port
            && normalize_host(&rh) == norm_host
            && let Some(u) = rec.username.as_deref()
        {
            push_unique(u);
        }
    }
    users
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_bookmark(id: &str, host: &str, port: u16, username: Option<&str>) -> BookmarkEntry {
        BookmarkEntry {
            id: id.to_owned(),
            host: host.to_owned(),
            port,
            friendly_name: id.to_owned(),
            username: username.map(ToOwned::to_owned),
            labels: String::new(),
            encryption: "PreferOn".to_owned(),
            view_only: false,
            shared: true,
            favorite: false,
            last_connected_unix: None,
            quality: "Auto".to_owned(),
            scaling: "Fit".to_owned(),
            scope: "Local".to_owned(),
        }
    }

    fn temp_vault_path(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rustvnc_cred_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("vault.json");
        (dir, path)
    }

    #[test]
    fn account_key_normalizes_host_preserves_user_case_and_avoids_collisions() {
        assert_eq!(
            account_key("::1", 5900, None),
            account_key("[::1]", 5900, None)
        );
        assert_eq!(
            account_key("Server.LOCAL", 5901, Some("alice")),
            account_key("server.local", 5901, Some("alice"))
        );
        assert_ne!(
            account_key("server.local", 5901, Some("alice")),
            account_key("server.local", 5901, Some("Alice"))
        );

        let tricky = [
            account_key("host.lan", 5900, None),
            account_key("host.lan", 5900, Some("alice@corp:1/2")),
            account_key("host.lan", 5900, Some("alice@corp:1%2F2")),
            account_key("host.lan", 5900, Some("alice:bob")),
            account_key("host.lan", 5900, Some("alice/bob")),
            account_key("host.lan", 5900, Some("alice@bob")),
        ];
        let unique: BTreeSet<&String> = tricky.iter().collect();
        assert_eq!(unique.len(), tricky.len());
    }

    #[test]
    fn legacy_entry_works_for_both_ipv6_spellings_and_never_leaks_to_second_account()
    -> Result<(), ConfigError> {
        let store = AppStore::open_in_memory()?;
        let (dir, vault_path) = temp_vault_path("legacy");
        let mut keyring = InMemorySecretStore::new();
        // Old unbracketed IPv6 key written by `prefill_keyring_password`
        keyring.raw_insert("::1:5900", "old-secret");
        let mut mgr = CredentialManager::new(
            keyring,
            MasterPasswordVault::new(&vault_path, None),
            SecretBackend::OsKeyring,
            true,
            true,
        );

        let lookup = mgr.resolve_for_connect("[::1]", 5900, Some("alice"), &[], &[], &store);
        let legacy_key = match lookup {
            ConnectCredentialLookup::Found {
                password,
                legacy_key_to_migrate,
                ..
            } => {
                assert_eq!(password.as_str(), "old-secret");
                assert_eq!(legacy_key_to_migrate.as_deref(), Some("::1:5900"));
                legacy_key_to_migrate
            }
            other => panic!("expected legacy match, got {other:?}"),
        };

        // Failed login does not touch legacy entry.
        assert!(mgr.keyring.contains_key("::1:5900"));

        // Even if legacy delete fails after successful login, a second account (`bob`) must not
        // be offered `alice`'s legacy entry.
        mgr.keyring.fail_delete_keys.insert("::1:5900".to_owned());
        let warn = mgr.save_after_connect(
            "[::1]",
            5900,
            Some("alice"),
            "old-secret",
            legacy_key.as_deref(),
            &store,
        )?;
        assert!(warn.is_some(), "failed legacy delete must be reported");
        assert!(
            mgr.keyring
                .contains_key(&account_key("::1", 5900, Some("alice")))
        );
        assert!(mgr.keyring.contains_key("::1:5900"));

        // Second account must NOT receive the leftover legacy password.
        let bob_lookup = mgr.resolve_for_connect("::1", 5900, Some("bob"), &[], &[], &store);
        assert!(matches!(bob_lookup, ConnectCredentialLookup::NotFound));

        // Now allow delete and test clean legacy migration for bracketed IPv6 key.
        mgr.keyring.fail_delete_keys.clear();
        mgr.keyring.raw_insert("[fe80::1]:5900", "v6-pw");
        let lookup2 = mgr.resolve_for_connect("fe80::1", 5900, Some("carol"), &[], &[], &store);
        let lk2 = match lookup2 {
            ConnectCredentialLookup::Found {
                password,
                legacy_key_to_migrate,
                ..
            } => {
                assert_eq!(password.as_str(), "v6-pw");
                legacy_key_to_migrate
            }
            other => panic!("expected bracketed legacy match, got {other:?}"),
        };
        let warn2 = mgr.save_after_connect(
            "fe80::1",
            5900,
            Some("carol"),
            "v6-pw",
            lk2.as_deref(),
            &store,
        )?;
        assert!(warn2.is_none());
        assert!(
            mgr.keyring
                .contains_key(&account_key("fe80::1", 5900, Some("carol")))
        );
        assert!(!mgr.keyring.contains_key("[fe80::1]:5900"));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn connect_without_username_uses_unambiguous_recent_and_asks_when_ambiguous()
    -> Result<(), ConfigError> {
        let store = AppStore::open_in_memory()?;
        let (dir, vault_path) = temp_vault_path("no_user");
        let mut keyring = InMemorySecretStore::new();
        keyring.raw_insert(account_key("box.lan", 5900, Some("alice")), "alice-pw");
        let mut mgr = CredentialManager::new(
            keyring,
            MasterPasswordVault::new(&vault_path, None),
            SecretBackend::OsKeyring,
            true,
            true,
        );
        let recents = vec![RecentEntry {
            host_port: "box.lan:5900".to_owned(),
            username: Some("alice".to_owned()),
            last_connected_unix: 100,
            connect_count: 3,
        }];

        match mgr.resolve_for_connect("box.lan", 5900, None, &[], &recents, &store) {
            ConnectCredentialLookup::Found {
                password,
                resolved_username,
                ..
            } => {
                assert_eq!(password.as_str(), "alice-pw");
                assert_eq!(resolved_username.as_deref(), Some("alice"));
            }
            other => panic!("expected unambiguous match, got {other:?}"),
        }

        // Add a second saved account on the same host -> must be Ambiguous!
        mgr.keyring
            .raw_insert(account_key("box.lan", 5900, Some("bob")), "bob-pw");
        let bookmarks = vec![
            sample_bookmark("b1", "box.lan", 5900, Some("alice")),
            sample_bookmark("b2", "box.lan", 5900, Some("bob")),
        ];
        assert!(matches!(
            mgr.resolve_for_connect("box.lan", 5900, None, &bookmarks, &recents, &store),
            ConnectCredentialLookup::Ambiguous
        ));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn delete_bookmark_forgets_only_unshared_exact_account() -> Result<(), ConfigError> {
        let store = AppStore::open_in_memory()?;
        let (dir, vault_path) = temp_vault_path("del_bm");
        let mut keyring = InMemorySecretStore::new();
        let k_alice = account_key("srv.lan", 5900, Some("alice"));
        let k_bob = account_key("srv.lan", 5900, Some("bob"));
        keyring.raw_insert(&k_alice, "alice-pw");
        keyring.raw_insert(&k_bob, "bob-pw");
        let mut mgr = CredentialManager::new(
            keyring,
            MasterPasswordVault::new(&vault_path, None),
            SecretBackend::OsKeyring,
            true,
            true,
        );

        let bm_alice_1 = sample_bookmark("a1", "srv.lan", 5900, Some("alice"));
        let bm_alice_2 = sample_bookmark("a2", "SRV.LAN", 5900, Some("alice"));
        let bm_bob = sample_bookmark("b1", "srv.lan", 5900, Some("bob"));

        // Deleting a1 while a2 still uses the same account must NOT delete alice's password.
        let all = vec![bm_alice_1.clone(), bm_alice_2.clone(), bm_bob.clone()];
        mgr.delete_for_bookmark(&bm_alice_1, &all, &store)?;
        assert!(mgr.keyring.contains_key(&k_alice));
        assert!(mgr.keyring.contains_key(&k_bob));

        // Deleting a2 (now the only bookmark for alice) deletes alice's password, leaves bob's.
        let remaining = vec![bm_alice_2.clone(), bm_bob.clone()];
        mgr.delete_for_bookmark(&bm_alice_2, &remaining, &store)?;
        assert!(!mgr.keyring.contains_key(&k_alice));
        assert!(mgr.keyring.contains_key(&k_bob));

        // Leftover legacy entry removed when the last bookmark for that host is deleted.
        mgr.keyring.raw_insert("srv.lan:5900", "legacy-bob");
        mgr.delete_for_bookmark(&bm_bob, std::slice::from_ref(&bm_bob), &store)?;
        assert!(!mgr.keyring.contains_key(&k_bob));
        assert!(!mgr.keyring.contains_key("srv.lan:5900"));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn missing_keyring_service_is_silent_only_on_read_before_first_save() -> Result<(), ConfigError>
    {
        let store = AppStore::open_in_memory()?;
        let (dir, vault_path) = temp_vault_path("no_keyring");
        let mut keyring = InMemorySecretStore::new();
        keyring.fail_reads = Some(|| ConfigError::KeyringUnavailable("no dbus".to_owned()));
        keyring.fail_writes = Some(|| ConfigError::KeyringUnavailable("no dbus".to_owned()));

        let mut mgr = CredentialManager::new(
            keyring,
            MasterPasswordVault::new(&vault_path, None),
            SecretBackend::OsKeyring,
            true,
            false,
        );

        // User never saved a password -> silent NotFound on read.
        assert!(matches!(
            mgr.resolve_for_connect("host.lan", 5900, None, &[], &[], &store),
            ConnectCredentialLookup::NotFound
        ));
        // Saving always reports the error.
        assert!(matches!(
            mgr.save_bookmark_password("host.lan", 5900, None, "pw", &store),
            Err(ConfigError::KeyringUnavailable(_))
        ));

        // Once user has saved at least once, a missing keyring IS reported on read.
        mgr.keyring_has_saved = true;
        assert!(matches!(
            mgr.resolve_for_connect("host.lan", 5900, None, &[], &[], &store),
            ConnectCredentialLookup::ReadError(ConfigError::KeyringUnavailable(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn remember_passwords_registry_setting_is_honored() -> Result<(), ConfigError> {
        let store = AppStore::open_in_memory()?;
        let (dir, vault_path) = temp_vault_path("policy");
        let mut reg = ConfigRegistry::with_standard_defaults();
        reg.set(
            "RememberPasswords",
            crate::ConfigValue::Bool(false),
            crate::ConfigPriority::UserSetting,
            "config.toml",
        )?;
        let mut mgr =
            CredentialManager::from_store(InMemorySecretStore::new(), vault_path, &store, &reg);
        assert!(!mgr.remember_passwords_allowed());
        assert!(matches!(
            mgr.save_after_connect("h.lan", 5900, None, "pw", None, &store),
            Err(ConfigError::RememberPasswordsDisabled)
        ));
        assert!(matches!(
            mgr.save_bookmark_password("h.lan", 5900, None, "pw", &store),
            Err(ConfigError::RememberPasswordsDisabled)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn legacy_entry_stays_with_its_owner_after_another_user_logged_in() -> Result<(), ConfigError> {
        let store = AppStore::open_in_memory()?;
        let (_dir, vault_path) = temp_vault_path("legacy_owner");
        let mut keyring = InMemorySecretStore::new();
        keyring.raw_insert("srv.lan:5900", "alice-old");
        let mut mgr = CredentialManager::new(
            keyring,
            MasterPasswordVault::new(&vault_path, None),
            SecretBackend::OsKeyring,
            true,
            true,
        );
        store.record_recent("srv.lan:5900", Some("alice"))?;
        let recents = store.list_recents(5)?;
        assert!(matches!(
            mgr.resolve_for_connect("srv.lan", 5900, Some("bob"), &[], &recents, &store),
            ConnectCredentialLookup::NotFound
        ));

        // Bob logs in without saving, so recents now name only bob.
        store.record_recent("srv.lan:5900", Some("bob"))?;
        let recents = store.list_recents(5)?;
        assert!(matches!(
            mgr.resolve_for_connect("srv.lan", 5900, Some("bob"), &[], &recents, &store),
            ConnectCredentialLookup::NotFound
        ));
        Ok(())
    }

    #[test]
    fn missing_vault_is_reported_and_forgetting_clears_both_backends() -> Result<(), ConfigError> {
        let store = AppStore::open_in_memory()?;
        let (dir, vault_path) = temp_vault_path("missing_vault");
        let key = account_key("srv.lan", 5900, Some("alice"));
        let mut keyring = InMemorySecretStore::new();
        keyring.raw_insert(&key, "left-behind");
        let mut mgr = CredentialManager::new(
            keyring,
            MasterPasswordVault::new(&vault_path, None),
            SecretBackend::MasterVault,
            true,
            true,
        );
        assert!(matches!(
            mgr.save_bookmark_password("srv.lan", 5900, Some("alice"), "pw", &store),
            Err(ConfigError::VaultNotFound)
        ));

        let bm = sample_bookmark("1", "srv.lan", 5900, Some("alice"));
        mgr.delete_for_bookmark(&bm, std::slice::from_ref(&bm), &store)?;
        assert!(!mgr.keyring.contains_key(&key));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn moving_leftovers_keeps_the_newer_password_of_the_active_backend() -> Result<(), ConfigError>
    {
        let store = AppStore::open_in_memory()?;
        let (dir, vault_path) = temp_vault_path("newer");
        let key = account_key("srv.lan", 5900, Some("alice"));
        let mut keyring = InMemorySecretStore::new();
        keyring.raw_insert(&key, "old-pw");
        let mut vault = MasterPasswordVault::new(&vault_path, None);
        vault.initialize("NewerMaster#1")?;
        vault.set_secret(&key, "new-pw")?;
        let mut mgr =
            CredentialManager::new(keyring, vault, SecretBackend::MasterVault, true, true);

        let report = mgr.migrate_known_passwords(
            SecretBackend::OsKeyring,
            SecretBackend::MasterVault,
            &[sample_bookmark("1", "srv.lan", 5900, Some("alice"))],
            &[],
            &store,
        )?;
        assert_eq!((report.moved, report.failed.len()), (0, 1));
        assert_eq!(
            mgr.vault.get_secret(&key)?.as_deref().map(String::as_str),
            Some("new-pw")
        );
        assert_eq!(mgr.keyring.raw_get(&key), Some("old-pw"));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn migration_verifies_before_deleting_and_is_repeatable_after_partial_failure()
    -> Result<(), ConfigError> {
        let store = AppStore::open_in_memory()?;
        let (dir, vault_path) = temp_vault_path("migrate");
        let mut keyring = InMemorySecretStore::new();
        let k1 = account_key("one.lan", 5900, Some("alice"));
        let k2 = account_key("two.lan", 5900, Some("bob"));
        keyring.raw_insert(&k1, "pw-one-secret");
        keyring.raw_insert(&k2, "pw-two-secret");
        // Simulate delete failure on k2 during first migration attempt
        keyring.fail_delete_keys.insert(k2.clone());

        let mut vault = MasterPasswordVault::new(&vault_path, None);
        vault.initialize("MigrateMaster#1")?;

        let mut mgr = CredentialManager::new(keyring, vault, SecretBackend::OsKeyring, true, true);
        let bookmarks = vec![
            sample_bookmark("1", "one.lan", 5900, Some("alice")),
            sample_bookmark("2", "two.lan", 5900, Some("bob")),
        ];

        let report1 = mgr.migrate_known_passwords(
            SecretBackend::OsKeyring,
            SecretBackend::MasterVault,
            &bookmarks,
            &[],
            &store,
        )?;
        assert_eq!(report1.moved, 1);
        assert_eq!(report1.failed.len(), 1);
        assert!(!report1.failed[0].reason.contains("pw-two-secret"));
        assert!(!mgr.keyring.contains_key(&k1));
        assert!(mgr.keyring.contains_key(&k2));
        assert_eq!(
            mgr.vault.get_secret(&k1)?.as_deref().map(String::as_str),
            Some("pw-one-secret")
        );
        assert_eq!(
            mgr.vault.get_secret(&k2)?.as_deref().map(String::as_str),
            Some("pw-two-secret")
        );

        // Retry after fixing the transient delete failure completes cleanly.
        mgr.keyring.fail_delete_keys.clear();
        let report2 = mgr.migrate_known_passwords(
            SecretBackend::OsKeyring,
            SecretBackend::MasterVault,
            &bookmarks,
            &[],
            &store,
        )?;
        assert_eq!(report2.moved, 1);
        assert_eq!(report2.failed, []);
        assert!(!mgr.keyring.contains_key(&k2));

        // Now migrate back from MasterVault -> OsKeyring.
        let report3 = mgr.migrate_known_passwords(
            SecretBackend::MasterVault,
            SecretBackend::OsKeyring,
            &bookmarks,
            &[],
            &store,
        )?;
        assert_eq!(report3.moved, 2);
        assert_eq!(report3.failed, []);
        assert_eq!(mgr.keyring.raw_get(&k1), Some("pw-one-secret"));
        assert_eq!(mgr.keyring.raw_get(&k2), Some("pw-two-secret"));
        assert_eq!(mgr.vault.get_secret(&k1)?, None);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
