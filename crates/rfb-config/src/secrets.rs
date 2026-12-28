//! Secure credential storage: OS Keyring (`keyring`, default) and optional Master Password
//! vault (`Argon2id` + `AES-256-GCM` with `PasswordMasterTimeout` auto-lock and wipe-all).

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::Rng;
use rfb_core::branding;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::ConfigError;

/// Default Argon2id memory cost in KiB (19 MiB, matching OWASP interactive baseline).
pub const DEFAULT_ARGON2_M_KIB: u32 = 19_456;
/// Default Argon2id time cost (iterations).
pub const DEFAULT_ARGON2_T_COST: u32 = 2;
/// Default Argon2id parallelism lanes.
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Minimum accepted Argon2id memory cost in KiB (8 MiB) when unlocking a vault file.
pub const MIN_ARGON2_M_KIB: u32 = 8_192;
/// Maximum accepted Argon2id memory cost in KiB (256 MiB) to prevent memory-exhaustion `DoS`.
pub const MAX_ARGON2_M_KIB: u32 = 262_144;
/// Minimum accepted Argon2id time cost (iterations).
pub const MIN_ARGON2_T_COST: u32 = 1;
/// Maximum accepted Argon2id time cost (iterations) to prevent CPU-exhaustion `DoS`.
pub const MAX_ARGON2_T_COST: u32 = 10;
/// Minimum accepted Argon2id parallelism lanes.
pub const MIN_ARGON2_P_COST: u32 = 1;
/// Maximum accepted Argon2id parallelism lanes.
pub const MAX_ARGON2_P_COST: u32 = 8;

/// Maximum accepted vault JSON file size on disk (4 MiB).
pub const MAX_VAULT_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum accepted base64 length of the encrypted vault payload (2 MiB).
pub const MAX_VAULT_CIPHERTEXT_B64_LEN: usize = 2 * 1024 * 1024;
const UPDATE_LOCK_ATTEMPTS: u32 = 50;
const UPDATE_LOCK_RETRY: Duration = Duration::from_millis(20);
/// Recommended minimum master password length (characters) enforced by the UI.
pub const MIN_MASTER_PASSWORD_CHARS: usize = 8;

/// Validated Argon2id key derivation parameters stored in the vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Parallelism lanes.
    pub p_cost: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            m_kib: DEFAULT_ARGON2_M_KIB,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
        }
    }
}

impl Argon2Params {
    /// Validates that KDF parameters fall within documented security and `DoS` bounds.
    pub fn validate(self) -> Result<(), ConfigError> {
        if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&self.m_kib) {
            return Err(ConfigError::VaultInvalidParameters(format!(
                "Argon2id memory cost {} KiB is outside allowed range {MIN_ARGON2_M_KIB}..={MAX_ARGON2_M_KIB}",
                self.m_kib
            )));
        }
        if !(MIN_ARGON2_T_COST..=MAX_ARGON2_T_COST).contains(&self.t_cost) {
            return Err(ConfigError::VaultInvalidParameters(format!(
                "Argon2id time cost {} is outside allowed range {MIN_ARGON2_T_COST}..={MAX_ARGON2_T_COST}",
                self.t_cost
            )));
        }
        if !(MIN_ARGON2_P_COST..=MAX_ARGON2_P_COST).contains(&self.p_cost) {
            return Err(ConfigError::VaultInvalidParameters(format!(
                "Argon2id parallelism {} is outside allowed range {MIN_ARGON2_P_COST}..={MAX_ARGON2_P_COST}",
                self.p_cost
            )));
        }
        if self.m_kib < self.p_cost.saturating_mul(8) {
            return Err(ConfigError::VaultInvalidParameters(
                "Argon2id memory cost must be at least 8 * parallelism".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Abstract credential store for saved VNC server passwords.
pub trait SecretStore: fmt::Debug {
    /// Retrieves the saved secret for `account_key`.
    fn get_secret(&mut self, account_key: &str) -> Result<Option<Zeroizing<String>>, ConfigError>;

    /// Saves or overwrites the secret for `account_key`.
    fn set_secret(&mut self, account_key: &str, secret: &str) -> Result<(), ConfigError>;

    /// Deletes the secret for `account_key`.
    fn delete_secret(&mut self, account_key: &str) -> Result<(), ConfigError>;
}

/// Default credential backend powered by the native OS Keyring
/// (Windows Credential Manager, macOS Keychain, Linux Secret Service).
#[derive(Debug, Clone)]
pub struct OsKeyringStore {
    service_name: String,
}

impl Default for OsKeyringStore {
    fn default() -> Self {
        Self::new(branding::APP_NAME)
    }
}

impl OsKeyringStore {
    /// Creates an OS keyring backend scoped to `service_name`.
    #[must_use]
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
        }
    }

    fn entry(&self, account_key: &str) -> Result<keyring::Entry, ConfigError> {
        keyring::Entry::new(&self.service_name, account_key).map_err(classify_keyring_error)
    }
}

fn classify_keyring_error(err: keyring::Error) -> ConfigError {
    match err {
        keyring::Error::NoStorageAccess(inner) => {
            ConfigError::KeyringUnavailable(inner.to_string())
        }
        #[cfg(target_os = "linux")]
        keyring::Error::PlatformFailure(inner) => {
            let msg = inner.to_string();
            let lower = msg.to_ascii_lowercase();
            if lower.contains("dbus")
                || lower.contains("secret service")
                || lower.contains("org.freedesktop.secrets")
                || lower.contains("no such interface")
                || lower.contains("serviceunknown")
            {
                ConfigError::KeyringUnavailable(msg)
            } else {
                ConfigError::Secret(format!("keyring error: {msg}"))
            }
        }
        other => ConfigError::Secret(format!("keyring error: {other}")),
    }
}

impl SecretStore for OsKeyringStore {
    fn get_secret(&mut self, account_key: &str) -> Result<Option<Zeroizing<String>>, ConfigError> {
        let entry = self.entry(account_key)?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(Zeroizing::new(pw))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(classify_keyring_error(err)),
        }
    }

    fn set_secret(&mut self, account_key: &str, secret: &str) -> Result<(), ConfigError> {
        let entry = self.entry(account_key)?;
        entry.set_password(secret).map_err(classify_keyring_error)
    }

    fn delete_secret(&mut self, account_key: &str) -> Result<(), ConfigError> {
        let entry = self.entry(account_key)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(classify_keyring_error(err)),
        }
    }
}

/// Deserializer wrapper that wraps each decoded secret immediately in [`Zeroizing<String>`]
/// so partial maps are zeroized even if deserialization fails partway through.
struct ZeroizingEntryValue(Zeroizing<String>);

impl<'de> Deserialize<'de> for ZeroizingEntryValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ZeroizingVisitor;

        impl serde::de::Visitor<'_> for ZeroizingVisitor {
            type Value = ZeroizingEntryValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string secret value")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ZeroizingEntryValue(Zeroizing::new(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(ZeroizingEntryValue(Zeroizing::new(value)))
            }
        }

        deserializer.deserialize_string(ZeroizingVisitor)
    }
}

/// On-disk encrypted Master Password vault format (`Argon2id` + `AES-256-GCM`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultFileFormat {
    version: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    argon2_m_kib: u32,
    argon2_t_cost: u32,
    argon2_p_cost: u32,
}

struct ParsedVaultFile {
    salt: [u8; 16],
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
    kdf_params: Argon2Params,
    disk_sha256: [u8; 32],
}

/// Off-thread output of [`MasterPasswordVault::prepare_unlock`], ready to apply on the UI thread.
pub struct UnlockedVaultData {
    salt: [u8; 16],
    kdf_params: Argon2Params,
    derived_key: Zeroizing<[u8; 32]>,
    entries: BTreeMap<String, Zeroizing<String>>,
    disk_sha256: [u8; 32],
}

impl fmt::Debug for UnlockedVaultData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedVaultData")
            .field("kdf_params", &self.kdf_params)
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Off-thread output of [`MasterPasswordVault::prepare_initialize`].
pub struct PreparedVaultInit {
    salt: [u8; 16],
    kdf_params: Argon2Params,
    derived_key: Zeroizing<[u8; 32]>,
    encoded_bytes: Vec<u8>,
    disk_sha256: [u8; 32],
}

impl fmt::Debug for PreparedVaultInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedVaultInit")
            .field("kdf_params", &self.kdf_params)
            .finish_non_exhaustive()
    }
}

/// Off-thread output of [`MasterPasswordVault::prepare_change_master_password`].
pub struct PreparedPasswordChange {
    old_salt: [u8; 16],
    old_kdf_params: Argon2Params,
    old_key: Zeroizing<[u8; 32]>,
    new_salt: [u8; 16],
    new_kdf_params: Argon2Params,
    new_key: Zeroizing<[u8; 32]>,
    entries: BTreeMap<String, Zeroizing<String>>,
    observed_disk_sha256: [u8; 32],
}

impl fmt::Debug for PreparedPasswordChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedPasswordChange")
            .field("new_kdf_params", &self.new_kdf_params)
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

/// Optional Master Password encrypted vault with `Argon2id` key derivation, `AES-256-GCM`
/// authenticated encryption, and automatic idle locking (`PasswordMasterTimeout`).
pub struct MasterPasswordVault {
    path: PathBuf,
    timeout: Option<Duration>,
    salt: Option<[u8; 16]>,
    kdf_params: Option<Argon2Params>,
    derived_key: Option<Zeroizing<[u8; 32]>>,
    entries: BTreeMap<String, Zeroizing<String>>,
    last_activity: Option<Instant>,
    disk_sha256: Option<[u8; 32]>,
    #[cfg(test)]
    fail_next_persist: bool,
}

impl fmt::Debug for MasterPasswordVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterPasswordVault")
            .field("path", &self.path)
            .field("timeout", &self.timeout)
            .field("unlocked", &self.derived_key.is_some())
            .field("kdf_params", &self.kdf_params)
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl MasterPasswordVault {
    /// Creates a handle for the encrypted vault stored at `path`.
    ///
    /// `timeout` corresponds to `PasswordMasterTimeout` (`None` or `Duration::ZERO` disables auto-lock).
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, timeout: Option<Duration>) -> Self {
        let effective_timeout = timeout.filter(|d| !d.is_zero());
        Self {
            path: path.into(),
            timeout: effective_timeout,
            salt: None,
            kdf_params: None,
            derived_key: None,
            entries: BTreeMap::new(),
            last_activity: None,
            disk_sha256: None,
            #[cfg(test)]
            fail_next_persist: false,
        }
    }

    /// Returns the filesystem path of the vault file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the current auto-lock timeout (`None` means auto-lock is disabled).
    #[must_use]
    pub const fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    /// Updates the auto-lock timeout (`None` or `Duration::ZERO` disables auto-lock).
    pub fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.timeout = timeout.filter(|d| !d.is_zero());
        self.enforce_timeout();
    }

    /// Returns the `Instant` when the currently unlocked vault will auto-lock, if any.
    #[must_use]
    pub fn auto_lock_deadline(&self) -> Option<Instant> {
        self.derived_key.as_ref()?;
        let limit = self.timeout?;
        let last = self.last_activity?;
        last.checked_add(limit)
    }

    /// Returns `true` if the vault file already exists on disk.
    #[must_use]
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Returns the number of cached entries currently held in memory (0 while locked).
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Returns the active Argon2id parameters if unlocked.
    #[must_use]
    pub const fn kdf_params(&self) -> Option<Argon2Params> {
        self.kdf_params
    }

    /// Locks the vault immediately and zeroizes the derived key and cached secrets from memory.
    pub fn lock(&mut self) {
        self.derived_key = None;
        self.salt = None;
        self.kdf_params = None;
        self.entries.clear();
        self.last_activity = None;
        self.disk_sha256 = None;
    }

    /// Enforces the idle timeout and returns `true` if the vault was unlocked and just auto-locked.
    pub fn tick_auto_lock(&mut self) -> bool {
        let was_unlocked = self.derived_key.is_some();
        self.enforce_timeout();
        was_unlocked && self.derived_key.is_none()
    }

    /// Checks whether the vault is currently unlocked (respecting `PasswordMasterTimeout`).
    pub fn is_unlocked(&mut self) -> bool {
        self.enforce_timeout();
        self.derived_key.is_some()
    }

    /// Derives the key and encrypts an empty vault off-thread for [`Self::commit_initialize`].
    pub fn prepare_initialize(master_password: &str) -> Result<PreparedVaultInit, ConfigError> {
        if master_password.is_empty() {
            return Err(ConfigError::VaultInvalidParameters(
                "master password must not be empty".to_owned(),
            ));
        }
        let kdf_params = Argon2Params::default();
        kdf_params.validate()?;
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let derived_key = derive_argon2id_key(master_password, &salt, kdf_params)?;
        let empty: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();
        let encoded_bytes = encrypt_vault_bytes(&salt, kdf_params, &derived_key, &empty)?;
        let disk_sha256 = sha256_bytes(&encoded_bytes);
        Ok(PreparedVaultInit {
            salt,
            kdf_params,
            derived_key,
            encoded_bytes,
            disk_sha256,
        })
    }

    /// Atomically writes a brand-new vault file prepared by [`Self::prepare_initialize`].
    ///
    /// Refuses to overwrite an existing file atomically and leaves `self` unchanged on error.
    pub fn commit_initialize(&mut self, prepared: PreparedVaultInit) -> Result<(), ConfigError> {
        write_new_atomic_noclobber(&self.path, &prepared.encoded_bytes)?;
        self.salt = Some(prepared.salt);
        self.kdf_params = Some(prepared.kdf_params);
        self.derived_key = Some(prepared.derived_key);
        self.entries.clear();
        self.last_activity = Some(Instant::now());
        self.disk_sha256 = Some(prepared.disk_sha256);
        Ok(())
    }

    /// Initializes a brand-new encrypted vault with `master_password` and writes it to disk.
    ///
    /// Refuses atomically if a vault file already exists; on failure leaves neither a partial
    /// file nor an unlocked vault behind.
    pub fn initialize(&mut self, master_password: &str) -> Result<(), ConfigError> {
        let prepared = Self::prepare_initialize(master_password)?;
        self.commit_initialize(prepared)
    }

    /// Reads, validates, derives the key, and decrypts `path` off-thread for [`Self::apply_unlocked`].
    pub fn prepare_unlock(
        path: &Path,
        master_password: &str,
    ) -> Result<UnlockedVaultData, ConfigError> {
        let parsed = read_and_parse_vault_file(path)?;
        let derived_key = derive_argon2id_key(master_password, &parsed.salt, parsed.kdf_params)?;
        let entries = decrypt_vault_entries(&derived_key, &parsed.nonce, &parsed.ciphertext)?;
        Ok(UnlockedVaultData {
            salt: parsed.salt,
            kdf_params: parsed.kdf_params,
            derived_key,
            entries,
            disk_sha256: parsed.disk_sha256,
        })
    }

    /// Installs vault data decrypted by [`Self::prepare_unlock`].
    pub fn apply_unlocked(&mut self, data: UnlockedVaultData) {
        self.salt = Some(data.salt);
        self.kdf_params = Some(data.kdf_params);
        self.derived_key = Some(data.derived_key);
        self.entries = data.entries;
        self.last_activity = Some(Instant::now());
        self.disk_sha256 = Some(data.disk_sha256);
    }

    /// Unlocks an existing encrypted vault using `master_password`.
    pub fn unlock(&mut self, master_password: &str) -> Result<(), ConfigError> {
        let data = Self::prepare_unlock(&self.path, master_password)?;
        self.apply_unlocked(data);
        Ok(())
    }

    /// Verifies `current_password` against `path` and derives a new key with a fresh salt and
    /// current default `Argon2id` parameters off-thread for [`Self::commit_change_master_password`].
    pub fn prepare_change_master_password(
        path: &Path,
        current_password: &str,
        new_password: &str,
    ) -> Result<PreparedPasswordChange, ConfigError> {
        if new_password.is_empty() {
            return Err(ConfigError::VaultInvalidParameters(
                "new master password must not be empty".to_owned(),
            ));
        }
        let unlocked = Self::prepare_unlock(path, current_password)?;
        let new_kdf_params = Argon2Params::default();
        new_kdf_params.validate()?;
        let mut new_salt = [0u8; 16];
        rand::rng().fill_bytes(&mut new_salt);
        let new_key = derive_argon2id_key(new_password, &new_salt, new_kdf_params)?;
        Ok(PreparedPasswordChange {
            old_salt: unlocked.salt,
            old_kdf_params: unlocked.kdf_params,
            old_key: unlocked.derived_key,
            new_salt,
            new_kdf_params,
            new_key,
            entries: unlocked.entries,
            observed_disk_sha256: unlocked.disk_sha256,
        })
    }

    /// Atomically re-encrypts the vault with the new master key prepared by
    /// [`Self::prepare_change_master_password`]. Leaves the old file intact on failure.
    pub fn commit_change_master_password(
        &mut self,
        mut prepared: PreparedPasswordChange,
    ) -> Result<(), ConfigError> {
        // If another process updated the vault while the KDF was running, reload its latest
        // entries with the verified old key so concurrent changes are not overwritten.
        let _update_lock = lock_for_update(&self.path)?;
        let latest = match read_and_parse_vault_file(&self.path) {
            Ok(parsed) => parsed,
            Err(ConfigError::VaultNotFound) => {
                self.lock();
                return Err(ConfigError::VaultExternallyChanged);
            }
            Err(err) => return Err(err),
        };
        if latest.disk_sha256 != prepared.observed_disk_sha256 {
            if latest.salt != prepared.old_salt || latest.kdf_params != prepared.old_kdf_params {
                self.lock();
                return Err(ConfigError::VaultExternallyChanged);
            }
            let Ok(latest_entries) =
                decrypt_vault_entries(&prepared.old_key, &latest.nonce, &latest.ciphertext)
            else {
                self.lock();
                return Err(ConfigError::VaultExternallyChanged);
            };
            prepared.entries = latest_entries;
        }

        let encoded = encrypt_vault_bytes(
            &prepared.new_salt,
            prepared.new_kdf_params,
            &prepared.new_key,
            &prepared.entries,
        )?;
        let new_sha256 = sha256_bytes(&encoded);
        replace_atomic(&self.path, &encoded)?;

        self.salt = Some(prepared.new_salt);
        self.kdf_params = Some(prepared.new_kdf_params);
        self.derived_key = Some(prepared.new_key);
        self.entries = prepared.entries;
        self.last_activity = Some(Instant::now());
        self.disk_sha256 = Some(new_sha256);
        Ok(())
    }

    /// Changes the master password, verifying `current_password` first and writing with a fresh
    /// salt and current default `Argon2id` parameters. Leaves the old file intact on failure.
    pub fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), ConfigError> {
        let prepared =
            Self::prepare_change_master_password(&self.path, current_password, new_password)?;
        self.commit_change_master_password(prepared)
    }

    /// Returns all account keys currently stored in the unlocked vault (reloading if another
    /// process updated the file on disk).
    pub fn list_keys(&mut self) -> Result<Vec<String>, ConfigError> {
        self.touch_unlocked()?;
        self.reload_if_changed()?;
        Ok(self.entries.keys().cloned().collect())
    }

    /// Wipes all saved passwords from memory and removes the vault file from disk.
    pub fn wipe_all(&mut self) -> Result<(), ConfigError> {
        self.lock();
        if !self.path.exists() {
            return Ok(());
        }
        let _update_lock = lock_for_update(&self.path)?;
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(ConfigError::Io(err)),
        }
    }

    fn enforce_timeout(&mut self) {
        if let (Some(limit), Some(last)) = (self.timeout, self.last_activity)
            && last.elapsed() >= limit
        {
            tracing::info!(target: "MasterVault", "Auto-locking master password vault after timeout");
            self.lock();
        }
    }

    fn touch_unlocked(&mut self) -> Result<(), ConfigError> {
        self.enforce_timeout();
        if self.derived_key.is_none() {
            return Err(ConfigError::VaultLocked);
        }
        self.last_activity = Some(Instant::now());
        Ok(())
    }

    /// Reloads the vault from disk if another process modified it since our last read/write.
    /// If the file was removed, re-keyed, or damaged externally, locks the vault and returns
    /// [`ConfigError::VaultExternallyChanged`] instead of clobbering it.
    fn reload_if_changed(&mut self) -> Result<(), ConfigError> {
        let (Some(key), Some(salt), Some(kdf_params)) =
            (&self.derived_key, &self.salt, &self.kdf_params)
        else {
            return Err(ConfigError::VaultLocked);
        };

        let (raw, hash) = match read_vault_file_bounded(&self.path) {
            Ok(pair) => pair,
            Err(ConfigError::VaultNotFound) => {
                self.lock();
                return Err(ConfigError::VaultExternallyChanged);
            }
            Err(err) => return Err(err),
        };

        if self.disk_sha256 == Some(hash) {
            return Ok(());
        }

        let Ok(parsed) = parse_vault_bytes(&raw, hash) else {
            self.lock();
            return Err(ConfigError::VaultExternallyChanged);
        };

        if parsed.salt != *salt || parsed.kdf_params != *kdf_params {
            self.lock();
            return Err(ConfigError::VaultExternallyChanged);
        }

        if let Ok(entries) = decrypt_vault_entries(key, &parsed.nonce, &parsed.ciphertext) {
            self.entries = entries;
            self.disk_sha256 = Some(hash);
            Ok(())
        } else {
            self.lock();
            Err(ConfigError::VaultExternallyChanged)
        }
    }

    fn persist(&mut self) -> Result<(), ConfigError> {
        #[cfg(test)]
        if self.fail_next_persist {
            self.fail_next_persist = false;
            return Err(ConfigError::Io(std::io::Error::other(
                "simulated persist failure",
            )));
        }
        let (Some(key), Some(salt), Some(kdf_params)) =
            (&self.derived_key, &self.salt, &self.kdf_params)
        else {
            return Err(ConfigError::VaultLocked);
        };

        let encoded = encrypt_vault_bytes(salt, *kdf_params, key, &self.entries)?;
        let hash = sha256_bytes(&encoded);
        replace_atomic(&self.path, &encoded)?;
        self.disk_sha256 = Some(hash);
        Ok(())
    }
}

impl SecretStore for MasterPasswordVault {
    fn get_secret(&mut self, account_key: &str) -> Result<Option<Zeroizing<String>>, ConfigError> {
        self.touch_unlocked()?;
        self.reload_if_changed()?;
        Ok(self.entries.get(account_key).cloned())
    }

    fn set_secret(&mut self, account_key: &str, secret: &str) -> Result<(), ConfigError> {
        self.touch_unlocked()?;
        let _update_lock = lock_for_update(&self.path)?;
        self.reload_if_changed()?;
        if self
            .entries
            .get(account_key)
            .is_some_and(|old| old.as_str() == secret)
        {
            return Ok(());
        }
        let prev = self
            .entries
            .insert(account_key.to_owned(), Zeroizing::new(secret.to_owned()));
        if let Err(err) = self.persist() {
            match prev {
                Some(old) => {
                    self.entries.insert(account_key.to_owned(), old);
                }
                None => {
                    self.entries.remove(account_key);
                }
            }
            return Err(err);
        }
        Ok(())
    }

    fn delete_secret(&mut self, account_key: &str) -> Result<(), ConfigError> {
        self.touch_unlocked()?;
        let _update_lock = lock_for_update(&self.path)?;
        self.reload_if_changed()?;
        let Some(prev) = self.entries.remove(account_key) else {
            return Ok(());
        };
        if let Err(err) = self.persist() {
            self.entries.insert(account_key.to_owned(), prev);
            return Err(err);
        }
        Ok(())
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn read_vault_file_bounded(path: &Path) -> Result<(Vec<u8>, [u8; 32]), ConfigError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(ConfigError::VaultNotFound),
        Err(err) => return Err(ConfigError::Io(err)),
    };
    if let Ok(meta) = file.metadata()
        && meta.len() > MAX_VAULT_FILE_BYTES
    {
        return Err(ConfigError::VaultInvalidParameters(format!(
            "vault file exceeds maximum size ({MAX_VAULT_FILE_BYTES} bytes)"
        )));
    }
    let mut raw = Vec::new();
    file.take(MAX_VAULT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_VAULT_FILE_BYTES {
        return Err(ConfigError::VaultInvalidParameters(format!(
            "vault file exceeds maximum size ({MAX_VAULT_FILE_BYTES} bytes)"
        )));
    }
    let hash = sha256_bytes(&raw);
    Ok((raw, hash))
}

fn parse_vault_bytes(raw: &[u8], disk_sha256: [u8; 32]) -> Result<ParsedVaultFile, ConfigError> {
    let file: VaultFileFormat = serde_json::from_slice(raw)
        .map_err(|err| ConfigError::VaultInvalidParameters(format!("invalid vault JSON: {err}")))?;
    if file.version != 1 {
        return Err(ConfigError::VaultUnsupportedVersion(file.version));
    }
    let kdf_params = Argon2Params {
        m_kib: file.argon2_m_kib,
        t_cost: file.argon2_t_cost,
        p_cost: file.argon2_p_cost,
    };
    kdf_params.validate()?;

    if file.salt_b64.len() > 32 {
        return Err(ConfigError::VaultInvalidParameters(
            "vault salt field exceeds maximum length".to_owned(),
        ));
    }
    if file.nonce_b64.len() > 24 {
        return Err(ConfigError::VaultInvalidParameters(
            "vault nonce field exceeds maximum length".to_owned(),
        ));
    }
    if file.ciphertext_b64.len() > MAX_VAULT_CIPHERTEXT_B64_LEN {
        return Err(ConfigError::VaultInvalidParameters(format!(
            "vault ciphertext exceeds maximum length ({MAX_VAULT_CIPHERTEXT_B64_LEN} bytes)"
        )));
    }

    let salt_vec = BASE64.decode(&file.salt_b64).map_err(|err| {
        ConfigError::VaultInvalidParameters(format!("invalid salt base64: {err}"))
    })?;
    let salt: [u8; 16] = salt_vec.try_into().map_err(|_| {
        ConfigError::VaultInvalidParameters("vault salt must be 16 bytes".to_owned())
    })?;

    let nonce_vec = BASE64.decode(&file.nonce_b64).map_err(|err| {
        ConfigError::VaultInvalidParameters(format!("invalid nonce base64: {err}"))
    })?;
    let nonce: [u8; 12] = nonce_vec.try_into().map_err(|_| {
        ConfigError::VaultInvalidParameters("vault nonce must be 12 bytes".to_owned())
    })?;

    let ciphertext = BASE64.decode(&file.ciphertext_b64).map_err(|err| {
        ConfigError::VaultInvalidParameters(format!("invalid ciphertext base64: {err}"))
    })?;
    if ciphertext.len() < 16 {
        return Err(ConfigError::VaultWrongPasswordOrCorrupt);
    }

    Ok(ParsedVaultFile {
        salt,
        nonce,
        ciphertext,
        kdf_params,
        disk_sha256,
    })
}

fn read_and_parse_vault_file(path: &Path) -> Result<ParsedVaultFile, ConfigError> {
    let (raw, hash) = read_vault_file_bounded(path)?;
    parse_vault_bytes(&raw, hash)
}

fn decrypt_vault_entries(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<BTreeMap<String, Zeroizing<String>>, ConfigError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| ConfigError::Secret("failed to initialize AES-256-GCM".to_owned()))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(nonce.into(), ciphertext)
            .map_err(|_| ConfigError::VaultWrongPasswordOrCorrupt)?,
    );
    let decoded: BTreeMap<String, ZeroizingEntryValue> =
        serde_json::from_slice(&plaintext).map_err(|_| ConfigError::VaultWrongPasswordOrCorrupt)?;
    Ok(decoded.into_iter().map(|(k, v)| (k, v.0)).collect())
}

fn encrypt_vault_bytes(
    salt: &[u8; 16],
    kdf_params: Argon2Params,
    key: &[u8; 32],
    entries: &BTreeMap<String, Zeroizing<String>>,
) -> Result<Vec<u8>, ConfigError> {
    kdf_params.validate()?;
    let plain_map: BTreeMap<&str, &str> = entries
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let plain_json = Zeroizing::new(
        serde_json::to_vec(&plain_map)
            .map_err(|err| ConfigError::Secret(format!("vault serialize failed: {err}")))?,
    );

    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| ConfigError::Secret("failed to initialize AES-256-GCM".to_owned()))?;
    let ciphertext = cipher
        .encrypt((&nonce_bytes).into(), plain_json.as_slice())
        .map_err(|_| ConfigError::Secret("AES-256-GCM encryption failed".to_owned()))?;

    // Never write a file that a later unlock would refuse as too large.
    let ciphertext_b64 = BASE64.encode(ciphertext);
    if ciphertext_b64.len() > MAX_VAULT_CIPHERTEXT_B64_LEN {
        return Err(ConfigError::VaultInvalidParameters(format!(
            "vault would exceed its maximum size ({MAX_VAULT_CIPHERTEXT_B64_LEN} bytes)"
        )));
    }

    let vault_file = VaultFileFormat {
        version: 1,
        salt_b64: BASE64.encode(salt),
        nonce_b64: BASE64.encode(nonce_bytes),
        ciphertext_b64,
        argon2_m_kib: kdf_params.m_kib,
        argon2_t_cost: kdf_params.t_cost,
        argon2_p_cost: kdf_params.p_cost,
    };
    serde_json::to_vec_pretty(&vault_file)
        .map_err(|err| ConfigError::Secret(format!("vault JSON encode failed: {err}")))
}

/// Serializes "reload, change, replace" between processes; released when the returned file drops.
///
/// Returns `None` where file locks are unavailable, which leaves only the change detection.
fn lock_for_update(path: &Path) -> Result<Option<File>, ConfigError> {
    let Ok(file) = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_extension("lock"))
    else {
        return Ok(None);
    };
    for _ in 0..UPDATE_LOCK_ATTEMPTS {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(TryLockError::WouldBlock) => std::thread::sleep(UPDATE_LOCK_RETRY),
            Err(TryLockError::Error(_)) => return Ok(None),
        }
    }
    Err(ConfigError::Io(std::io::Error::new(
        ErrorKind::TimedOut,
        "vault is in use by another process",
    )))
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

fn create_private_file_noclobber(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn write_temp_file_private(dir: &Path, bytes: &[u8]) -> Result<PathBuf, ConfigError> {
    std::fs::create_dir_all(dir)?;
    for _ in 0..16 {
        let mut suffix = [0u8; 8];
        rand::rng().fill_bytes(&mut suffix);
        let name = format!(".vault-{}.tmp", hex::encode(suffix));
        let tmp_path = dir.join(name);
        match create_private_file_noclobber(&tmp_path) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(ConfigError::Io(err));
                }
                return Ok(tmp_path);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
            Err(err) => return Err(ConfigError::Io(err)),
        }
    }
    Err(ConfigError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        "could not allocate unique temporary vault file",
    )))
}

fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

fn write_new_atomic_noclobber(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let dir = parent_dir(path);
    let tmp_path = write_temp_file_private(dir, bytes)?;
    match std::fs::hard_link(&tmp_path, path) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp_path);
            sync_dir_best_effort(dir);
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(ConfigError::VaultAlreadyExists)
        }
        // Filesystems without hard links report this in different ways, so fall back on any error.
        Err(_) => {
            let _ = std::fs::remove_file(&tmp_path);
            let mut file = match create_private_file_noclobber(path) {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    return Err(ConfigError::VaultAlreadyExists);
                }
                Err(e) => return Err(ConfigError::Io(e)),
            };
            if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = std::fs::remove_file(path);
                return Err(ConfigError::Io(e));
            }
            sync_dir_best_effort(dir);
            Ok(())
        }
    }
}

fn replace_atomic(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    let dir = parent_dir(path);
    let tmp_path = write_temp_file_private(dir, bytes)?;
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ConfigError::Io(err));
    }
    sync_dir_best_effort(dir);
    Ok(())
}

fn derive_argon2id_key(
    password: &str,
    salt: &[u8; 16],
    kdf_params: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    kdf_params.validate()?;
    let params = Params::new(
        kdf_params.m_kib,
        kdf_params.t_cost,
        kdf_params.p_cost,
        Some(32),
    )
    .map_err(|err| {
        ConfigError::VaultInvalidParameters(format!("invalid Argon2id params: {err}"))
    })?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|err| ConfigError::Secret(format!("Argon2id KDF failed: {err}")))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_dir(name: &str) -> PathBuf {
        let mut suffix = [0u8; 6];
        rand::rng().fill_bytes(&mut suffix);
        let dir = std::env::temp_dir().join(format!(
            "rustvnc_vault_{name}_{}_{}",
            std::process::id(),
            hex::encode(suffix)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn write_custom_v1_vault(
        path: &Path,
        password: &str,
        params: Argon2Params,
        entries: &[(&str, &str)],
    ) -> Result<(), ConfigError> {
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let key = derive_argon2id_key(password, &salt, params)?;
        let map: BTreeMap<String, Zeroizing<String>> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Zeroizing::new((*v).to_owned())))
            .collect();
        let bytes = encrypt_vault_bytes(&salt, params, &key, &map)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, bytes)?;
        Ok(())
    }

    #[test]
    fn persist_preserves_custom_argon2_params_from_existing_v1_file() -> Result<(), ConfigError> {
        let dir = temp_vault_dir("custom_params");
        let path = dir.join("vault.json");
        let custom = Argon2Params {
            m_kib: 12_288,
            t_cost: 3,
            p_cost: 2,
        };
        write_custom_v1_vault(&path, "Master#Pass1", custom, &[("k1", "secret1")])?;

        let mut vault = MasterPasswordVault::new(&path, None);
        vault.unlock("Master#Pass1")?;
        assert_eq!(vault.kdf_params(), Some(custom));
        vault.set_secret("k2", "secret2")?;
        vault.lock();

        // Must still unlock with the same password and retain custom Argon2id params on disk.
        let mut reopened = MasterPasswordVault::new(&path, None);
        reopened.unlock("Master#Pass1")?;
        assert_eq!(reopened.kdf_params(), Some(custom));
        assert_eq!(
            reopened.get_secret("k1")?.as_deref().map(String::as_str),
            Some("secret1")
        );
        assert_eq!(
            reopened.get_secret("k2")?.as_deref().map(String::as_str),
            Some("secret2")
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn unlock_distinguishes_missing_version_wrong_password_and_invalid_bounds()
    -> Result<(), ConfigError> {
        let dir = temp_vault_dir("bounds");
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("vault.json");

        let mut vault = MasterPasswordVault::new(&path, None);
        assert!(matches!(
            vault.unlock("any"),
            Err(ConfigError::VaultNotFound)
        ));

        // Unsupported version
        let bad_ver = serde_json::json!({
            "version": 99,
            "salt_b64": BASE64.encode([0u8; 16]),
            "nonce_b64": BASE64.encode([0u8; 12]),
            "ciphertext_b64": BASE64.encode([0u8; 32]),
            "argon2_m_kib": DEFAULT_ARGON2_M_KIB,
            "argon2_t_cost": DEFAULT_ARGON2_T_COST,
            "argon2_p_cost": DEFAULT_ARGON2_P_COST,
        });
        std::fs::write(&path, serde_json::to_vec(&bad_ver).unwrap_or_default())?;
        assert!(matches!(
            vault.unlock("any"),
            Err(ConfigError::VaultUnsupportedVersion(99))
        ));

        // Too weak or too expensive Argon2 parameters rejected before deriving
        for (m, t, p) in [
            (MIN_ARGON2_M_KIB - 1, 2, 1),
            (MAX_ARGON2_M_KIB + 1, 2, 1),
            (19_456, 0, 1),
            (19_456, MAX_ARGON2_T_COST + 1, 1),
            (19_456, 2, 0),
            (19_456, 2, MAX_ARGON2_P_COST + 1),
        ] {
            let bad = serde_json::json!({
                "version": 1,
                "salt_b64": BASE64.encode([1u8; 16]),
                "nonce_b64": BASE64.encode([2u8; 12]),
                "ciphertext_b64": BASE64.encode([3u8; 32]),
                "argon2_m_kib": m,
                "argon2_t_cost": t,
                "argon2_p_cost": p,
            });
            std::fs::write(&path, serde_json::to_vec(&bad).unwrap_or_default())?;
            assert!(
                matches!(
                    vault.unlock("any"),
                    Err(ConfigError::VaultInvalidParameters(_))
                ),
                "expected rejection for ({m}, {t}, {p})"
            );
        }

        // Oversized ciphertext field rejected before base64 decode
        let huge_b64 = "A".repeat(MAX_VAULT_CIPHERTEXT_B64_LEN + 8);
        let huge = serde_json::json!({
            "version": 1,
            "salt_b64": BASE64.encode([1u8; 16]),
            "nonce_b64": BASE64.encode([2u8; 12]),
            "ciphertext_b64": huge_b64,
            "argon2_m_kib": DEFAULT_ARGON2_M_KIB,
            "argon2_t_cost": DEFAULT_ARGON2_T_COST,
            "argon2_p_cost": DEFAULT_ARGON2_P_COST,
        });
        std::fs::write(&path, serde_json::to_vec(&huge).unwrap_or_default())?;
        assert!(matches!(
            vault.unlock("any"),
            Err(ConfigError::VaultInvalidParameters(_))
        ));

        // Real vault -> wrong password yields VaultWrongPasswordOrCorrupt
        let _ = std::fs::remove_file(&path);
        vault.initialize("CorrectMaster#1")?;
        vault.lock();
        assert!(matches!(
            vault.unlock("WrongMaster#2"),
            Err(ConfigError::VaultWrongPasswordOrCorrupt)
        ));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn initialize_refuses_to_overwrite_existing_vault_and_stays_locked_on_error()
    -> Result<(), ConfigError> {
        let dir = temp_vault_dir("noclobber");
        let path = dir.join("vault.json");

        let mut first = MasterPasswordVault::new(&path, None);
        first.initialize("FirstMaster#123")?;
        first.set_secret("host", "keep-me")?;
        let original_bytes = std::fs::read(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o077, 0);
        }

        let mut second = MasterPasswordVault::new(&path, None);
        let res = second.initialize("SecondMaster#456");
        assert!(matches!(res, Err(ConfigError::VaultAlreadyExists)));
        assert!(!second.is_unlocked());
        assert_eq!(std::fs::read(&path)?, original_bytes);
        for entry in std::fs::read_dir(&dir)? {
            let name = entry?.file_name();
            assert!(
                name == "vault.json" || name == "vault.lock",
                "no temporary file may remain: {}",
                name.display()
            );
        }

        // Unwritable parent (file instead of directory) fails cleanly and remains locked.
        let blocker = dir.join("not-a-dir");
        std::fs::write(&blocker, b"x")?;
        let mut third = MasterPasswordVault::new(blocker.join("vault.json"), None);
        assert!(third.initialize("ThirdMaster#789").is_err());
        assert!(!third.is_unlocked());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn persist_failure_rolls_back_in_memory_state() -> Result<(), ConfigError> {
        let dir = temp_vault_dir("rollback");
        let path = dir.join("vault.json");
        let mut vault = MasterPasswordVault::new(&path, None);
        vault.initialize("Master#Rollback1")?;
        vault.set_secret("existing", "v1")?;

        // Roll back new insert
        vault.fail_next_persist = true;
        assert!(vault.set_secret("new-key", "v2").is_err());
        assert_eq!(vault.get_secret("new-key")?, None);

        // Roll back overwrite
        vault.fail_next_persist = true;
        assert!(vault.set_secret("existing", "v-new").is_err());
        assert_eq!(
            vault.get_secret("existing")?.as_deref().map(String::as_str),
            Some("v1")
        );

        // Roll back delete
        vault.fail_next_persist = true;
        assert!(vault.delete_secret("existing").is_err());
        assert_eq!(
            vault.get_secret("existing")?.as_deref().map(String::as_str),
            Some("v1")
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn concurrent_processes_merge_updates_and_lock_on_external_rekey_or_wipe()
    -> Result<(), ConfigError> {
        let dir = temp_vault_dir("concurrent");
        let path = dir.join("vault.json");

        let mut proc_a = MasterPasswordVault::new(&path, None);
        proc_a.initialize("SharedMaster#1")?;

        let mut proc_b = MasterPasswordVault::new(&path, None);
        proc_b.unlock("SharedMaster#1")?;

        proc_a.set_secret("server-a", "pw-a")?;
        // Process B has stale in-memory state, must reload before writing server-b.
        proc_b.set_secret("server-b", "pw-b")?;

        assert_eq!(
            proc_a
                .get_secret("server-b")?
                .as_deref()
                .map(String::as_str),
            Some("pw-b")
        );
        assert_eq!(
            proc_b
                .get_secret("server-a")?
                .as_deref()
                .map(String::as_str),
            Some("pw-a")
        );

        // Process A changes the master password -> Process B must lock & refuse to overwrite.
        proc_a.change_master_password("SharedMaster#1", "RotatedMaster#2")?;
        let rotated_bytes = std::fs::read(&path)?;
        assert!(matches!(
            proc_b.set_secret("server-c", "pw-c"),
            Err(ConfigError::VaultExternallyChanged)
        ));
        assert!(!proc_b.is_unlocked());
        assert_eq!(std::fs::read(&path)?, rotated_bytes);

        // Process A wipes vault -> unlocked Process C must lock & not recreate file.
        let mut proc_c = MasterPasswordVault::new(&path, None);
        proc_c.unlock("RotatedMaster#2")?;
        proc_a.wipe_all()?;
        assert!(matches!(
            proc_c.set_secret("server-d", "pw-d"),
            Err(ConfigError::VaultExternallyChanged)
        ));
        assert!(!proc_c.is_unlocked());
        assert!(!path.exists());

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn change_master_password_verifies_old_updates_salt_and_params_and_keeps_old_on_failure()
    -> Result<(), ConfigError> {
        let dir = temp_vault_dir("changepw");
        let path = dir.join("vault.json");
        let old_params = Argon2Params {
            m_kib: 12_288,
            t_cost: 3,
            p_cost: 1,
        };
        write_custom_v1_vault(&path, "OldMaster#1", old_params, &[("host1", "pw1")])?;
        let before_bytes = std::fs::read(&path)?;
        let before_parsed = read_and_parse_vault_file(&path)?;

        let mut vault = MasterPasswordVault::new(&path, None);
        vault.unlock("OldMaster#1")?;

        // Wrong current password leaves file completely intact.
        assert!(matches!(
            vault.change_master_password("WrongOld#0", "NewMaster#2"),
            Err(ConfigError::VaultWrongPasswordOrCorrupt)
        ));
        assert_eq!(std::fs::read(&path)?, before_bytes);

        // Correct current password re-keys with fresh salt and default params.
        vault.change_master_password("OldMaster#1", "NewMaster#2")?;
        let after_parsed = read_and_parse_vault_file(&path)?;
        assert_ne!(after_parsed.salt, before_parsed.salt);
        assert_eq!(after_parsed.kdf_params, Argon2Params::default());

        vault.lock();
        assert!(matches!(
            vault.unlock("OldMaster#1"),
            Err(ConfigError::VaultWrongPasswordOrCorrupt)
        ));
        vault.unlock("NewMaster#2")?;
        assert_eq!(
            vault.get_secret("host1")?.as_deref().map(String::as_str),
            Some("pw1")
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn simultaneous_writers_never_lose_an_entry() -> Result<(), ConfigError> {
        let dir = temp_vault_dir("race");
        let path = dir.join("vault.json");
        let mut first = MasterPasswordVault::new(&path, None);
        first.initialize("RaceMaster#1")?;

        let writers: Vec<_> = (0..4)
            .map(|w| {
                let mut vault = MasterPasswordVault::new(&path, None);
                std::thread::spawn(move || -> Result<(), ConfigError> {
                    vault.unlock("RaceMaster#1")?;
                    for i in 0..5 {
                        vault.set_secret(&format!("w{w}-{i}"), "pw")?;
                    }
                    Ok(())
                })
            })
            .collect();
        for writer in writers {
            assert!(matches!(writer.join(), Ok(Ok(()))));
        }
        assert_eq!(first.list_keys()?.len(), 20);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn oversized_entry_is_refused_and_vault_still_opens() -> Result<(), ConfigError> {
        let dir = temp_vault_dir("oversized");
        let path = dir.join("vault.json");
        let mut vault = MasterPasswordVault::new(&path, None);
        vault.initialize("SizeMaster#1")?;
        vault.set_secret("ok", "pw")?;
        let huge = "x".repeat(MAX_VAULT_CIPHERTEXT_B64_LEN);
        assert!(vault.set_secret("huge", &huge).is_err());
        assert_eq!(vault.entry_count(), 1);
        vault.lock();
        vault.unlock("SizeMaster#1")?;
        assert_eq!(vault.list_keys()?, ["ok"]);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn idle_auto_lock_ticks_and_wipes_entries_from_memory() -> Result<(), ConfigError> {
        let dir = temp_vault_dir("autolock");
        let path = dir.join("vault.json");
        let mut vault = MasterPasswordVault::new(&path, Some(Duration::from_millis(25)));
        vault.initialize("Master#Timeout1")?;
        vault.set_secret("k1", "v1")?;
        assert_eq!(vault.entry_count(), 1);
        assert!(vault.auto_lock_deadline().is_some());

        std::thread::sleep(Duration::from_millis(45));
        assert!(vault.tick_auto_lock());
        assert_eq!(vault.entry_count(), 0);
        assert!(vault.auto_lock_deadline().is_none());
        assert!(matches!(
            vault.get_secret("k1"),
            Err(ConfigError::VaultLocked)
        ));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
