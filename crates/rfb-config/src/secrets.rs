//! Secure credential storage: OS Keyring (`keyring`, default) and optional Master Password
//! vault (`Argon2id` + `AES-256-GCM` with `PasswordMasterTimeout` auto-lock and wipe-all).

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngCore;
use rfb_core::branding;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ConfigError;

/// Abstract credential store for saved VNC server passwords.
pub trait SecretStore: fmt::Debug {
    /// Retrieves the saved secret for `account_key` (e.g. `"192.0.2.10:5900"`).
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
        keyring::Entry::new(&self.service_name, account_key)
            .map_err(|err| ConfigError::Secret(format!("keyring entry error: {err}")))
    }
}

impl SecretStore for OsKeyringStore {
    fn get_secret(&mut self, account_key: &str) -> Result<Option<Zeroizing<String>>, ConfigError> {
        let entry = self.entry(account_key)?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(Zeroizing::new(pw))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(ConfigError::Secret(format!("keyring read failed: {err}"))),
        }
    }

    fn set_secret(&mut self, account_key: &str, secret: &str) -> Result<(), ConfigError> {
        let entry = self.entry(account_key)?;
        entry
            .set_password(secret)
            .map_err(|err| ConfigError::Secret(format!("keyring write failed: {err}")))
    }

    fn delete_secret(&mut self, account_key: &str) -> Result<(), ConfigError> {
        let entry = self.entry(account_key)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(ConfigError::Secret(format!("keyring delete failed: {err}"))),
        }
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

/// Optional Master Password encrypted vault with `Argon2id` key derivation, `AES-256-GCM`
/// authenticated encryption, and automatic idle locking (`PasswordMasterTimeout`).
pub struct MasterPasswordVault {
    path: PathBuf,
    timeout: Option<Duration>,
    salt: Option<[u8; 16]>,
    derived_key: Option<Zeroizing<[u8; 32]>>,
    entries: BTreeMap<String, Zeroizing<String>>,
    last_activity: Option<Instant>,
}

impl fmt::Debug for MasterPasswordVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterPasswordVault")
            .field("path", &self.path)
            .field("timeout", &self.timeout)
            .field("unlocked", &self.derived_key.is_some())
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
            derived_key: None,
            entries: BTreeMap::new(),
            last_activity: None,
        }
    }

    /// Returns the filesystem path of the vault file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns `true` if the vault file already exists on disk.
    #[must_use]
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Locks the vault immediately and zeroizes the derived key and cached secrets from memory.
    pub fn lock(&mut self) {
        self.derived_key = None;
        self.entries.clear();
        self.last_activity = None;
    }

    /// Checks whether the vault is currently unlocked (respecting `PasswordMasterTimeout`).
    pub fn is_unlocked(&mut self) -> bool {
        self.enforce_timeout();
        self.derived_key.is_some()
    }

    /// Initializes a brand-new encrypted vault with `master_password` and writes it to disk.
    pub fn initialize(&mut self, master_password: &str) -> Result<(), ConfigError> {
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let key = derive_argon2id_key(master_password, &salt, 19_456, 2, 1)?;
        self.salt = Some(salt);
        self.derived_key = Some(key);
        self.entries.clear();
        self.last_activity = Some(Instant::now());
        self.persist()
    }

    /// Unlocks an existing encrypted vault using `master_password`.
    pub fn unlock(&mut self, master_password: &str) -> Result<(), ConfigError> {
        let raw = std::fs::read_to_string(&self.path)?;
        let file: VaultFileFormat = serde_json::from_str(&raw)
            .map_err(|err| ConfigError::Secret(format!("invalid vault file JSON: {err}")))?;
        if file.version != 1 {
            return Err(ConfigError::Secret(format!(
                "unsupported vault version {}",
                file.version
            )));
        }

        let salt_vec = BASE64
            .decode(&file.salt_b64)
            .map_err(|err| ConfigError::Secret(format!("invalid vault salt base64: {err}")))?;
        let salt: [u8; 16] = salt_vec
            .try_into()
            .map_err(|_| ConfigError::Secret("vault salt must be 16 bytes".to_owned()))?;

        let nonce_vec = BASE64
            .decode(&file.nonce_b64)
            .map_err(|err| ConfigError::Secret(format!("invalid vault nonce base64: {err}")))?;
        let nonce_bytes: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| ConfigError::Secret("vault nonce must be 12 bytes".to_owned()))?;

        let ciphertext = BASE64
            .decode(&file.ciphertext_b64)
            .map_err(|err| ConfigError::Secret(format!("invalid vault ciphertext: {err}")))?;

        let key = derive_argon2id_key(
            master_password,
            &salt,
            file.argon2_m_kib,
            file.argon2_t_cost,
            file.argon2_p_cost,
        )?;
        let cipher = Aes256Gcm::new_from_slice(&*key)
            .map_err(|_| ConfigError::Secret("failed to initialize AES-256-GCM".to_owned()))?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
                .map_err(|_| {
                    ConfigError::Secret(
                        "master password incorrect or vault integrity check failed".to_owned(),
                    )
                })?,
        );

        let decoded: BTreeMap<String, String> = serde_json::from_slice(&plaintext)
            .map_err(|err| ConfigError::Secret(format!("corrupt vault payload: {err}")))?;

        self.salt = Some(salt);
        self.derived_key = Some(key);
        self.entries = decoded
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect();
        self.last_activity = Some(Instant::now());
        Ok(())
    }

    /// Wipes all saved passwords from memory and removes the vault file from disk.
    pub fn wipe_all(&mut self) -> Result<(), ConfigError> {
        self.lock();
        self.salt = None;
        if self.path.exists() {
            std::fs::remove_file(&self.path)?;
        }
        Ok(())
    }

    fn enforce_timeout(&mut self) {
        if let (Some(limit), Some(last)) = (self.timeout, self.last_activity) {
            if last.elapsed() >= limit {
                tracing::info!(target: "MasterVault", "Auto-locking master password vault after timeout");
                self.lock();
            }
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

    fn persist(&self) -> Result<(), ConfigError> {
        let Some(key) = &self.derived_key else {
            return Err(ConfigError::VaultLocked);
        };
        let Some(salt) = &self.salt else {
            return Err(ConfigError::VaultLocked);
        };

        let plain_map: BTreeMap<&str, &str> = self
            .entries
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let plain_json = Zeroizing::new(
            serde_json::to_vec(&plain_map)
                .map_err(|err| ConfigError::Secret(format!("vault serialize failed: {err}")))?,
        );

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);

        let cipher = Aes256Gcm::new_from_slice(&**key)
            .map_err(|_| ConfigError::Secret("failed to initialize AES-256-GCM".to_owned()))?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plain_json.as_slice())
            .map_err(|_| ConfigError::Secret("AES-256-GCM encryption failed".to_owned()))?;

        let vault_file = VaultFileFormat {
            version: 1,
            salt_b64: BASE64.encode(salt),
            nonce_b64: BASE64.encode(nonce_bytes),
            ciphertext_b64: BASE64.encode(ciphertext),
            argon2_m_kib: 19_456,
            argon2_t_cost: 2,
            argon2_p_cost: 1,
        };

        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let encoded = serde_json::to_string_pretty(&vault_file)
            .map_err(|err| ConfigError::Secret(format!("vault JSON encode failed: {err}")))?;
        let tmp_path = self.path.with_extension("json.tmp");
        std::fs::write(&tmp_path, encoded)?;
        std::fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }
}

impl SecretStore for MasterPasswordVault {
    fn get_secret(&mut self, account_key: &str) -> Result<Option<Zeroizing<String>>, ConfigError> {
        self.touch_unlocked()?;
        Ok(self.entries.get(account_key).cloned())
    }

    fn set_secret(&mut self, account_key: &str, secret: &str) -> Result<(), ConfigError> {
        self.touch_unlocked()?;
        self.entries
            .insert(account_key.to_owned(), Zeroizing::new(secret.to_owned()));
        self.persist()
    }

    fn delete_secret(&mut self, account_key: &str) -> Result<(), ConfigError> {
        self.touch_unlocked()?;
        self.entries.remove(account_key);
        self.persist()
    }
}

fn derive_argon2id_key(
    password: &str,
    salt: &[u8; 16],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|err| ConfigError::Secret(format!("invalid Argon2id params: {err}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|err| ConfigError::Secret(format!("Argon2id KDF failed: {err}")))?;
    Ok(key)
}
