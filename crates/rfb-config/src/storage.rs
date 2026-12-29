//! Persistent storage: OS standard paths (`directories`), `config.toml`, and SQLite database
//! for address book bookmarks, recent connections, TOFU host fingerprints, and thumbnails.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use directories::ProjectDirs;
use rfb_core::branding;
use rusqlite::{Connection, OptionalExtension, params};
use time::OffsetDateTime;

use crate::ConfigError;

/// Standard platform directories for `rustvnc` configuration, data, and cache files.
#[derive(Debug, Clone)]
pub struct AppPaths {
    /// Directory containing `config.toml`.
    pub config_dir: PathBuf,
    /// Directory containing `rustvnc.db` (SQLite) and optional `vault.json`.
    pub data_dir: PathBuf,
    /// Directory for transient caches and thumbnails.
    pub cache_dir: PathBuf,
}

impl AppPaths {
    /// Resolves OS-standard directories (`%APPDATA%`/`%LOCALAPPDATA%` on Windows,
    /// XDG on Linux, `Library/Application Support` on macOS).
    pub fn resolve_default() -> Result<Self, ConfigError> {
        let proj = ProjectDirs::from("org", "rustvnc", branding::APP_NAME).ok_or_else(|| {
            ConfigError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "could not resolve OS project directories",
            ))
        })?;
        Ok(Self {
            config_dir: proj.config_dir().to_path_buf(),
            data_dir: proj.data_local_dir().to_path_buf(),
            cache_dir: proj.cache_dir().to_path_buf(),
        })
    }

    /// Creates isolated paths rooted under `root` (useful for tests or portable mode).
    #[must_use]
    pub fn from_root(root: &Path) -> Self {
        Self {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            cache_dir: root.join("cache"),
        }
    }

    /// Ensures all directories exist on disk.
    pub fn ensure_dirs(&self) -> Result<(), ConfigError> {
        std::fs::create_dir_all(&self.config_dir)?;
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(&self.cache_dir)?;
        Ok(())
    }

    /// Path to user `config.toml`.
    #[must_use]
    pub fn config_toml_path(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    /// Path to SQLite store (`rustvnc.db`).
    #[must_use]
    pub fn sqlite_db_path(&self) -> PathBuf {
        self.data_dir.join("rustvnc.db")
    }

    /// Path to optional Master Password encrypted vault (`vault.json`).
    #[must_use]
    pub fn vault_path(&self) -> PathBuf {
        self.data_dir.join("vault.json")
    }
}

/// Saved VNC server entry in the address book.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct BookmarkEntry {
    /// Unique identifier (`host:port` or user-chosen slug).
    pub id: String,
    /// Hostname or IP address.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Human-readable display name.
    pub friendly_name: String,
    /// Optional default username.
    pub username: Option<String>,
    /// Comma-separated tags/labels.
    pub labels: String,
    /// Encryption policy string (`AlwaysMaximum`, `PreferOn`, etc.).
    pub encryption: String,
    /// Open in view-only mode.
    pub view_only: bool,
    /// Request shared session.
    pub shared: bool,
    /// Pinned favorite flag.
    pub favorite: bool,
    /// Last connected UTC unix timestamp.
    pub last_connected_unix: Option<i64>,
    /// Preferred quality preset (`Auto`, `High`, `Medium`, `Low`).
    pub quality: String,
    /// Preferred scaling mode (`Fit`, `Actual`, `Fill`, `Custom`).
    pub scaling: String,
    /// Scope / team group name (default `"Local"`).
    pub scope: String,
}

impl BookmarkEntry {
    /// Returns canonical `host:port` target string.
    #[must_use]
    pub fn target_string(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Returns trimmed non-empty labels parsed from comma-separated `labels`.
    #[must_use]
    pub fn label_list(&self) -> Vec<String> {
        self.labels
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    }
}

/// Persisted OS window geometry and state (`GetWindowPlacement`/`SetWindowPlacement` equivalent).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowPlacement {
    /// Outer X coordinate in physical pixels.
    pub x: i32,
    /// Outer Y coordinate in physical pixels.
    pub y: i32,
    /// Inner width in logical pixels.
    pub width: u32,
    /// Inner height in logical pixels.
    pub height: u32,
    /// Whether the window was maximized.
    pub maximized: bool,
}

/// Recent connection record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentEntry {
    /// Canonical target string (`host:port`).
    pub host_port: String,
    /// Last used username, if any.
    pub username: Option<String>,
    /// Last connected UTC unix timestamp.
    pub last_connected_unix: i64,
    /// Total connection count.
    pub connect_count: i64,
}

/// Stored TOFU cryptographic host identity record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TofuIdentityRecord {
    /// Canonical `host:port`.
    pub host_port: String,
    /// Key kind (`"x509"` or `"rsa"`).
    pub kind: String,
    /// Colon-separated SHA-256 hex digest.
    pub sha256_hex: String,
    /// Human-readable 6-word digest.
    pub words: String,
    /// First observed UTC unix timestamp.
    pub first_seen_unix: i64,
    /// Most recent observed UTC unix timestamp.
    pub last_seen_unix: i64,
}

/// Stored unencrypted-connection approval for a specific host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnencryptedApprovalRecord {
    /// Canonical `host:port`.
    pub host_port: String,
    /// UTC unix timestamp when the approval was saved.
    pub approved_unix: i64,
}

/// Thread-safe SQLite store for address book, recents, TOFU host keys, and thumbnails.
#[derive(Debug)]
pub struct AppStore {
    conn: Mutex<Connection>,
}

impl AppStore {
    /// Opens or creates the SQLite database at `path` and runs idempotent schema migrations.
    pub fn open(path: &Path) -> Result<Self, ConfigError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite store (ideal for tests).
    pub fn open_in_memory() -> Result<Self, ConfigError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), ConfigError> {
        const CURRENT_SCHEMA_VERSION: i64 = 1;
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS address_book (
                id TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                friendly_name TEXT NOT NULL,
                username TEXT,
                labels TEXT NOT NULL DEFAULT '',
                encryption TEXT NOT NULL DEFAULT 'PreferOn',
                view_only INTEGER NOT NULL DEFAULT 0,
                shared INTEGER NOT NULL DEFAULT 1,
                favorite INTEGER NOT NULL DEFAULT 0,
                last_connected_unix INTEGER,
                thumbnail_png BLOB
            );
            CREATE TABLE IF NOT EXISTS recents (
                host_port TEXT PRIMARY KEY,
                username TEXT,
                last_connected_unix INTEGER NOT NULL,
                connect_count INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS tofu_identities (
                host_port TEXT NOT NULL,
                kind TEXT NOT NULL,
                sha256_hex TEXT NOT NULL,
                words TEXT NOT NULL,
                first_seen_unix INTEGER NOT NULL,
                last_seen_unix INTEGER NOT NULL,
                PRIMARY KEY (host_port, kind)
            );
            CREATE TABLE IF NOT EXISTS unencrypted_exceptions (
                host_port TEXT PRIMARY KEY,
                approved_unix INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS encrypted_hosts (
                host_port TEXT PRIMARY KEY,
                last_encrypted_unix INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS window_state (
                name TEXT PRIMARY KEY,
                x INTEGER NOT NULL,
                y INTEGER NOT NULL,
                width INTEGER NOT NULL,
                height INTEGER NOT NULL,
                maximized INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            ",
        )?;

        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version < CURRENT_SCHEMA_VERSION {
            let tx = conn.transaction()?;
            let mut existing_cols: Vec<String> = Vec::new();
            {
                let mut stmt = tx.prepare("PRAGMA table_info(address_book)")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
                for col in rows {
                    existing_cols.push(col?);
                }
            }
            for (col, ddl) in [
                (
                    "quality",
                    "ALTER TABLE address_book ADD COLUMN quality TEXT NOT NULL DEFAULT 'Auto'",
                ),
                (
                    "scaling",
                    "ALTER TABLE address_book ADD COLUMN scaling TEXT NOT NULL DEFAULT 'Fit'",
                ),
                (
                    "scope",
                    "ALTER TABLE address_book ADD COLUMN scope TEXT NOT NULL DEFAULT 'Local'",
                ),
            ] {
                if !existing_cols.iter().any(|c| c.eq_ignore_ascii_case(col)) {
                    tx.execute(ddl, [])?;
                }
            }
            tx.execute_batch(&format!("PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"))?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Inserts or updates an address book bookmark.
    pub fn upsert_bookmark(&self, entry: &BookmarkEntry) -> Result<(), ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "
            INSERT INTO address_book
                (id, host, port, friendly_name, username, labels, encryption, view_only, shared, favorite, last_connected_unix, quality, scaling, scope)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            ON CONFLICT(id) DO UPDATE SET
                host = excluded.host,
                port = excluded.port,
                friendly_name = excluded.friendly_name,
                username = excluded.username,
                labels = excluded.labels,
                encryption = excluded.encryption,
                view_only = excluded.view_only,
                shared = excluded.shared,
                favorite = excluded.favorite,
                last_connected_unix = excluded.last_connected_unix,
                quality = excluded.quality,
                scaling = excluded.scaling,
                scope = excluded.scope
            ",
            params![
                entry.id,
                entry.host,
                i64::from(entry.port),
                entry.friendly_name,
                entry.username,
                entry.labels,
                entry.encryption,
                i64::from(entry.view_only),
                i64::from(entry.shared),
                i64::from(entry.favorite),
                entry.last_connected_unix,
                entry.quality,
                entry.scaling,
                entry.scope,
            ],
        )?;
        Ok(())
    }

    /// Lists all bookmarks ordered by favorites first, then friendly name.
    pub fn list_bookmarks(&self) -> Result<Vec<BookmarkEntry>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let mut stmt = conn.prepare(
            "SELECT id, host, port, friendly_name, username, labels, encryption, view_only, shared, favorite, last_connected_unix, quality, scaling, scope
             FROM address_book
             ORDER BY favorite DESC, friendly_name ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let port_i64: i64 = row.get(2)?;
            let port = u16::try_from(port_i64).unwrap_or(branding::DEFAULT_RFB_PORT);
            Ok(BookmarkEntry {
                id: row.get(0)?,
                host: row.get(1)?,
                port,
                friendly_name: row.get(3)?,
                username: row.get(4)?,
                labels: row.get(5)?,
                encryption: row.get(6)?,
                view_only: row.get::<_, i64>(7)? != 0,
                shared: row.get::<_, i64>(8)? != 0,
                favorite: row.get::<_, i64>(9)? != 0,
                last_connected_unix: row.get(10)?,
                quality: row.get(11)?,
                scaling: row.get(12)?,
                scope: row.get(13)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Deletes an address book entry by `id`.
    pub fn delete_bookmark(&self, id: &str) -> Result<bool, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let deleted = conn.execute("DELETE FROM address_book WHERE id = ?1", params![id])?;
        Ok(deleted > 0)
    }

    /// Saves a desktop preview PNG thumbnail for bookmark `id`.
    pub fn save_thumbnail(&self, id: &str, png_bytes: &[u8]) -> Result<(), ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "UPDATE address_book SET thumbnail_png = ?2 WHERE id = ?1",
            params![id, png_bytes],
        )?;
        Ok(())
    }

    /// Loads a cached thumbnail PNG for bookmark `id`, if present.
    pub fn load_thumbnail(&self, id: &str) -> Result<Option<Vec<u8>>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let bytes = conn
            .query_row(
                "SELECT thumbnail_png FROM address_book WHERE id = ?1",
                params![id],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()?
            .flatten();
        Ok(bytes)
    }

    /// Clears all stored desktop thumbnails (used by privacy wipe).
    pub fn clear_all_thumbnails(&self) -> Result<(), ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute("UPDATE address_book SET thumbnail_png = NULL", [])?;
        Ok(())
    }

    /// Records a connection attempt in the `recents` table.
    pub fn record_recent(
        &self,
        host_port: &str,
        username: Option<&str>,
    ) -> Result<(), ConfigError> {
        let now = now_unix();
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "
            INSERT INTO recents (host_port, username, last_connected_unix, connect_count)
            VALUES (?1, ?2, ?3, 1)
            ON CONFLICT(host_port) DO UPDATE SET
                username = COALESCE(excluded.username, recents.username),
                last_connected_unix = excluded.last_connected_unix,
                connect_count = recents.connect_count + 1
            ",
            params![host_port, username, now],
        )?;
        Ok(())
    }

    /// Lists up to `limit` most recent connections.
    pub fn list_recents(&self, limit: usize) -> Result<Vec<RecentEntry>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let lim_i64 = i64::try_from(limit).unwrap_or(50);
        let mut stmt = conn.prepare(
            "SELECT host_port, username, last_connected_unix, connect_count
             FROM recents
             ORDER BY last_connected_unix DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim_i64], |row| {
            Ok(RecentEntry {
                host_port: row.get(0)?,
                username: row.get(1)?,
                last_connected_unix: row.get(2)?,
                connect_count: row.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Looks up the stored TOFU SHA-256 hex fingerprint for `(host_port, kind)`.
    pub fn get_tofu_fingerprint(
        &self,
        host_port: &str,
        kind: &str,
    ) -> Result<Option<String>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let key = host_port.to_ascii_lowercase();
        let fp = conn
            .query_row(
                "SELECT sha256_hex FROM tofu_identities WHERE host_port = ?1 AND kind = ?2",
                params![key, kind],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(fp)
    }

    /// Inserts or updates a TOFU host identity record.
    pub fn save_tofu_fingerprint(
        &self,
        host_port: &str,
        kind: &str,
        sha256_hex: &str,
        words: &str,
    ) -> Result<(), ConfigError> {
        let now = now_unix();
        let key = host_port.to_ascii_lowercase();
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "
            INSERT INTO tofu_identities (host_port, kind, sha256_hex, words, first_seen_unix, last_seen_unix)
            VALUES (?1, ?2, ?3, ?4, ?5, ?5)
            ON CONFLICT(host_port, kind) DO UPDATE SET
                sha256_hex = excluded.sha256_hex,
                words = excluded.words,
                last_seen_unix = excluded.last_seen_unix
            ",
            params![key, kind, sha256_hex, words, now],
        )?;
        Ok(())
    }

    /// Lists all stored TOFU identities.
    pub fn list_tofu_identities(&self) -> Result<Vec<TofuIdentityRecord>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let mut stmt = conn.prepare(
            "SELECT host_port, kind, sha256_hex, words, first_seen_unix, last_seen_unix
             FROM tofu_identities
             ORDER BY host_port ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TofuIdentityRecord {
                host_port: row.get(0)?,
                kind: row.get(1)?,
                sha256_hex: row.get(2)?,
                words: row.get(3)?,
                first_seen_unix: row.get(4)?,
                last_seen_unix: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Deletes a stored TOFU identity (e.g., after verifying a legitimate server key rotation).
    ///
    /// Also removes encrypted-session evidence for `host_port` when removing an `x509` identity
    /// or the host's last stored identity so the user can legitimately start over.
    pub fn delete_tofu_identity(&self, host_port: &str, kind: &str) -> Result<bool, ConfigError> {
        let key = host_port.to_ascii_lowercase();
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let deleted = conn.execute(
            "DELETE FROM tofu_identities WHERE host_port = ?1 AND kind = ?2",
            params![key, kind],
        )?;
        if deleted > 0 {
            let remaining: i64 = conn.query_row(
                "SELECT COUNT(*) FROM tofu_identities WHERE host_port = ?1",
                params![key],
                |row| row.get(0),
            )?;
            if remaining == 0 || kind.eq_ignore_ascii_case("x509") {
                conn.execute(
                    "DELETE FROM encrypted_hosts WHERE host_port = ?1",
                    params![key],
                )?;
            }
        }
        Ok(deleted > 0)
    }

    /// Returns whether `host_port` has a persisted unencrypted-connection approval.
    pub fn is_unencrypted_allowed(&self, host_port: &str) -> Result<bool, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT approved_unix FROM unencrypted_exceptions WHERE host_port = ?1",
                params![host_port.to_ascii_lowercase()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Records a persisted unencrypted-connection approval for `host_port`.
    pub fn allow_unencrypted(&self, host_port: &str) -> Result<(), ConfigError> {
        let now = now_unix();
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "INSERT OR REPLACE INTO unencrypted_exceptions (host_port, approved_unix) VALUES (?1, ?2)",
            params![host_port.to_ascii_lowercase(), now],
        )?;
        Ok(())
    }

    /// Lists all persisted unencrypted-connection approvals ordered by `host_port`.
    pub fn list_unencrypted_approvals(
        &self,
    ) -> Result<Vec<UnencryptedApprovalRecord>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let mut stmt = conn.prepare(
            "SELECT host_port, approved_unix
             FROM unencrypted_exceptions
             ORDER BY host_port ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(UnencryptedApprovalRecord {
                host_port: row.get(0)?,
                approved_unix: row.get(1)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Deletes a persisted unencrypted-connection approval for `host_port`.
    ///
    /// If no TOFU identities remain for `host_port`, also clears encrypted-session evidence.
    pub fn delete_unencrypted_approval(&self, host_port: &str) -> Result<bool, ConfigError> {
        let key = host_port.to_ascii_lowercase();
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let deleted = conn.execute(
            "DELETE FROM unencrypted_exceptions WHERE host_port = ?1",
            params![key],
        )?;
        if deleted > 0 {
            let remaining: i64 = conn.query_row(
                "SELECT COUNT(*) FROM tofu_identities WHERE host_port = ?1",
                params![key],
                |row| row.get(0),
            )?;
            if remaining == 0 {
                conn.execute(
                    "DELETE FROM encrypted_hosts WHERE host_port = ?1",
                    params![key],
                )?;
            }
        }
        Ok(deleted > 0)
    }

    /// Records evidence that `host_port` completed an encrypted handshake.
    pub fn record_encrypted_host(&self, host_port: &str) -> Result<(), ConfigError> {
        let now = now_unix();
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "INSERT OR REPLACE INTO encrypted_hosts (host_port, last_encrypted_unix) VALUES (?1, ?2)",
            params![host_port.to_ascii_lowercase(), now],
        )?;
        Ok(())
    }

    /// Returns whether `host_port` has evidence of a previous encrypted session, either in
    /// `encrypted_hosts` or via an existing `x509` TLS certificate row in `tofu_identities`.
    pub fn has_encrypted_host(&self, host_port: &str) -> Result<bool, ConfigError> {
        let key = host_port.to_ascii_lowercase();
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM encrypted_hosts WHERE host_port = ?1
                 UNION ALL
                 SELECT 1 FROM tofu_identities WHERE host_port = ?1 AND kind = 'x509'
                 LIMIT 1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Lists all hosts with explicit encrypted-session evidence ordered by `host_port`.
    pub fn list_encrypted_hosts(&self) -> Result<Vec<String>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let mut stmt =
            conn.prepare("SELECT host_port FROM encrypted_hosts ORDER BY host_port ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Removes encrypted-session evidence for `host_port`.
    pub fn delete_encrypted_host(&self, host_port: &str) -> Result<bool, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let deleted = conn.execute(
            "DELETE FROM encrypted_hosts WHERE host_port = ?1",
            params![host_port.to_ascii_lowercase()],
        )?;
        Ok(deleted > 0)
    }

    /// Persists window position/size/maximized state under `name` (e.g., `"main"`).
    pub fn save_window_placement(
        &self,
        name: &str,
        placement: WindowPlacement,
    ) -> Result<(), ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "INSERT OR REPLACE INTO window_state (name, x, y, width, height, maximized)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                name,
                i64::from(placement.x),
                i64::from(placement.y),
                i64::from(placement.width),
                i64::from(placement.height),
                i64::from(placement.maximized),
            ],
        )?;
        Ok(())
    }

    /// Loads persisted window placement for `name`, if previously saved.
    pub fn load_window_placement(
        &self,
        name: &str,
    ) -> Result<Option<WindowPlacement>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let row = conn
            .query_row(
                "SELECT x, y, width, height, maximized FROM window_state WHERE name = ?1",
                params![name],
                |r| {
                    Ok(WindowPlacement {
                        x: i32::try_from(r.get::<_, i64>(0)?).unwrap_or(100),
                        y: i32::try_from(r.get::<_, i64>(1)?).unwrap_or(100),
                        width: u32::try_from(r.get::<_, i64>(2)?).unwrap_or(1120),
                        height: u32::try_from(r.get::<_, i64>(3)?).unwrap_or(720),
                        maximized: r.get::<_, i64>(4)? != 0,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Updates `last_connected_unix` on any bookmark matching `host:port`.
    pub fn touch_bookmark_connected(&self, host: &str, port: u16) -> Result<(), ConfigError> {
        let now = now_unix();
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "UPDATE address_book SET last_connected_unix = ?3 WHERE lower(host) = lower(?1) AND port = ?2",
            params![host, i64::from(port), now],
        )?;
        Ok(())
    }

    /// Saves a thumbnail PNG for all bookmarks matching `host:port`.
    pub fn save_thumbnail_for_target(
        &self,
        host: &str,
        port: u16,
        png_bytes: &[u8],
    ) -> Result<(), ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "UPDATE address_book SET thumbnail_png = ?3 WHERE lower(host) = lower(?1) AND port = ?2",
            params![host, i64::from(port), png_bytes],
        )?;
        Ok(())
    }

    /// Lists all `(bookmark_id, thumbnail_png)` pairs currently stored.
    pub fn list_thumbnails(&self) -> Result<Vec<(String, Vec<u8>)>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let mut stmt = conn.prepare(
            "SELECT id, thumbnail_png FROM address_book WHERE thumbnail_png IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Reads a persisted application preference value by `key` (e.g., `"locale"`, `"theme"`).
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        let value = conn
            .query_row(
                "SELECT value FROM app_settings WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(value)
    }

    /// Persists an application preference `value` under `key`.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), ConfigError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ConfigError::Secret("sqlite mutex poisoned".to_owned()))?;
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }
}

fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
