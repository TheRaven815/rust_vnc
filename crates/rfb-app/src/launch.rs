//! What a connection is opened with, and where these options come from.

use std::fmt;

use rfb_client::{default_pseudo_encodings, system_video_decoder};
use rfb_config::{BookmarkEntry, VncConnectionFile, canonical_host_port};
use rfb_core::{Encoding, EncodingId, PseudoEncoding, branding};
use rfb_crypto::EncryptionLevel;
use rfb_decode::{OpenVideoDecoder, QualityMode, QualityProfile, QualityTier};
use rfb_ipc::ParsedVncUri;
use zeroize::Zeroizing;

use crate::i18n::{Locale, t};
use crate::session_state::{ScalingMode, SessionTab};

/// Selectable RFB encoding preference presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodingPreset {
    /// Automatic modern order (`Tight/JPEG`, `ZRLE`, `CopyRect`, `Hextile`, `Zlib`, `TRLE`, `Raw`).
    Auto,
    /// Prefer `Tight (7)` + pure-Rust `JPEG`.
    Tight,
    /// Prefer `ZRLE (16)` tiled zlib compression.
    Zrle,
    /// Prefer `Zlib (6)` persistent stream compression.
    Zlib,
    /// Prefer `TRLE (15)` tiled RLE.
    Trle,
    /// Prefer `Hextile (5)` with `CopyRect` + `Raw` fallback.
    Hextile,
    /// Prefer `RRE (2)` with `CopyRect` + `Raw` fallback.
    Rre,
    /// Prefer `CopyRect (1)` + `Raw (0)`.
    CopyRect,
    /// Uncompressed `Raw (0)` only.
    Raw,
}

impl EncodingPreset {
    /// Localized human-readable label shown in dropdowns.
    #[must_use]
    pub const fn label(self, locale: Locale) -> &'static str {
        match self {
            Self::Auto => t(locale, "Otomatik", "Automatic"),
            Self::Tight => t(locale, "Tight (JPEG)", "Tight (JPEG)"),
            Self::Zrle => t(locale, "ZRLE", "ZRLE"),
            Self::Zlib => t(locale, "Zlib", "Zlib"),
            Self::Trle => t(locale, "TRLE", "TRLE"),
            Self::Hextile => t(locale, "Hextile", "Hextile"),
            Self::Rre => t(locale, "RRE", "RRE"),
            Self::CopyRect => t(locale, "CopyRect + Raw", "CopyRect + Raw"),
            Self::Raw => t(locale, "Sıkıştırmasız (Raw)", "Uncompressed (Raw)"),
        }
    }

    /// Canonical storage key persisted in SQLite `app_settings`.
    #[must_use]
    pub const fn as_storage_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Tight => "tight",
            Self::Zrle => "zrle",
            Self::Zlib => "zlib",
            Self::Trle => "trle",
            Self::Hextile => "hextile",
            Self::Rre => "rre",
            Self::CopyRect => "copyrect",
            Self::Raw => "raw",
        }
    }

    /// Parses a persisted storage key back into [`EncodingPreset`].
    #[must_use]
    pub fn from_storage_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tight" => Self::Tight,
            "zrle" => Self::Zrle,
            "zlib" => Self::Zlib,
            "trle" => Self::Trle,
            "hextile" => Self::Hextile,
            "rre" => Self::Rre,
            "copyrect" => Self::CopyRect,
            "raw" => Self::Raw,
            _ => Self::Auto,
        }
    }

    /// Decoder for videos from servers that choose the encoding themselves.
    #[must_use]
    pub fn video_decoder(self) -> Option<OpenVideoDecoder> {
        (self == Self::Auto).then(system_video_decoder).flatten()
    }

    /// Converts this preset into the RFB `SetEncodings` list.
    #[must_use]
    pub fn to_encoding_list(self) -> Vec<EncodingId> {
        if self == Self::Auto {
            return QualityProfile::for_tier(QualityTier::High)
                .to_set_encodings(&default_pseudo_encodings());
        }
        let mut list = match self {
            Self::Auto => unreachable!(),
            Self::Tight => vec![
                EncodingId::Encoding(Encoding::Tight),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Zrle),
                EncodingId::Encoding(Encoding::Raw),
                EncodingId::Pseudo(PseudoEncoding::jpeg_quality(7)),
                EncodingId::Pseudo(PseudoEncoding::compress_level(5)),
            ],
            Self::Zrle => vec![
                EncodingId::Encoding(Encoding::Zrle),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Zlib => vec![
                EncodingId::Encoding(Encoding::Zlib),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Trle => vec![
                EncodingId::Encoding(Encoding::Trle),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Hextile => vec![
                EncodingId::Encoding(Encoding::Hextile),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Rre => vec![
                EncodingId::Encoding(Encoding::Rre),
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::CopyRect => vec![
                EncodingId::Encoding(Encoding::CopyRect),
                EncodingId::Encoding(Encoding::Raw),
            ],
            Self::Raw => vec![EncodingId::Encoding(Encoding::Raw)],
        };
        list.extend(default_pseudo_encodings());
        list
    }
}

/// Name of a quality mode in the settings and the address book.
#[must_use]
pub const fn quality_name(mode: QualityMode) -> &'static str {
    match mode {
        QualityMode::High => "High",
        QualityMode::Medium => "Medium",
        QualityMode::Low => "Low",
        QualityMode::Auto => "Auto",
    }
}

/// Reads a name written by [`quality_name`]; anything else means automatic.
#[must_use]
pub fn quality_from_name(name: &str) -> QualityMode {
    match name.to_ascii_lowercase().as_str() {
        "high" => QualityMode::High,
        "medium" => QualityMode::Medium,
        "low" => QualityMode::Low,
        _ => QualityMode::Auto,
    }
}

/// Initial parameters used to populate the Quick Connect launcher or connect immediately.
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct LaunchOptions {
    /// Target host string (e.g. `192.0.2.10` or `127.0.0.1:5900`).
    pub target: String,
    /// Optional username (`RA2`/`RA256`, `VeNCrypt` `Plain`, Apple `ARD`).
    pub username: String,
    /// Optional password (zeroized on drop; redacted in `Debug`).
    pub password: Zeroizing<String>,
    /// Encryption policy (`PreferOn`, `AlwaysMaximum`, etc.).
    pub encryption: EncryptionLevel,
    /// Outbound proxy URL (`direct`, `system`, `http://...`, `socks5://...`).
    pub proxy_setting: String,
    /// Whether to save password in the active credential store upon successful connection.
    pub remember_password: bool,
    /// Request a shared session in `ClientInit`.
    pub shared: bool,
    /// Open session in view-only mode.
    pub view_only: bool,
    /// Encoding preference preset.
    pub encoding: EncodingPreset,
    /// Initial quality mode.
    pub quality_mode: QualityMode,
    /// Initial scaling mode.
    pub scaling: ScalingMode,
    /// If `true`, initiate outbound connection immediately when the window opens.
    pub auto_connect: bool,
    /// If `true`, start Reverse VNC listener immediately when the window opens.
    pub auto_listen: bool,
    /// Local bind address for Reverse VNC listening mode.
    pub listen_bind: String,
    /// Username carried from a redirected session solely to prefill the credentials dialog if the
    /// new host asks for auth (never sent to the new server before user confirmation).
    pub(crate) redirect_prefill_username: Option<String>,
    /// Legacy `host:port` credential key that supplied `password` and should be migrated ONLY
    /// after authentication succeeds.
    pub(crate) legacy_key_to_migrate: Option<String>,
    /// Skip automatic credential-store lookup (e.g., user chose "continue without saved password",
    /// submitted the Auth dialog, or auto-reconnect is running).
    pub(crate) skip_credential_lookup: bool,
    /// Clear the quick-connect form password after this connection succeeds.
    pub(crate) clear_quick_form_password_on_success: bool,
}

impl fmt::Debug for LaunchOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchOptions")
            .field("target", &self.target)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("encryption", &self.encryption)
            .field("proxy_setting", &self.proxy_setting)
            .field("remember_password", &self.remember_password)
            .field("shared", &self.shared)
            .field("view_only", &self.view_only)
            .field("encoding", &self.encoding)
            .field("quality_mode", &self.quality_mode)
            .field("scaling", &self.scaling)
            .field("auto_connect", &self.auto_connect)
            .field("auto_listen", &self.auto_listen)
            .field("listen_bind", &self.listen_bind)
            .finish_non_exhaustive()
    }
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            target: String::new(),
            username: String::new(),
            password: Zeroizing::new(String::new()),
            encryption: EncryptionLevel::PreferOn,
            proxy_setting: "direct".to_owned(),
            remember_password: false,
            shared: true,
            view_only: false,
            encoding: EncodingPreset::Auto,
            quality_mode: QualityMode::Auto,
            scaling: ScalingMode::Fit,
            auto_connect: false,
            auto_listen: false,
            listen_bind: format!("127.0.0.1:{}", branding::DEFAULT_REVERSE_PORT),
            redirect_prefill_username: None,
            legacy_key_to_migrate: None,
            skip_credential_lookup: false,
            clear_quick_form_password_on_success: false,
        }
    }
}

impl LaunchOptions {
    /// Options of an address book entry. Its password is looked up when connecting.
    #[must_use]
    pub fn from_bookmark(bookmark: &BookmarkEntry, proxy_setting: String) -> Self {
        Self {
            target: bookmark.target_string(),
            username: bookmark.username.clone().unwrap_or_default(),
            encryption: EncryptionLevel::parse(&bookmark.encryption)
                .unwrap_or(EncryptionLevel::PreferOn),
            proxy_setting,
            shared: bookmark.shared,
            view_only: bookmark.view_only,
            quality_mode: quality_from_name(&bookmark.quality),
            scaling: ScalingMode::from_bookmark_str(&bookmark.scaling),
            ..Self::default()
        }
    }

    /// Options that open the connection of `session` again, without asking for the password.
    #[must_use]
    pub fn from_session(session: &SessionTab) -> Self {
        Self {
            target: session.target.clone(),
            username: session.username.clone(),
            password: session.session_password.clone().unwrap_or_default(),
            encryption: session.encryption,
            proxy_setting: session.proxy_setting.clone(),
            shared: session.shared,
            view_only: session.view_only,
            encoding: session.encoding,
            quality_mode: session.quality_mode,
            scaling: session.scaling,
            skip_credential_lookup: true,
            ..Self::default()
        }
    }

    /// Options for a server that `session` was redirected to with `ClientRedirect (-311)`.
    ///
    /// The password of the old session is never carried over, and its username only fills in the
    /// login window, so the new server gets neither before the user agrees (unless a password is
    /// already saved for the new host and that account).
    #[must_use]
    pub fn for_redirect(session: &SessionTab, new_host: &str, new_port: u16) -> Self {
        let username = session.username.trim();
        Self {
            target: canonical_host_port(new_host, new_port),
            username: String::new(),
            password: Zeroizing::default(),
            redirect_prefill_username: (!username.is_empty()).then(|| username.to_owned()),
            skip_credential_lookup: false,
            ..Self::from_session(session)
        }
    }

    /// Takes over what a `vnc://` address or a `.vnc` file says. A target, username or password
    /// that is already set wins.
    ///
    /// Returns `true` if the source wanted no encryption at all. It gets `PreferOff` instead, so
    /// that the user is asked first, and the caller has to tell the user.
    #[must_use]
    pub fn apply_external(&mut self, source: impl Into<ExternalOptions>) -> bool {
        let source = source.into();
        if self.target.is_empty() {
            self.target = source.target;
        }
        if self.username.is_empty() {
            self.username = source.username.unwrap_or_default();
        }
        if self.password.is_empty() {
            self.password = source.password.unwrap_or_default();
        }
        self.view_only = source.view_only.unwrap_or(self.view_only);
        self.shared = source.shared.unwrap_or(self.shared);
        let encryption = source
            .encryption
            .as_deref()
            .and_then(EncryptionLevel::parse);
        let unencrypted = encryption == Some(EncryptionLevel::AlwaysOff);
        self.encryption = if unencrypted {
            EncryptionLevel::PreferOff
        } else {
            encryption.unwrap_or(self.encryption)
        };
        unencrypted
    }
}

/// What a `vnc://` address or a `.vnc` file can say about a connection.
pub struct ExternalOptions {
    target: String,
    username: Option<String>,
    password: Option<Zeroizing<String>>,
    encryption: Option<String>,
    view_only: Option<bool>,
    shared: Option<bool>,
}

impl From<ParsedVncUri> for ExternalOptions {
    fn from(uri: ParsedVncUri) -> Self {
        Self {
            target: uri.target_string(),
            username: uri.username,
            password: None,
            encryption: uri.encryption,
            view_only: uri.view_only,
            shared: uri.shared,
        }
    }
}

impl From<VncConnectionFile> for ExternalOptions {
    fn from(file: VncConnectionFile) -> Self {
        Self {
            target: file.effective_target(),
            username: file.username,
            password: file.password,
            encryption: file.encryption,
            view_only: file.view_only,
            shared: file.shared,
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use rfb_config::parse_vnc_file;
    use rfb_ipc::parse_vnc_uri;

    use super::*;

    #[test]
    fn external_options_fill_gaps_and_never_turn_encryption_off_silently() {
        let mut opts = LaunchOptions {
            username: "bob".to_owned(),
            view_only: true,
            ..LaunchOptions::default()
        };
        let uri = parse_vnc_uri("vnc://alice@10.0.0.7:5901?encryption=AlwaysOff&shared=false")
            .expect("address");
        assert!(opts.apply_external(uri));
        assert_eq!(opts.target, "10.0.0.7:5901");
        assert_eq!(opts.username, "bob");
        assert_eq!(opts.encryption, EncryptionLevel::PreferOff);
        assert!(opts.view_only && !opts.shared);

        let file =
            parse_vnc_file("Host=other\nUserName=eve\nEncryption=AlwaysMaximum\nViewOnly=0\n")
                .expect("file");
        assert!(!opts.apply_external(file));
        assert_eq!(opts.target, "10.0.0.7:5901");
        assert_eq!(opts.encryption, EncryptionLevel::AlwaysMaximum);
        assert!(!opts.view_only);
    }
}
