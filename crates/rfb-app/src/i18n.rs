//! Extensible multi-language localization (`tr_TR` + `en_US` with `en_US` fallback).
//!
//! # Adding a new language in the future
//! 1. Add a variant to [`Locale`] and append it to [`Locale::ALL`].
//! 2. Populate its ISO code, short badge, and native display name on [`Locale`].
//! 3. Add a `lookup_<lang>(key: TextKey) -> Option<&'static str>` table and route it in
//!    [`tr`]. Any keys not yet translated automatically fall back to `en_US` ([`Locale::FALLBACK`]).

use rfb_crypto::EncryptionLevel;
use rfb_decode::QualityMode;

use crate::session_state::ScalingMode;
use crate::theme::ThemePreference;

/// Supported UI locales (`tr_TR` and `en_US`, falling back to `en_US` for unknown locales).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    /// Turkish (`tr_TR`).
    #[default]
    Tr,
    /// English (`en_US` — canonical fallback).
    En,
}

impl Locale {
    /// Ordered list of all registered UI languages (used by the Settings language picker).
    pub const ALL: &'static [Self] = &[Self::Tr, Self::En];

    /// Fallback locale used whenever a future locale leaves a [`TextKey`] untranslated.
    pub const FALLBACK: Self = Self::En;

    /// Detects initial locale from standard environment variables (`RUSTVNC_LANG`, `LC_ALL`,
    /// `LC_MESSAGES`, `LANG`), defaulting to Turkish when unset.
    #[must_use]
    pub fn detect() -> Self {
        for var in ["RUSTVNC_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var)
                && let Some(parsed) = Self::from_code(&val)
            {
                return parsed;
            }
        }
        Self::Tr
    }

    /// Parses a locale identifier (e.g., `"tr"`, `"tr_TR"`, `"en"`, `"en_US"`).
    #[must_use]
    pub fn from_code(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return None;
        }
        if lower.starts_with("tr") {
            Some(Self::Tr)
        } else if lower.starts_with("en") {
            Some(Self::En)
        } else {
            Some(Self::FALLBACK)
        }
    }

    /// Canonical BCP-47 / POSIX locale code (`tr_TR`, `en_US`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Tr => "tr_TR",
            Self::En => "en_US",
        }
    }

    /// Short display badge (`TR`, `EN`).
    #[must_use]
    #[allow(dead_code)]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Tr => "TR",
            Self::En => "EN",
        }
    }

    /// Native display name shown in the Settings language selector.
    #[must_use]
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::Tr => "Türkçe",
            Self::En => "English",
        }
    }

    /// Resolves a bilingual `(tr, en)` pair for the active locale (falling back to English for
    /// any future locale).
    #[must_use]
    pub const fn pick(self, tr_text: &'static str, en_text: &'static str) -> &'static str {
        match self {
            Self::Tr => tr_text,
            Self::En => en_text,
        }
    }
}

/// Centralized, strongly-typed translation keys for extensible multi-language catalogs.
///
/// New languages only need to implement a `lookup_<lang>(TextKey) -> Option<&'static str>`
/// function; any missing key falls back cleanly to English (`lookup_en`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextKey {
    // Common
    Cancel,
    Save,
    Connect,

    // Top bar & chrome
    SettingsTitle,
    ThemeAuto,
    ThemeDark,
    ThemeLight,

    // Sidebar & Tools
    ScanLanMdns,
    ScanningLan,
    ReverseVnc,
    StartListening,
    StopListening,

    // Settings popup tabs & sections
    SettingsTabGeneral,
    SettingsTabConnection,
    SettingsTabSystem,
    SettingsLanguageLabel,
    SettingsThemeLabel,
    SettingsDefaultsHint,
    SettingsEncryptionLabel,
    SettingsEncodingLabel,
    SettingsQualityLabel,
    SettingsScalingLabel,
    SettingsProxyLabel,
    SettingsSharedLabel,
    SettingsViewOnlyLabel,
    SettingsUpdatesSection,
    SettingsStartupUpdateCheck,
    SettingsCheckUpdatesNow,
    SettingsCheckingUpdates,
    SettingsUtilitiesSection,
    SettingsUriRegistration,
    SettingsUriRegistrationHint,
    SettingsDiagnosticsBundle,
    SettingsDiagnosticsBundleHint,
    SettingsClearThumbnails,
    SettingsThumbnailsCleared,
    SettingsStorageSection,

    // About popup
    AboutDescription,

    // System tray (only built for Windows and macOS).
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    TrayShowWindow,
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    TrayToggleServer,
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    TrayQuit,
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    TrayReady,
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    TrayServerRunning,
    #[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
    TrayActiveSessions,

    // Error & status messages
    ErrResolveDataDir,
    ErrProxyPrefix,
    ErrCancelledByUser,
    ErrReverseBindEmpty,
    ErrReverseBindFailed,
    ErrReverseAcceptFailed,
    InfoXvpStatus,

    // Localized option / enum labels
    EncPreferOn,
    EncAlwaysMaximum,
    EncPreferOff,
    EncAlwaysOff,
    QualityAuto,
    QualityHigh,
    QualityMedium,
    QualityLow,
    QualityCustom,
    ScaleFit,
    ScaleActual,
    ScaleFill,
    CursorRemote,
    CursorDot,
    CursorLocal,
    PresetAuto,
    PresetTight,
    PresetZrle,
    PresetZlib,
    PresetTrle,
    PresetHextile,
    PresetRre,
    PresetCopyRect,
    PresetRaw,
}

/// Resolves a strongly-typed [`TextKey`] for `locale`, automatically falling back to English
/// (`en_US`) if a locale omits a key.
#[must_use]
pub const fn tr(locale: Locale, key: TextKey) -> &'static str {
    match locale {
        Locale::Tr => match lookup_tr(key) {
            Some(s) => s,
            None => lookup_en(key),
        },
        Locale::En => lookup_en(key),
    }
}

/// Convenience helper selecting Turkish or English copy for `locale`.
#[must_use]
pub const fn t(locale: Locale, tr_text: &'static str, en_text: &'static str) -> &'static str {
    locale.pick(tr_text, en_text)
}

/// Localized display label for [`ThemePreference`].
#[must_use]
pub const fn theme_label(locale: Locale, pref: ThemePreference) -> &'static str {
    match pref {
        ThemePreference::System => tr(locale, TextKey::ThemeAuto),
        ThemePreference::Dark => tr(locale, TextKey::ThemeDark),
        ThemePreference::Light => tr(locale, TextKey::ThemeLight),
    }
}

/// Localized display label for [`EncryptionLevel`].
#[must_use]
pub const fn encryption_label(locale: Locale, level: EncryptionLevel) -> &'static str {
    match level {
        EncryptionLevel::PreferOn => tr(locale, TextKey::EncPreferOn),
        EncryptionLevel::AlwaysMaximum => tr(locale, TextKey::EncAlwaysMaximum),
        EncryptionLevel::PreferOff => tr(locale, TextKey::EncPreferOff),
        EncryptionLevel::AlwaysOff => tr(locale, TextKey::EncAlwaysOff),
    }
}

/// Localized display label for [`QualityMode`].
#[must_use]
pub const fn quality_label(locale: Locale, mode: QualityMode) -> &'static str {
    match mode {
        QualityMode::Auto => tr(locale, TextKey::QualityAuto),
        QualityMode::High => tr(locale, TextKey::QualityHigh),
        QualityMode::Medium => tr(locale, TextKey::QualityMedium),
        QualityMode::Low => tr(locale, TextKey::QualityLow),
        QualityMode::Custom => tr(locale, TextKey::QualityCustom),
    }
}

/// Localized display label for [`ScalingMode`].
#[must_use]
pub fn scaling_label(locale: Locale, mode: ScalingMode) -> String {
    match mode {
        ScalingMode::Fit => tr(locale, TextKey::ScaleFit).to_owned(),
        ScalingMode::Actual100 => tr(locale, TextKey::ScaleActual).to_owned(),
        ScalingMode::AspectFill => tr(locale, TextKey::ScaleFill).to_owned(),
        ScalingMode::Custom(z) => {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let pct = (z * 100.0).round() as u32;
            format!("{pct}%")
        }
    }
}

#[allow(
    clippy::too_many_lines,
    clippy::unnecessary_wraps,
    clippy::match_same_arms
)]
const fn lookup_tr(key: TextKey) -> Option<&'static str> {
    Some(match key {
        TextKey::Cancel => "İptal",
        TextKey::Save => "Kaydet",
        TextKey::Connect => "Bağlan",

        TextKey::SettingsTitle => "Ayarlar",
        TextKey::ThemeAuto => "Sistem",
        TextKey::ThemeDark => "Koyu",
        TextKey::ThemeLight => "Açık",

        TextKey::ScanLanMdns => "Ağı tara",
        TextKey::ScanningLan => "Taranıyor…",
        TextKey::ReverseVnc => "Ters bağlantı",
        TextKey::StartListening => "Beklemeye başla",
        TextKey::StopListening => "Beklemeyi durdur",

        TextKey::SettingsTabGeneral => "Genel",
        TextKey::SettingsTabConnection => "Bağlantı",
        TextKey::SettingsTabSystem => "Sistem",
        TextKey::SettingsLanguageLabel => "Dil",
        TextKey::SettingsThemeLabel => "Tema",
        TextKey::SettingsDefaultsHint => {
            "Yeni bağlantılar bu ayarlarla açılır. Kayıtlı cihazların kendi ayarları vardır."
        }
        TextKey::SettingsEncryptionLabel => "Şifreleme",
        TextKey::SettingsEncodingLabel => "Kodlama",
        TextKey::SettingsQualityLabel => "Görüntü kalitesi",
        TextKey::SettingsScalingLabel => "Ölçekleme",
        TextKey::SettingsProxyLabel => "Proxy",
        TextKey::SettingsSharedLabel => "Oturumu diğer kullanıcılarla paylaş",
        TextKey::SettingsViewOnlyLabel => "Yalnızca izle; klavye ve fare gönderme",
        TextKey::SettingsUpdatesSection => "Güncellemeler",
        TextKey::SettingsStartupUpdateCheck => "Açılışta güncellemeleri denetle",
        TextKey::SettingsCheckUpdatesNow => "Güncellemeleri denetle",
        TextKey::SettingsCheckingUpdates => "Denetleniyor…",
        TextKey::SettingsUtilitiesSection => "Bakım",
        TextKey::SettingsUriRegistration => "Bağlantı ve dosya ilişkilendirme",
        TextKey::SettingsUriRegistrationHint => {
            "rustvnc:// bağlantılarını ve .vnc dosyalarını bu uygulamayla açan .reg dosyası"
        }
        TextKey::SettingsDiagnosticsBundle => "Tanılama paketi",
        TextKey::SettingsDiagnosticsBundleHint => {
            "Günlükler, yapılandırma ve sistem bilgisi; parola içermez"
        }
        TextKey::SettingsClearThumbnails => "Kayıtlı önizlemeleri sil",
        TextKey::SettingsThumbnailsCleared => "Kayıtlı önizlemeler silindi.",
        TextKey::SettingsStorageSection => "Veri klasörü",

        TextKey::AboutDescription => "Windows, macOS ve Linux için VNC istemcisi ve sunucusu.",

        TextKey::TrayShowWindow => "RustVNC'yi göster",
        TextKey::TrayToggleServer => "Sunucuyu başlat / durdur",
        TextKey::TrayQuit => "Çık",
        TextKey::TrayReady => "RustVNC",
        TextKey::TrayServerRunning => "Sunucu çalışıyor",
        TextKey::TrayActiveSessions => "aktif VNC oturumu",

        TextKey::ErrResolveDataDir => "Uygulama veri klasörü bulunamadı",
        TextKey::ErrProxyPrefix => "Proxy hatası",
        TextKey::ErrCancelledByUser => "Bağlantı kullanıcı tarafından iptal edildi",
        TextKey::ErrReverseBindEmpty => "Reverse VNC dinleme adresi boş olamaz",
        TextKey::ErrReverseBindFailed => "Reverse VNC dinleme başlatılamadı",
        TextKey::ErrReverseAcceptFailed => "Reverse VNC bağlantısı kabul edilemedi",
        TextKey::InfoXvpStatus => "XVP durumu",

        TextKey::EncPreferOn => "Mümkünse şifreli",
        TextKey::EncAlwaysMaximum => "Yalnızca en güçlü şifreleme",
        TextKey::EncPreferOff => "Mümkünse şifresiz",
        TextKey::EncAlwaysOff => "Yalnızca şifresiz",
        TextKey::QualityAuto => "Otomatik",
        TextKey::QualityHigh => "Yüksek",
        TextKey::QualityMedium => "Orta",
        TextKey::QualityLow => "Düşük",
        TextKey::QualityCustom => "Özel",
        TextKey::ScaleFit => "Pencereye sığdır",
        TextKey::ScaleActual => "Gerçek boyut",
        TextKey::ScaleFill => "Pencereyi doldur",
        TextKey::CursorRemote => "Uzak imleç",
        TextKey::CursorDot => "Uzak imleç ve nokta",
        TextKey::CursorLocal => "Bu bilgisayarın imleci",
        TextKey::PresetAuto => "Otomatik",
        TextKey::PresetTight => "Tight (JPEG)",
        TextKey::PresetZrle => "ZRLE",
        TextKey::PresetZlib => "Zlib",
        TextKey::PresetTrle => "TRLE",
        TextKey::PresetHextile => "Hextile",
        TextKey::PresetRre => "RRE",
        TextKey::PresetCopyRect => "CopyRect + Raw",
        TextKey::PresetRaw => "Sıkıştırmasız (Raw)",
    })
}

#[allow(clippy::too_many_lines, clippy::match_same_arms)]
const fn lookup_en(key: TextKey) -> &'static str {
    match key {
        TextKey::Cancel => "Cancel",
        TextKey::Save => "Save",
        TextKey::Connect => "Connect",

        TextKey::SettingsTitle => "Settings",
        TextKey::ThemeAuto => "System",
        TextKey::ThemeDark => "Dark",
        TextKey::ThemeLight => "Light",

        TextKey::ScanLanMdns => "Scan network",
        TextKey::ScanningLan => "Scanning…",
        TextKey::ReverseVnc => "Reverse connection",
        TextKey::StartListening => "Start waiting",
        TextKey::StopListening => "Stop waiting",

        TextKey::SettingsTabGeneral => "General",
        TextKey::SettingsTabConnection => "Connection",
        TextKey::SettingsTabSystem => "System",
        TextKey::SettingsLanguageLabel => "Language",
        TextKey::SettingsThemeLabel => "Theme",
        TextKey::SettingsDefaultsHint => {
            "New connections start with these settings. Saved devices have their own."
        }
        TextKey::SettingsEncryptionLabel => "Encryption",
        TextKey::SettingsEncodingLabel => "Encoding",
        TextKey::SettingsQualityLabel => "Image quality",
        TextKey::SettingsScalingLabel => "Scaling",
        TextKey::SettingsProxyLabel => "Proxy",
        TextKey::SettingsSharedLabel => "Share the session with other viewers",
        TextKey::SettingsViewOnlyLabel => "View only; do not send keyboard and mouse",
        TextKey::SettingsUpdatesSection => "Updates",
        TextKey::SettingsStartupUpdateCheck => "Check for updates on startup",
        TextKey::SettingsCheckUpdatesNow => "Check for updates",
        TextKey::SettingsCheckingUpdates => "Checking…",
        TextKey::SettingsUtilitiesSection => "Maintenance",
        TextKey::SettingsUriRegistration => "Link and file association",
        TextKey::SettingsUriRegistrationHint => {
            "A .reg file that opens rustvnc:// links and .vnc files with this app"
        }
        TextKey::SettingsDiagnosticsBundle => "Diagnostics package",
        TextKey::SettingsDiagnosticsBundleHint => {
            "Logs, configuration and system information, without passwords"
        }
        TextKey::SettingsClearThumbnails => "Delete saved previews",
        TextKey::SettingsThumbnailsCleared => "Saved previews deleted.",
        TextKey::SettingsStorageSection => "Data directory",

        TextKey::AboutDescription => "VNC viewer and server for Windows, macOS and Linux.",

        TextKey::TrayShowWindow => "Show RustVNC",
        TextKey::TrayToggleServer => "Start / stop server",
        TextKey::TrayQuit => "Quit",
        TextKey::TrayReady => "RustVNC",
        TextKey::TrayServerRunning => "Server running",
        TextKey::TrayActiveSessions => "active VNC session(s)",

        TextKey::ErrResolveDataDir => "Could not resolve application data directory",
        TextKey::ErrProxyPrefix => "Proxy error",
        TextKey::ErrCancelledByUser => "Connection cancelled by user",
        TextKey::ErrReverseBindEmpty => "Reverse VNC bind address cannot be empty",
        TextKey::ErrReverseBindFailed => "Reverse VNC bind failed",
        TextKey::ErrReverseAcceptFailed => "Reverse VNC accept failed",
        TextKey::InfoXvpStatus => "XVP status",

        TextKey::EncPreferOn => "Encrypted when possible",
        TextKey::EncAlwaysMaximum => "Strongest encryption only",
        TextKey::EncPreferOff => "Unencrypted when possible",
        TextKey::EncAlwaysOff => "Unencrypted only",
        TextKey::QualityAuto => "Automatic",
        TextKey::QualityHigh => "High",
        TextKey::QualityMedium => "Medium",
        TextKey::QualityLow => "Low",
        TextKey::QualityCustom => "Custom",
        TextKey::ScaleFit => "Fit to window",
        TextKey::ScaleActual => "Actual size",
        TextKey::ScaleFill => "Fill window",
        TextKey::CursorRemote => "Remote pointer",
        TextKey::CursorDot => "Remote pointer and dot",
        TextKey::CursorLocal => "This computer's pointer",
        TextKey::PresetAuto => "Automatic",
        TextKey::PresetTight => "Tight (JPEG)",
        TextKey::PresetZrle => "ZRLE",
        TextKey::PresetZlib => "Zlib",
        TextKey::PresetTrle => "TRLE",
        TextKey::PresetHextile => "Hextile",
        TextKey::PresetRre => "RRE",
        TextKey::PresetCopyRect => "CopyRect + Raw",
        TextKey::PresetRaw => "Uncompressed (Raw)",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_picks_correct_language_and_codes() {
        assert_eq!(Locale::Tr.code(), "tr_TR");
        assert_eq!(Locale::En.code(), "en_US");
        assert_eq!(Locale::from_code("tr_TR"), Some(Locale::Tr));
        assert_eq!(Locale::from_code("en_US"), Some(Locale::En));
        assert_eq!(Locale::from_code("de_DE"), Some(Locale::FALLBACK));
        assert_eq!(t(Locale::Tr, "Bağlan", "Connect"), "Bağlan");
        assert_eq!(t(Locale::En, "Bağlan", "Connect"), "Connect");
        assert_eq!(tr(Locale::Tr, TextKey::SettingsTitle), "Ayarlar");
        assert_eq!(tr(Locale::En, TextKey::SettingsTitle), "Settings");
    }

    #[test]
    fn all_registered_locales_have_non_empty_metadata() {
        assert!(Locale::ALL.contains(&Locale::Tr));
        assert!(Locale::ALL.contains(&Locale::En));
        for &loc in Locale::ALL {
            assert_ne!(loc.code(), "");
            assert_ne!(loc.native_name(), "");
            assert_eq!(Locale::from_code(loc.code()), Some(loc));
            assert_ne!(tr(loc, TextKey::SettingsTitle), "");
        }
    }
}
