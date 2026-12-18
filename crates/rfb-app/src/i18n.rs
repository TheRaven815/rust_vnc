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
    Close,
    Cancel,
    Save,
    Connect,
    Options,

    // Top bar & chrome
    SettingsTitle,
    SettingsTooltip,
    AboutTitle,
    AboutTooltip,
    ThemeAuto,
    ThemeDark,
    ThemeLight,
    ThemeTooltipAuto,
    ThemeTooltipDark,
    ThemeTooltipLight,

    // Sidebar & Tools
    ToolsHeader,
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
    SettingsLanguageHint,
    SettingsThemeLabel,
    SettingsThemeHint,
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
    SettingsClearThumbnailsHint,
    SettingsThumbnailsCleared,
    SettingsStorageSection,
    SettingsOpenAbout,

    // About popup
    AboutDescription,
    AboutDeveloperLabel,
    AboutVersionLabel,
    AboutLicenseLabel,
    AboutProtocolLabel,
    AboutStackLabel,
    AboutRepoLabel,
    AboutOpenGithub,
    AboutCheckUpdates,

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
        TextKey::Close => "Kapat",
        TextKey::Cancel => "İptal",
        TextKey::Save => "Kaydet",
        TextKey::Connect => "Bağlan",
        TextKey::Options => "Seçenekler",

        TextKey::SettingsTitle => "Ayarlar",
        TextKey::SettingsTooltip => "Uygulama ayarlarını aç",
        TextKey::AboutTitle => "Hakkında",
        TextKey::AboutTooltip => "RustVNC Viewer hakkında",
        TextKey::ThemeAuto => "Sistem",
        TextKey::ThemeDark => "Koyu",
        TextKey::ThemeLight => "Açık",
        TextKey::ThemeTooltipAuto => "Tema: Sistem (Değiştirmek için tıkla)",
        TextKey::ThemeTooltipDark => "Tema: Koyu (Değiştirmek için tıkla)",
        TextKey::ThemeTooltipLight => "Tema: Açık (Değiştirmek için tıkla)",

        TextKey::ToolsHeader => "Araçlar",
        TextKey::ScanLanMdns => "Yerel Ağı Tara (mDNS)",
        TextKey::ScanningLan => "Ağ taranıyor...",
        TextKey::ReverseVnc => "Reverse VNC",
        TextKey::StartListening => "Dinlemeyi Başlat",
        TextKey::StopListening => "Dinlemeyi Durdur",

        TextKey::SettingsTabGeneral => "Genel",
        TextKey::SettingsTabConnection => "Bağlantı",
        TextKey::SettingsTabSystem => "Sistem ve araçlar",
        TextKey::SettingsLanguageLabel => "Uygulama dili",
        TextKey::SettingsLanguageHint => "Seçtiğin dil hemen uygulanır.",
        TextKey::SettingsThemeLabel => "Görünüm",
        TextKey::SettingsThemeHint => "Açık veya koyu temayı seç ya da sistem ayarını kullan.",
        TextKey::SettingsDefaultsHint => {
            "Bu tercihler doğrudan bağlantılarda ve yeni oturumlarda kullanılır."
        }
        TextKey::SettingsEncryptionLabel => "Şifreleme",
        TextKey::SettingsEncodingLabel => "Kodlama",
        TextKey::SettingsQualityLabel => "Görüntü kalitesi",
        TextKey::SettingsScalingLabel => "Ölçekleme",
        TextKey::SettingsProxyLabel => "Proxy",
        TextKey::SettingsSharedLabel => "Paylaşımlı oturum",
        TextKey::SettingsViewOnlyLabel => "Yalnızca görüntüle",
        TextKey::SettingsUpdatesSection => "Güncellemeler",
        TextKey::SettingsStartupUpdateCheck => "Başlangıçta güncellemeleri otomatik kontrol et",
        TextKey::SettingsCheckUpdatesNow => "Güncellemeleri kontrol et",
        TextKey::SettingsCheckingUpdates => "Kontrol ediliyor...",
        TextKey::SettingsUtilitiesSection => "Bakım",
        TextKey::SettingsUriRegistration => "Protokol kaydı (.reg)",
        TextKey::SettingsUriRegistrationHint => {
            "rustvnc:// bağlantıları ve .vnc dosyaları için Windows kayıt dosyası oluştur"
        }
        TextKey::SettingsDiagnosticsBundle => "Tanılama paketi (.zip)",
        TextKey::SettingsDiagnosticsBundleHint => {
            "Parolalardan arındırılmış log, yapılandırma ve sistem raporu dışa aktar"
        }
        TextKey::SettingsClearThumbnails => "Önizleme önbelleği",
        TextKey::SettingsClearThumbnailsHint => {
            "Kayıtlı bilgisayar kartlarının masaüstü küçük resimlerini temizle"
        }
        TextKey::SettingsThumbnailsCleared => "Önizleme önbelleği temizlendi.",
        TextKey::SettingsStorageSection => "Veri klasörü",
        TextKey::SettingsOpenAbout => "Hakkında",

        TextKey::AboutDescription => {
            "Tamamen Rust ile geliştirilmiş, GPU hızlandırmalı, güvenli ve çoklu oturum destekli çapraz platform VNC istemcisi ve yerleşik sunucusu."
        }
        TextKey::AboutDeveloperLabel => "Geliştirici",
        TextKey::AboutVersionLabel => "Sürüm",
        TextKey::AboutLicenseLabel => "Lisans",
        TextKey::AboutProtocolLabel => "Protokol & Güvenlik",
        TextKey::AboutStackLabel => "Altyapı",
        TextKey::AboutRepoLabel => "Kaynak Kod",
        TextKey::AboutOpenGithub => "GitHub Sayfasını Aç",
        TextKey::AboutCheckUpdates => "Güncelleme Kontrolü",

        TextKey::TrayShowWindow => "RustVNC'yi Göster",
        TextKey::TrayToggleServer => "Gelen VNC Sunucusunu Başlat / Durdur",
        TextKey::TrayQuit => "RustVNC'den Çık",
        TextKey::TrayReady => "RustVNC — Hazır",
        TextKey::TrayServerRunning => "Sunucu Çalışıyor",
        TextKey::TrayActiveSessions => "aktif VNC oturumu",

        TextKey::ErrResolveDataDir => "Uygulama veri klasörü bulunamadı",
        TextKey::ErrProxyPrefix => "Proxy hatası",
        TextKey::ErrCancelledByUser => "Bağlantı kullanıcı tarafından iptal edildi",
        TextKey::ErrReverseBindEmpty => "Reverse VNC dinleme adresi boş olamaz",
        TextKey::ErrReverseBindFailed => "Reverse VNC dinleme başlatılamadı",
        TextKey::ErrReverseAcceptFailed => "Reverse VNC bağlantısı kabul edilemedi",
        TextKey::InfoXvpStatus => "XVP durumu",

        TextKey::EncPreferOn => "Şifreli Tercih Et (PreferOn)",
        TextKey::EncAlwaysMaximum => "Her Zaman En Güçlü (AlwaysMaximum)",
        TextKey::EncPreferOff => "Şifresiz Tercih Et (PreferOff)",
        TextKey::EncAlwaysOff => "Şifresiz (AlwaysOff)",
        TextKey::QualityAuto => "Otomatik (Uyarlanabilir)",
        TextKey::QualityHigh => "Yüksek",
        TextKey::QualityMedium => "Orta",
        TextKey::QualityLow => "Düşük",
        TextKey::QualityCustom => "Özel",
        TextKey::ScaleFit => "Ekrana Sığdır (Fit)",
        TextKey::ScaleActual => "Gerçek Boyut (%100)",
        TextKey::ScaleFill => "Oranlı Doldur (Fill)",
        TextKey::CursorRemote => "Uzak İmleç",
        TextKey::CursorDot => "Nokta + Uzak İmleç",
        TextKey::CursorLocal => "Yerel Sistem Oku",
        TextKey::PresetAuto => "Otomatik (Tight / ZRLE / CopyRect / Hextile)",
        TextKey::PresetTight => "Tight + JPEG (Saf Rust)",
        TextKey::PresetZrle => "ZRLE (64x64 Zlib)",
        TextKey::PresetZlib => "Zlib (Sürekli Akış)",
        TextKey::PresetTrle => "TRLE (Kareli RLE)",
        TextKey::PresetHextile => "Hextile",
        TextKey::PresetRre => "RRE",
        TextKey::PresetCopyRect => "CopyRect + Raw",
        TextKey::PresetRaw => "Raw (Sıkıştırmasız)",
    })
}

#[allow(clippy::too_many_lines, clippy::match_same_arms)]
const fn lookup_en(key: TextKey) -> &'static str {
    match key {
        TextKey::Close => "Close",
        TextKey::Cancel => "Cancel",
        TextKey::Save => "Save",
        TextKey::Connect => "Connect",
        TextKey::Options => "Options",

        TextKey::SettingsTitle => "Settings",
        TextKey::SettingsTooltip => "Open application settings",
        TextKey::AboutTitle => "About",
        TextKey::AboutTooltip => "About RustVNC Viewer",
        TextKey::ThemeAuto => "System",
        TextKey::ThemeDark => "Dark",
        TextKey::ThemeLight => "Light",
        TextKey::ThemeTooltipAuto => "Theme: System (Click to switch)",
        TextKey::ThemeTooltipDark => "Theme: Dark (Click to switch)",
        TextKey::ThemeTooltipLight => "Theme: Light (Click to switch)",

        TextKey::ToolsHeader => "Tools",
        TextKey::ScanLanMdns => "Scan LAN (mDNS)",
        TextKey::ScanningLan => "Scanning LAN...",
        TextKey::ReverseVnc => "Reverse VNC",
        TextKey::StartListening => "Start Listening",
        TextKey::StopListening => "Stop Listening",

        TextKey::SettingsTabGeneral => "General",
        TextKey::SettingsTabConnection => "Connection",
        TextKey::SettingsTabSystem => "System & tools",
        TextKey::SettingsLanguageLabel => "Application language",
        TextKey::SettingsLanguageHint => "Language changes take effect immediately.",
        TextKey::SettingsThemeLabel => "Appearance",
        TextKey::SettingsThemeHint => "Choose light or dark, or follow your system setting.",
        TextKey::SettingsDefaultsHint => {
            "These preferences apply to direct connections and new sessions."
        }
        TextKey::SettingsEncryptionLabel => "Encryption",
        TextKey::SettingsEncodingLabel => "Encoding",
        TextKey::SettingsQualityLabel => "Image quality",
        TextKey::SettingsScalingLabel => "Scaling",
        TextKey::SettingsProxyLabel => "Proxy",
        TextKey::SettingsSharedLabel => "Shared session",
        TextKey::SettingsViewOnlyLabel => "View-only mode",
        TextKey::SettingsUpdatesSection => "Updates",
        TextKey::SettingsStartupUpdateCheck => "Automatically check for updates on startup",
        TextKey::SettingsCheckUpdatesNow => "Check for updates",
        TextKey::SettingsCheckingUpdates => "Checking...",
        TextKey::SettingsUtilitiesSection => "Maintenance",
        TextKey::SettingsUriRegistration => "URI registration (.reg)",
        TextKey::SettingsUriRegistrationHint => {
            "Export Windows registry file for rustvnc:// links and .vnc files"
        }
        TextKey::SettingsDiagnosticsBundle => "Diagnostics bundle (.zip)",
        TextKey::SettingsDiagnosticsBundleHint => {
            "Export a secret-redacted archive of logs, config, and system info"
        }
        TextKey::SettingsClearThumbnails => "Thumbnail cache",
        TextKey::SettingsClearThumbnailsHint => {
            "Remove cached desktop preview thumbnails from saved cards"
        }
        TextKey::SettingsThumbnailsCleared => "Thumbnail cache cleared.",
        TextKey::SettingsStorageSection => "Data directory",
        TextKey::SettingsOpenAbout => "About",

        TextKey::AboutDescription => {
            "Pure-Rust, GPU-accelerated, secure multi-session cross-platform VNC Viewer with an integrated inbound VNC server."
        }
        TextKey::AboutDeveloperLabel => "Developer",
        TextKey::AboutVersionLabel => "Version",
        TextKey::AboutLicenseLabel => "License",
        TextKey::AboutProtocolLabel => "Protocol & Security",
        TextKey::AboutStackLabel => "Technology Stack",
        TextKey::AboutRepoLabel => "Source Repository",
        TextKey::AboutOpenGithub => "Open GitHub",
        TextKey::AboutCheckUpdates => "Check for Updates",

        TextKey::TrayShowWindow => "Show RustVNC",
        TextKey::TrayToggleServer => "Start / Stop Inbound VNC Server",
        TextKey::TrayQuit => "Quit RustVNC",
        TextKey::TrayReady => "RustVNC — Ready",
        TextKey::TrayServerRunning => "Server Running",
        TextKey::TrayActiveSessions => "active VNC session(s)",

        TextKey::ErrResolveDataDir => "Could not resolve application data directory",
        TextKey::ErrProxyPrefix => "Proxy error",
        TextKey::ErrCancelledByUser => "Connection cancelled by user",
        TextKey::ErrReverseBindEmpty => "Reverse VNC bind address cannot be empty",
        TextKey::ErrReverseBindFailed => "Reverse VNC bind failed",
        TextKey::ErrReverseAcceptFailed => "Reverse VNC accept failed",
        TextKey::InfoXvpStatus => "XVP status",

        TextKey::EncPreferOn => "Prefer Encrypted (PreferOn)",
        TextKey::EncAlwaysMaximum => "Always Maximum",
        TextKey::EncPreferOff => "Prefer Unencrypted (PreferOff)",
        TextKey::EncAlwaysOff => "Unencrypted (AlwaysOff)",
        TextKey::QualityAuto => "Auto (Adaptive)",
        TextKey::QualityHigh => "High",
        TextKey::QualityMedium => "Medium",
        TextKey::QualityLow => "Low",
        TextKey::QualityCustom => "Custom",
        TextKey::ScaleFit => "Scale to Fit",
        TextKey::ScaleActual => "Actual Size (100%)",
        TextKey::ScaleFill => "Aspect Fill",
        TextKey::CursorRemote => "Remote Cursor",
        TextKey::CursorDot => "Dot + Remote",
        TextKey::CursorLocal => "Local OS Arrow",
        TextKey::PresetAuto => "Auto (Tight / ZRLE / CopyRect / Hextile)",
        TextKey::PresetTight => "Tight + JPEG (Pure Rust)",
        TextKey::PresetZrle => "ZRLE (64x64 Tiled Zlib)",
        TextKey::PresetZlib => "Zlib (Persistent Stream)",
        TextKey::PresetTrle => "TRLE (Tiled RLE)",
        TextKey::PresetHextile => "Hextile",
        TextKey::PresetRre => "RRE",
        TextKey::PresetCopyRect => "CopyRect + Raw",
        TextKey::PresetRaw => "Raw (Uncompressed)",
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
            assert_ne!(tr(loc, TextKey::AboutTitle), "");
            assert_ne!(tr(loc, TextKey::SettingsTitle), "");
        }
    }
}
