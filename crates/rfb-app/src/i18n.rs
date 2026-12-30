//! Texts of the user interface in Turkish and English.
//!
//! Every text is written where it is shown, as `t(locale, "Türkçe", "English")`.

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

    /// Used for languages without a translation.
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

    /// Native display name shown in the Settings language selector.
    #[must_use]
    pub const fn native_name(self) -> &'static str {
        match self {
            Self::Tr => "Türkçe",
            Self::En => "English",
        }
    }

    /// Returns the text for this language.
    #[must_use]
    pub const fn pick(self, tr_text: &'static str, en_text: &'static str) -> &'static str {
        match self {
            Self::Tr => tr_text,
            Self::En => en_text,
        }
    }
}

/// Returns the text for `locale`.
#[must_use]
pub const fn t(locale: Locale, tr_text: &'static str, en_text: &'static str) -> &'static str {
    locale.pick(tr_text, en_text)
}

/// Localized display label for [`ThemePreference`].
#[must_use]
pub const fn theme_label(locale: Locale, pref: ThemePreference) -> &'static str {
    match pref {
        ThemePreference::System => t(locale, "Sistem", "System"),
        ThemePreference::Dark => t(locale, "Koyu", "Dark"),
        ThemePreference::Light => t(locale, "Açık", "Light"),
    }
}

/// Localized display label for [`EncryptionLevel`].
#[must_use]
pub const fn encryption_label(locale: Locale, level: EncryptionLevel) -> &'static str {
    match level {
        EncryptionLevel::PreferOn => t(locale, "Mümkünse şifreli", "Encrypted when possible"),
        EncryptionLevel::AlwaysMaximum => t(
            locale,
            "Yalnızca en güçlü şifreleme",
            "Strongest encryption only",
        ),
        EncryptionLevel::PreferOff => t(locale, "Mümkünse şifresiz", "Unencrypted when possible"),
        EncryptionLevel::AlwaysOff => t(locale, "Yalnızca şifresiz", "Unencrypted only"),
    }
}

/// Localized display label for [`QualityMode`].
#[must_use]
pub const fn quality_label(locale: Locale, mode: QualityMode) -> &'static str {
    match mode {
        QualityMode::Auto => t(locale, "Otomatik", "Automatic"),
        QualityMode::High => t(locale, "Yüksek", "High"),
        QualityMode::Medium => t(locale, "Orta", "Medium"),
        QualityMode::Low => t(locale, "Düşük", "Low"),
    }
}

/// Localized display label for [`ScalingMode`].
#[must_use]
pub fn scaling_label(locale: Locale, mode: ScalingMode) -> String {
    match mode {
        ScalingMode::Fit => t(locale, "Pencereye sığdır", "Fit to window").to_owned(),
        ScalingMode::Actual100 => t(locale, "Gerçek boyut", "Actual size").to_owned(),
        ScalingMode::AspectFill => t(locale, "Pencereyi doldur", "Fill window").to_owned(),
        ScalingMode::Custom(z) => {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let pct = (z * 100.0).round() as u32;
            format!("{pct}%")
        }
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
    }

    #[test]
    fn all_registered_locales_have_non_empty_metadata() {
        assert!(Locale::ALL.contains(&Locale::Tr));
        assert!(Locale::ALL.contains(&Locale::En));
        for &loc in Locale::ALL {
            assert_ne!(loc.code(), "");
            assert_ne!(loc.native_name(), "");
            assert_eq!(Locale::from_code(loc.code()), Some(loc));
        }
    }
}
