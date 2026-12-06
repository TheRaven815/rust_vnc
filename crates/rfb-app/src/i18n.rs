//! Bilingual localization (`tr_TR` + `en_US` with `en_US` fallback — P4.1.4).

/// Supported UI locales (`tr_TR` and `en_US`, falling back to `en_US` for unknown locales).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    /// Turkish (`tr_TR`).
    #[default]
    Tr,
    /// English (`en_US` — fallback).
    En,
}

impl Locale {
    /// Detects initial locale from standard environment variables (`RUSTVNC_LANG`, `LC_ALL`,
    /// `LANG`) with `en_US` fallback for unsupported locales.
    #[must_use]
    pub fn detect() -> Self {
        for var in ["RUSTVNC_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                let lower = val.to_ascii_lowercase();
                if lower.starts_with("tr") {
                    return Self::Tr;
                }
                if !lower.is_empty() {
                    return Self::En;
                }
            }
        }
        // Default to Turkish on this workspace while offering 1-click toggle to English.
        Self::Tr
    }

    /// Short ISO tag (`tr_TR` / `en_US`).
    #[must_use]
    #[allow(dead_code)]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Tr => "tr_TR",
            Self::En => "en_US",
        }
    }

    /// Short display badge (`TR` / `EN`).
    #[must_use]
    pub const fn short_label(self) -> &'static str {
        match self {
            Self::Tr => "TR",
            Self::En => "EN",
        }
    }

    /// Resolves a bilingual `(tr, en)` pair for the active locale.
    #[must_use]
    pub const fn pick(self, tr: &'static str, en: &'static str) -> &'static str {
        match self {
            Self::Tr => tr,
            Self::En => en,
        }
    }
}

/// Convenience helper selecting Turkish or English copy for `locale`.
#[must_use]
pub const fn t(locale: Locale, tr: &'static str, en: &'static str) -> &'static str {
    locale.pick(tr, en)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_picks_correct_language_and_codes() {
        assert_eq!(Locale::Tr.code(), "tr_TR");
        assert_eq!(Locale::En.code(), "en_US");
        assert_eq!(t(Locale::Tr, "Bağlan", "Connect"), "Bağlan");
        assert_eq!(t(Locale::En, "Bağlan", "Connect"), "Connect");
    }
}
