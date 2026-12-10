//! Interface language for the desktop application.
//!
//! Two locales exist: English (`en`, the default and the fallback) and Polish (`pl`). A locale tag
//! resolves to Polish exactly when its primary language subtag is `pl`; everything else is English.
//!
//! Scope: only human-facing interface text is translated. Text meant for AI agents (MCP tool
//! descriptions and results, generated agent instructions), audit records, log lines and
//! identifiers stay in English regardless of the locale, so this crate must not be used for them.
//!
//! English strings are the source and the Polish catalogue is a translation: a key missing in
//! Polish falls back to English, and a key missing everywhere resolves to the key itself.

use std::collections::HashMap;
use std::sync::OnceLock;

/// Interface locale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Locale {
    #[default]
    En,
    Pl,
}

impl Locale {
    /// Short tag used across the Rust/UI boundary: `"en"` or `"pl"`.
    pub fn as_tag(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Pl => "pl",
        }
    }

    /// Resolves a locale tag. The result is `Pl` exactly when the primary language subtag is `pl`
    /// (case-insensitive; `-` or `_` as separator; a `.encoding` or `@modifier` suffix is ignored).
    /// Everything else, including `C`, `POSIX`, `C.UTF-8`, an empty string and look-alikes such as
    /// `plt_XX`, resolves to `En`.
    pub fn from_tag(tag: &str) -> Locale {
        let base = tag.trim().split(['.', '@']).next().unwrap_or("");
        let primary = base.split(['-', '_']).next().unwrap_or("");
        if primary.eq_ignore_ascii_case("pl") {
            Locale::Pl
        } else {
            Locale::En
        }
    }
}

/// Asks the operating system for the user's locale and resolves it; English when unknown.
///
/// The lookup is done by the `sys-locale` crate (0.3), which reads:
/// - Linux and other Unix: the environment variables `LANGUAGE` (first entry), `LC_ALL`,
///   `LC_MESSAGES` and `LANG`, in that order of precedence, skipping empty ones;
/// - Windows: `GetUserPreferredUILanguages` (the user's preferred UI language list), first entry;
/// - macOS: `CFLocaleCopyPreferredLanguages` (the system preferred language list), first entry.
pub fn detect() -> Locale {
    sys_locale::get_locale()
        .map(|tag| Locale::from_tag(&tag))
        .unwrap_or_default()
}

type Catalogue = HashMap<String, String>;

const EN_JSON: &str = include_str!("../locales/en.json");
const PL_JSON: &str = include_str!("../locales/pl.json");

fn parse(json: &str) -> Catalogue {
    serde_json::from_str(json).expect("embedded catalogue must be a flat string map")
}

fn catalogue(locale: Locale) -> &'static Catalogue {
    static EN: OnceLock<Catalogue> = OnceLock::new();
    static PL: OnceLock<Catalogue> = OnceLock::new();
    match locale {
        Locale::En => EN.get_or_init(|| parse(EN_JSON)),
        Locale::Pl => PL.get_or_init(|| parse(PL_JSON)),
    }
}

/// Looks up `key` in the catalogue of `locale`, falling back to English and then to the key itself.
pub fn t(locale: Locale, key: &str) -> &str {
    lookup(catalogue(locale), catalogue(Locale::En), key)
}

fn lookup<'a>(primary: &'a Catalogue, fallback: &'a Catalogue, key: &'a str) -> &'a str {
    primary
        .get(key)
        .or_else(|| fallback.get(key))
        .map(String::as_str)
        .unwrap_or(key)
}

/// Like [`t`], and replaces each `{name}` placeholder with the matching value from `args`.
/// Placeholders without a value are left as they are.
pub fn t_args(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    let mut out = t(locale, key).to_string();
    for (name, value) in args {
        out = out.replace(&format!("{{{name}}}"), value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn tag_resolution_table() {
        let polish = ["pl", "pl-PL", "pl_PL", "pl_PL.UTF-8", "PL_pl", "pl_PL@euro", "PL", "pl.UTF-8", "pl-Latn-PL"];
        for tag in polish {
            assert_eq!(Locale::from_tag(tag), Locale::Pl, "{tag:?} should be Polish");
        }
        let english = [
            "en", "en-US", "en_US.UTF-8", "de_DE.UTF-8", "C", "POSIX", "C.UTF-8", "", "plt_XX", "pls", "p", "p_PL",
            "fr-PL", "_pl", "-pl", "ceb",
        ];
        for tag in english {
            assert_eq!(Locale::from_tag(tag), Locale::En, "{tag:?} should be English");
        }
    }

    #[test]
    fn tags() {
        assert_eq!(Locale::En.as_tag(), "en");
        assert_eq!(Locale::Pl.as_tag(), "pl");
        assert_eq!(Locale::default(), Locale::En);
    }

    #[test]
    fn lookup_per_locale() {
        assert_eq!(t(Locale::En, "login.required"), "Login required");
        assert_eq!(t(Locale::Pl, "login.required"), "Wymagane logowanie");
    }

    #[test]
    fn unknown_key_returns_key() {
        assert_eq!(t(Locale::Pl, "no.such.key"), "no.such.key");
        assert_eq!(t(Locale::En, "no.such.key"), "no.such.key");
    }

    #[test]
    fn missing_polish_key_falls_back_to_english() {
        // Exercise the fallback chain with a synthetic Polish catalogue lacking a key.
        let pl: Catalogue = [("a".to_string(), "pl-a".to_string())].into();
        let en: Catalogue = [("a".to_string(), "en-a".to_string()), ("b".to_string(), "en-b".to_string())].into();
        assert_eq!(lookup(&pl, &en, "a"), "pl-a");
        assert_eq!(lookup(&pl, &en, "b"), "en-b");
        assert_eq!(lookup(&pl, &en, "c"), "c");
    }

    #[test]
    fn placeholder_substitution() {
        assert_eq!(t_args(Locale::En, "session.held_by_agent", &[("name", "claude-1")]), "Held by agent claude-1");
        assert_eq!(t_args(Locale::Pl, "session.held_by_agent", &[("name", "claude-1")]), "Zajęta przez agenta claude-1");
        assert_eq!(t_args(Locale::En, "session.held_by_agent", &[]), "Held by agent {name}");
    }

    #[test]
    fn catalogues_have_identical_keys() {
        let en: BTreeSet<_> = catalogue(Locale::En).keys().collect();
        let pl: BTreeSet<_> = catalogue(Locale::Pl).keys().collect();
        assert_eq!(en, pl);
    }
}
