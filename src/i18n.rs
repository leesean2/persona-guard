//! Language of the text the server itself writes: signal explanations, recommended actions and
//! alert messages. One deployment serves one organisation, so the language is a server setting
//! (`APP_LANG=ko|en`, default `ko`), not a per-request choice. Text already stored with an
//! assessment keeps the language it was written in; a re-assessment writes the current one.
//!
//! Detection *patterns* (the Korean and English phrases the rules look for in a conversation) are
//! not affected by this setting: a rule always matches both languages.

use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Ko,
    En,
}

impl Lang {
    /// `ko` / `en` (also `kr`, `korean`, `english`, or a locale such as `en_US.UTF-8`).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        let tag = s.split(['_', '-', '.']).next().unwrap_or("");
        match tag {
            "ko" | "kr" | "korean" => Some(Self::Ko),
            "en" | "english" => Some(Self::En),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Ko => "ko",
            Self::En => "en",
        }
    }
}

static LANG: AtomicU8 = AtomicU8::new(0);

thread_local! {
    static OVERRIDE: Cell<Option<Lang>> = const { Cell::new(None) };
}

/// Sets the server-wide language (called once at start-up).
pub fn set(lang: Lang) {
    LANG.store(lang as u8, Ordering::Relaxed);
}

pub fn current() -> Lang {
    OVERRIDE
        .with(Cell::get)
        .unwrap_or(match LANG.load(Ordering::Relaxed) {
            1 => Lang::En,
            _ => Lang::Ko,
        })
}

pub fn is_en() -> bool {
    current() == Lang::En
}

/// Runs `f` with `lang` on the current thread only. For tests, which run in parallel and must not
/// touch the server-wide setting.
pub fn with<R>(lang: Lang, f: impl FnOnce() -> R) -> R {
    let previous = OVERRIDE.with(|o| o.replace(Some(lang)));
    let out = f();
    OVERRIDE.with(|o| o.set(previous));
    out
}

/// The Korean or the English text, by the current language.
pub fn pick<'a>(ko: &'a str, en: &'a str) -> &'a str {
    if is_en() {
        en
    } else {
        ko
    }
}

/// `tr!("한국어", "English")` picks a literal; `tr!("한국어 {}", "English {}", a)` formats the one
/// that applies (the arguments are evaluated either way, so they must be cheap and side-effect free).
#[macro_export]
macro_rules! tr {
    ($ko:expr, $en:expr $(,)?) => {
        $crate::i18n::pick($ko, $en)
    };
    ($ko:literal, $en:literal, $($arg:expr),+ $(,)?) => {
        if $crate::i18n::is_en() {
            format!($en, $($arg),+)
        } else {
            format!($ko, $($arg),+)
        }
    };
}

/// Like [`tr!`] but always formats, and the arguments are optional: use it when a string only
/// needs the variables it captures (`trf!("{n}개", "{n} items")`).
#[macro_export]
macro_rules! trf {
    ($ko:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        if $crate::i18n::is_en() {
            format!($en $(, $arg)*)
        } else {
            format!($ko $(, $arg)*)
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_language_names_and_locales() {
        assert_eq!(Lang::parse("ko"), Some(Lang::Ko));
        assert_eq!(Lang::parse(" EN "), Some(Lang::En));
        assert_eq!(Lang::parse("en_US.UTF-8"), Some(Lang::En));
        assert_eq!(Lang::parse("ko-KR"), Some(Lang::Ko));
        assert_eq!(Lang::parse("fr"), None);
        assert_eq!(Lang::parse(""), None);
    }

    #[test]
    fn override_is_scoped_to_the_closure() {
        assert_eq!(with(Lang::En, || tr!("가", "a")), "a");
        assert_eq!(with(Lang::Ko, || tr!("가", "a")), "가");
        assert_eq!(with(Lang::En, || tr!("{}개", "{} items", 3)), "3 items");
    }
}
