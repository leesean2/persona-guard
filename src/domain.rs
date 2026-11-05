use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::AppError;

/// Declares a string-backed enum that serialises to the same literal Postgres uses.
/// Values are always bound as text and cast in SQL (`$1::text::platform_type`).
macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum $name {
            $( #[serde(rename = $text)] $variant ),+
        }

        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self { $( Self::$variant => $text ),+ }
            }

            pub fn parse(s: &str) -> Option<Self> {
                match s { $( $text => Some(Self::$variant), )+ _ => None }
            }
        }
    };
}

text_enum!(Platform {
    Linkedin => "LINKEDIN",
    Github => "GITHUB",
    Telegram => "TELEGRAM",
    X => "X",
    Discord => "DISCORD",
    Email => "EMAIL",
    Kakao => "KAKAO",
    Other => "OTHER",
});

text_enum!(RequestType {
    JobOffer => "JOB_OFFER",
    CodingTest => "CODING_TEST",
    Investment => "INVESTMENT",
    Collab => "COLLAB",
    FileInstall => "FILE_INSTALL",
    LinkClick => "LINK_CLICK",
    ChannelMove => "CHANNEL_MOVE",
    VideoCallAvoid => "VIDEO_CALL_AVOID",
    Other => "OTHER",
});

text_enum!(
    /// Declaration order matters: it defines `Ord` (Low < Medium < High < Critical).
    RiskLevel {
        Low => "LOW",
        Medium => "MEDIUM",
        High => "HIGH",
        Critical => "CRITICAL",
    }
);

text_enum!(CaseVerdict {
    TruePositive => "TRUE_POSITIVE",
    FalsePositive => "FALSE_POSITIVE",
    Undetermined => "UNDETERMINED",
});

text_enum!(
    /// Declaration order matters: Member < Analyst < Admin.
    Role {
        Member => "MEMBER",
        Analyst => "ANALYST",
        Admin => "ADMIN",
    }
);

impl Role {
    pub fn require(self, min: Role) -> Result<(), AppError> {
        if self >= min {
            Ok(())
        } else {
            Err(AppError::Forbidden)
        }
    }
}

/// Profile facts as observed by the reporter at report time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotInput {
    pub account_created_at: Option<DateTime<Utc>>,
    pub followers_count: Option<i32>,
    pub following_count: Option<i32>,
    pub post_count: Option<i32>,
    pub bio_text: Option<String>,
    pub claimed_company: Option<String>,
    pub claimed_title: Option<String>,
    pub claimed_location: Option<String>,
    /// Perceptual hash of the profile picture, computed client-side or by a collector.
    pub profile_image_hash: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateReport {
    pub platform: Platform,
    pub handle: String,
    pub profile_url: Option<String>,
    pub channel: Platform,
    pub first_contact_at: Option<DateTime<Utc>>,
    pub summary: String,
    #[serde(default)]
    pub request_types: Vec<RequestType>,
    #[serde(default)]
    pub attachments_received: bool,
    pub action_taken: Option<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub snapshot: SnapshotInput,
}

impl CreateReport {
    pub fn validate(&self) -> Result<(), AppError> {
        if self.handle.trim().is_empty() || self.handle.len() > 300 {
            return Err(AppError::bad_request("handle must be 1-300 characters"));
        }
        if self.summary.trim().is_empty() || self.summary.len() > 5000 {
            return Err(AppError::bad_request("summary must be 1-5000 characters"));
        }
        if self.urls.len() > 20 {
            return Err(AppError::bad_request("at most 20 urls"));
        }
        if self.request_types.len() > 16 {
            return Err(AppError::bad_request("too many request_types"));
        }
        for n in [
            self.snapshot.followers_count,
            self.snapshot.following_count,
            self.snapshot.post_count,
        ]
        .into_iter()
        .flatten()
        {
            if n < 0 {
                return Err(AppError::bad_request("counts must not be negative"));
            }
        }
        Ok(())
    }

    /// Explicit urls plus any http(s) urls mentioned in the summary, de-duplicated.
    pub fn all_urls(&self) -> Vec<String> {
        let mut urls = self.urls.clone();
        urls.extend(extract_urls(&self.summary));
        urls.sort();
        urls.dedup();
        urls
    }
}

/// Canonical form used for the `(platform, handle)` unique key.
pub fn normalize_handle(handle: &str) -> String {
    handle
        .trim()
        .trim_start_matches('@')
        .trim_end_matches('/')
        .to_lowercase()
}

pub fn extract_urls(text: &str) -> Vec<String> {
    let is_wrapper = |c: char| matches!(c, '(' | '[' | '<' | '"' | '\'');
    let is_trailing = |c: char| {
        matches!(
            c,
            '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '>' | '"' | '\''
        )
    };
    text.split_whitespace()
        .map(|t| {
            t.trim_start_matches(is_wrapper)
                .trim_end_matches(is_trailing)
        })
        .filter(|t| t.starts_with("http://") || t.starts_with("https://"))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_is_normalised() {
        assert_eq!(normalize_handle("  @Some-Handle/ "), "some-handle");
    }

    #[test]
    fn urls_are_extracted_from_free_text() {
        let urls = extract_urls("clone https://example.org/a/b.git, then see (http://x.test/y).");
        assert_eq!(urls, vec!["https://example.org/a/b.git", "http://x.test/y"]);
    }

    #[test]
    fn enums_round_trip() {
        for l in [
            RiskLevel::Low,
            RiskLevel::Medium,
            RiskLevel::High,
            RiskLevel::Critical,
        ] {
            assert_eq!(RiskLevel::parse(l.as_str()), Some(l));
        }
        assert!(RiskLevel::Critical > RiskLevel::High);
        assert!(Role::Admin > Role::Analyst && Role::Analyst > Role::Member);
        let json = serde_json::to_string(&RequestType::FileInstall).unwrap();
        assert_eq!(json, "\"FILE_INSTALL\"");
    }

    #[test]
    fn role_requirements() {
        assert!(Role::Analyst.require(Role::Member).is_ok());
        assert!(Role::Member.require(Role::Analyst).is_err());
    }
}
