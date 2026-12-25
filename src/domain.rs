use chrono::{DateTime, Datelike, Utc};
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
    // Call context (migration 0011). A real meeting platform can carry a fake participant, so
    // what matters is what was *asked* on the call, not how convincing the face looked.
    // Asked to allow remote control or install a remote-access tool (AnyDesk, TeamViewer, ...).
    RemoteControl => "REMOTE_CONTROL",
    // Asked to share the screen. Routine in live-coding interviews: recorded, not scored alone.
    ScreenShare => "SCREEN_SHARE",
    // The other requests in this report were made during a video call (or right after it).
    DuringCall => "DURING_CALL",
    // Pushed into a call without notice or with urgency ("jump on a call now").
    UnscheduledCall => "UNSCHEDULED_CALL",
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
    /// Case review (voting on a verdict and reopening a closed case for re-review) is the
    /// analysts' job alone. An admin manages the system (rules, IOCs, jobs, audit logs) and
    /// reads cases, but does not judge them: whoever can see the audit log and change the rules
    /// should not also be a vote, and reopening is a reviewer's call, not a manager's.
    pub fn require_reviewer(self) -> Result<(), AppError> {
        if self == Role::Analyst {
            Ok(())
        } else {
            Err(AppError::denied(
                "only analysts review cases: admins can neither vote nor reopen a case",
            ))
        }
    }

    pub fn is_reviewer(self) -> bool {
        self == Role::Analyst
    }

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
    /// Domain of the e-mail address the contact wrote from (`recruiter@acme-corp.com` →
    /// `acme-corp.com`). Only the domain is kept: a full address may be sent for convenience, but
    /// the part before `@` is dropped on input (see [`CreateReport::normalize`]).
    #[serde(default)]
    pub sender_email_domain: Option<String>,
    /// The official domain of the company the contact claims to work for, as stated by the
    /// contact (signature, profile) or looked up by the reporter.
    #[serde(default)]
    pub claimed_company_domain: Option<String>,
    /// Where `claimed_company_domain` came from. A domain the contact named proves nothing on its
    /// own (an attacker names their own look-alike); one the reporter looked up on the company's
    /// official site does. Shown in the evidence of the identity rules; it does not change scores.
    #[serde(default)]
    pub claimed_company_domain_source: Option<DomainSource>,
}

text_enum!(
    /// Provenance of `claimed_company_domain`: `VERIFIED` = the reporter checked it on the
    /// company's official website; `CONTACT` = as stated by the contact (signature, profile,
    /// message).
    DomainSource {
        Verified => "VERIFIED",
        Contact => "CONTACT",
    }
);

/// The domain of an e-mail address or a bare domain, normalised like rule domain lists.
/// `None` for empty input; `Err` for something that is not a domain.
fn domain_field(raw: &Option<String>, field: &str) -> Result<Option<String>, AppError> {
    let Some(raw) = raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > 320 {
        return Err(AppError::bad_request(format!(
            "snapshot.{field} is too long"
        )));
    }
    let domain = raw.rsplit_once('@').map_or(raw, |(_, d)| d);
    crate::detection::normalize_domain(domain)
        .map(Some)
        .ok_or_else(|| AppError::bad_request(format!("snapshot.{field} must be a domain")))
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
    /// The conversation, filed together with the report (in order). Stored like
    /// `POST /reports/:id/messages`, but before the first evaluation, so that evaluation already
    /// sees it (a member cannot ask for a reassessment).
    #[serde(default)]
    pub messages: Vec<NewMessage>,
}

/// Most messages one report may hold (the report form and `POST /reports/:id/messages` alike).
pub const MAX_MESSAGES_PER_REPORT: usize = 200;

/// One message of the reported conversation.
#[derive(Debug, Clone, Deserialize)]
pub struct NewMessage {
    /// `INBOUND` (from the contact, the default) or `OUTBOUND` (from the reporter).
    #[serde(default = "inbound")]
    pub direction: String,
    pub body: String,
    pub sent_at: Option<DateTime<Utc>>,
}

fn inbound() -> String {
    "INBOUND".to_string()
}

impl NewMessage {
    /// Checks the fields and upper-cases the direction.
    pub fn normalize(&mut self) -> Result<(), AppError> {
        self.direction = self.direction.trim().to_uppercase();
        if self.direction != "INBOUND" && self.direction != "OUTBOUND" {
            return Err(AppError::bad_request(
                "direction must be INBOUND or OUTBOUND",
            ));
        }
        check_text_bounds(&self.body, "body", 1, 10_000)?;
        check_time(self.sent_at, "sent_at")?;
        self.body = crate::redact::redact(&self.body);
        Ok(())
    }
}

/// Validates a bounded text field: rejects NUL bytes, checks character count (with an O(1) byte
/// pre-check so multi-megabyte payloads never scan characters), and checks optional emptiness.
pub(crate) fn check_text_bounds(
    raw: &str,
    field: &str,
    min_chars: usize,
    max_chars: usize,
) -> Result<(), AppError> {
    if raw.contains('\0') {
        return Err(AppError::bad_request(format!(
            "{field} contains invalid characters"
        )));
    }
    let trimmed = raw.trim();
    if min_chars > 0 && trimmed.is_empty() {
        return Err(AppError::bad_request(format!(
            "{field} must be {min_chars}-{max_chars} characters"
        )));
    }
    let len_chars = if raw.len() > max_chars.saturating_mul(4) {
        max_chars + 1
    } else {
        raw.chars().count()
    };
    if len_chars < min_chars || len_chars > max_chars {
        return Err(AppError::bad_request(if min_chars > 0 {
            format!("{field} must be {min_chars}-{max_chars} characters")
        } else {
            format!("{field} must be at most {max_chars} characters")
        }));
    }
    Ok(())
}

/// Refuses dates no real event has. Parsing accepts years the database cannot store, which would
/// otherwise surface as an internal error.
pub(crate) fn check_time(t: Option<DateTime<Utc>>, field: &str) -> Result<(), AppError> {
    if t.is_some_and(|t| !(1900..=9999).contains(&t.year())) {
        return Err(AppError::bad_request(format!("{field} is out of range")));
    }
    Ok(())
}

impl CreateReport {
    pub fn validate(&self) -> Result<(), AppError> {
        check_time(self.first_contact_at, "first_contact_at")?;
        check_time(
            self.snapshot.account_created_at,
            "snapshot.account_created_at",
        )?;
        check_text_bounds(&self.handle, "handle", 1, 300)?;
        if self.handle.chars().any(char::is_control) {
            return Err(AppError::bad_request("handle contains invalid characters"));
        }
        if normalize_handle(&self.handle).is_empty() {
            return Err(AppError::bad_request("handle must not be empty"));
        }
        check_text_bounds(&self.summary, "summary", 1, 5000)?;
        if let Some(u) = self
            .profile_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            check_text_bounds(u, "profile_url", 1, 2048)?;
            if u.chars().any(char::is_control) {
                return Err(AppError::bad_request(
                    "profile_url contains invalid characters",
                ));
            }
            let ok = url::Url::parse(u)
                .ok()
                .is_some_and(|p| matches!(p.scheme(), "http" | "https") && p.host_str().is_some());
            if !ok {
                return Err(AppError::bad_request("profile_url must be an http(s) url"));
            }
        }
        if let Some(a) = self.action_taken.as_deref() {
            check_text_bounds(a, "action_taken", 0, 2000)?;
        }
        if self.urls.len() > 20 {
            return Err(AppError::bad_request("at most 20 urls"));
        }
        for u in &self.urls {
            check_text_bounds(u, "url", 1, 2048)?;
            if u.chars().any(char::is_control) {
                return Err(AppError::bad_request("url contains invalid characters"));
            }
        }
        if self.request_types.len() > 16 {
            return Err(AppError::bad_request("too many request_types"));
        }
        if let Some(b) = self.snapshot.bio_text.as_deref() {
            check_text_bounds(b, "snapshot.bio_text", 0, 5000)?;
        }
        for (val, name) in [
            (
                self.snapshot.claimed_company.as_deref(),
                "snapshot.claimed_company",
            ),
            (
                self.snapshot.claimed_title.as_deref(),
                "snapshot.claimed_title",
            ),
            (
                self.snapshot.claimed_location.as_deref(),
                "snapshot.claimed_location",
            ),
        ] {
            if let Some(s) = val {
                check_text_bounds(s, name, 0, 300)?;
            }
        }
        if let Some(h) = self.snapshot.profile_image_hash.as_deref() {
            check_text_bounds(h, "snapshot.profile_image_hash", 0, 256)?;
            if h.chars().any(char::is_control) {
                return Err(AppError::bad_request(
                    "snapshot.profile_image_hash contains invalid characters",
                ));
            }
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

    /// Validates the report and normalises the sender-identity fields in place:
    /// both domains are reduced to their normalised domain (never the full address), and for an
    /// `EMAIL` contact the sender domain defaults to the domain of the handle.
    pub fn normalize(&mut self) -> Result<(), AppError> {
        self.validate()?;
        if self.messages.len() > MAX_MESSAGES_PER_REPORT {
            return Err(AppError::bad_request(format!(
                "at most {MAX_MESSAGES_PER_REPORT} messages"
            )));
        }
        for m in &mut self.messages {
            m.normalize()?;
        }
        self.profile_url = self
            .profile_url
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.action_taken = self
            .action_taken
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        // Resident registration and card numbers are never stored, whichever client sent them.
        use crate::redact::redact;
        self.summary = redact(&self.summary);
        self.action_taken = self.action_taken.as_deref().map(redact);
        for field in [
            &mut self.snapshot.bio_text,
            &mut self.snapshot.claimed_company,
            &mut self.snapshot.claimed_title,
            &mut self.snapshot.claimed_location,
        ] {
            *field = field.as_deref().map(redact);
        }
        self.snapshot.profile_image_hash = self
            .snapshot
            .profile_image_hash
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.urls = self
            .urls
            .iter()
            .map(|u| refang(u.trim()))
            .filter(|u| !u.is_empty())
            .collect();
        if self.snapshot.sender_email_domain.is_none() && self.platform == Platform::Email {
            if let Some((_, d)) = self.handle.trim().rsplit_once('@') {
                self.snapshot.sender_email_domain = Some(d.to_string());
            }
        }
        self.snapshot.sender_email_domain =
            domain_field(&self.snapshot.sender_email_domain, "sender_email_domain")?;
        self.snapshot.claimed_company_domain = domain_field(
            &self.snapshot.claimed_company_domain,
            "claimed_company_domain",
        )?;
        if self.snapshot.claimed_company_domain_source.is_some()
            && self.snapshot.claimed_company_domain.is_none()
        {
            return Err(AppError::bad_request(
                "snapshot.claimed_company_domain_source needs snapshot.claimed_company_domain",
            ));
        }
        Ok(())
    }

    /// Explicit urls plus any http(s) urls in the summary and the messages, de-duplicated.
    pub fn all_urls(&self) -> Vec<String> {
        let mut urls = self.urls.clone();
        urls.extend(extract_urls(&self.summary));
        for m in &self.messages {
            urls.extend(extract_urls(&m.body));
        }
        urls.sort();
        urls.dedup();
        urls
    }
}

/// Characters that render as nothing (or as a blank), or reorder the text around them. They carry
/// no meaning in a handle, a link or a keyword, and serve to make two different strings look alike.
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}'                    // soft hyphen
        | '\u{034F}'                  // combining grapheme joiner
        | '\u{061C}'                  // Arabic letter mark
        | '\u{115F}' | '\u{1160}'     // Hangul fillers
        | '\u{17B4}' | '\u{17B5}'     // Khmer inherent vowels
        | '\u{180B}'..='\u{180F}'     // Mongolian selectors, vowel separator
        | '\u{200B}'..='\u{200F}'     // zero-width space/joiners, LRM/RLM
        | '\u{202A}'..='\u{202E}'     // bidi embedding/override
        | '\u{2060}'..='\u{206F}'     // word joiner, invisible operators, bidi isolates
        | '\u{2800}'                  // blank Braille pattern
        | '\u{3164}' | '\u{FFA0}'     // Hangul fillers
        | '\u{FE00}'..='\u{FE0F}'     // variation selectors
        | '\u{FEFF}'                  // BOM / zero-width no-break space
        | '\u{E0000}'..='\u{E0FFF}') // tag characters, more variation selectors
}

/// Canonical handle: what the `(platform, handle)` key and the indicator list compare. Invisible characters are
/// dropped, so a copy of a listed handle with one inside is still the listed handle.
pub fn normalize_handle(handle: &str) -> String {
    let visible: String = handle.chars().filter(|c| !is_invisible(*c)).collect();
    visible
        .trim()
        .trim_start_matches('@')
        .trim_end_matches('/')
        .to_lowercase()
}

/// Undoes "defanging": careful reporters and threat lists write `hxxps://evil[.]example` so that
/// nobody clicks it. Without this, exactly those links would skip every domain check.
pub(crate) fn refang(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    'next: while let Some(c) = rest.chars().next() {
        for (mark, plain) in [
            ("hxxps", "https"),
            ("hxxp", "http"),
            ("[://]", "://"),
            ("[:]", ":"),
            ("[.]", "."),
            ("(.)", "."),
            ("{.}", "."),
            ("[dot]", "."),
            ("(dot)", "."),
        ] {
            let found = rest
                .get(..mark.len())
                .is_some_and(|h| h.eq_ignore_ascii_case(mark));
            if found {
                out.push_str(plain);
                rest = &rest[mark.len()..];
                continue 'next;
            }
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Length of the `http://` / `https://` that `s` starts with, in any letter case.
fn scheme_len(s: &[u8]) -> Option<usize> {
    [&b"https://"[..], b"http://"]
        .into_iter()
        .find(|p| s.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p)))
        .map(<[u8]>::len)
}

/// Hangul, kana and CJK ideographs: scripts that are written right after a link without a space.
fn is_cjk(c: char) -> bool {
    matches!(c,
        '\u{1100}'..='\u{11FF}'
        | '\u{3040}'..='\u{30FF}'
        | '\u{3130}'..='\u{318F}'
        | '\u{3400}'..='\u{9FFF}'
        | '\u{AC00}'..='\u{D7A3}')
}

/// The first http(s) link in `text`, wherever it starts: people write `링크:https://…`,
/// `받으세요(https://…)입니다` and `[문서](https://…)`, so a link need not follow a space.
/// Returns the link and the rest of the text. A link ends at white space, a quote, an angle or CJK
/// bracket, a closing bracket it did not open, or a comma/semicolon that another link follows.
/// Particles stuck to the host (`https://example.org에서`) are not part of it: no top-level domain
/// mixes ASCII and CJK letters.
pub(crate) fn next_url(text: &str) -> Option<(&str, &str)> {
    let bytes = text.as_bytes();
    let mut from = 0;
    loop {
        let (start, scheme) =
            (from..bytes.len()).find_map(|i| scheme_len(&bytes[i..]).map(|n| (i, n)))?;
        let body = start + scheme;
        let (mut round, mut square) = (0u32, 0u32);
        let mut in_host = true;
        // Whether the current host label (or port) began with an ASCII letter or digit.
        let mut ascii_label = None;
        let mut end = text.len();
        for (i, c) in text[body..].char_indices() {
            let at = body + i;
            let stop = match c {
                '(' => {
                    round += 1;
                    false
                }
                '[' => {
                    square += 1;
                    false
                }
                ')' if round > 0 => {
                    round -= 1;
                    false
                }
                ']' if square > 0 => {
                    square -= 1;
                    false
                }
                ')' | ']' | '<' | '>' | '"' | '`' => true,
                ',' | ';' => scheme_len(&bytes[at + 1..]).is_some(),
                '\u{3001}' | '\u{3002}' | '\u{3008}'..='\u{3011}' | '\u{3014}'..='\u{301B}' => true,
                '\u{201C}' | '\u{201D}' | '\u{2018}' | '\u{2019}' => true,
                '\u{FF08}' | '\u{FF09}' | '\u{FF0C}' | '\u{FF1B}' => true,
                c => c.is_whitespace() || c.is_control(),
            };
            if stop {
                end = at;
                break;
            }
            if in_host {
                match c {
                    '/' | '?' | '#' | '\\' => in_host = false,
                    '.' | '@' => ascii_label = None,
                    c if ascii_label == Some(true) && is_cjk(c) => {
                        // Only the last label may be cut: `shop가.example` is one host.
                        let label_ends = text[at..]
                            .find(|c: char| !(is_cjk(c) || c.is_ascii_alphanumeric() || c == '-'))
                            .map(|n| &text[at + n..]);
                        let more_labels = label_ends.is_some_and(|r| {
                            r.strip_prefix('.')
                                .and_then(|r| r.chars().next())
                                .is_some_and(char::is_alphanumeric)
                        });
                        if !more_labels {
                            end = at;
                            break;
                        }
                        ascii_label = Some(false);
                    }
                    c => {
                        ascii_label.get_or_insert(c.is_ascii_alphanumeric());
                    }
                }
            }
        }
        let url = text[start..end]
            .trim_end_matches(['.', ',', ';', ':', '!', '?', '\'', '*', '_', '~', '|']);
        if url.len() > scheme {
            return Some((url, &text[end..]));
        }
        from = body;
    }
}

/// Every http(s) link in free text, with the scheme in lower case (see [`next_url`]). Defanged
/// links count too (see [`refang`]).
pub fn extract_urls(text: &str) -> Vec<String> {
    let visible: String = text.chars().filter(|c| !is_invisible(*c)).collect();
    let visible = refang(&visible);
    let mut rest = visible.as_str();
    let mut urls = Vec::new();
    while let Some((url, after)) = next_url(rest) {
        let n = scheme_len(url.as_bytes()).unwrap_or(0);
        urls.push(url[..n].to_ascii_lowercase() + &url[n..]);
        rest = after;
    }
    urls
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(platform: &str, handle: &str, snapshot: serde_json::Value) -> CreateReport {
        serde_json::from_value(serde_json::json!({
            "platform": platform, "handle": handle, "channel": "EMAIL",
            "summary": "contact", "snapshot": snapshot,
        }))
        .unwrap()
    }

    #[test]
    fn sender_identity_keeps_only_the_domain() {
        let mut r = report(
            "LINKEDIN",
            "someone",
            serde_json::json!({
                "sender_email_domain": "Jane.Doe@Acme-Corp.com",
                "claimed_company_domain": "https://www.acme-corp.com/",
            }),
        );
        r.normalize().unwrap();
        assert_eq!(
            r.snapshot.sender_email_domain.as_deref(),
            Some("acme-corp.com")
        );
        assert_eq!(
            r.snapshot.claimed_company_domain.as_deref(),
            Some("www.acme-corp.com")
        );
        // the local part never survives normalisation
        assert!(!format!("{:?}", r.snapshot).contains("jane"));
    }

    #[test]
    fn email_contacts_take_the_sender_domain_from_the_handle() {
        let mut r = report("EMAIL", "hr@acme-c0rp.com", serde_json::json!({}));
        r.normalize().unwrap();
        assert_eq!(
            r.snapshot.sender_email_domain.as_deref(),
            Some("acme-c0rp.com")
        );
        // an explicit value wins, and other platforms are not guessed from the handle
        let mut r = report("LINKEDIN", "a@b.example", serde_json::json!({}));
        r.normalize().unwrap();
        assert_eq!(r.snapshot.sender_email_domain, None);
    }

    #[test]
    fn invalid_sender_identity_is_rejected() {
        for bad in ["not a domain", "jane@", "acmecom", "@"] {
            let mut r = report(
                "LINKEDIN",
                "someone",
                serde_json::json!({ "sender_email_domain": bad }),
            );
            assert!(r.normalize().is_err(), "{bad} should be rejected");
        }
        let mut blank = report(
            "LINKEDIN",
            "someone",
            serde_json::json!({ "claimed_company_domain": "  " }),
        );
        blank.normalize().unwrap();
        assert_eq!(blank.snapshot.claimed_company_domain, None);
    }

    #[test]
    fn claimed_domain_source_is_validated() {
        let mut ok = report(
            "LINKEDIN",
            "someone",
            serde_json::json!({ "claimed_company_domain": "acme.com", "claimed_company_domain_source": "VERIFIED" }),
        );
        ok.normalize().unwrap();
        assert_eq!(
            ok.snapshot.claimed_company_domain_source,
            Some(DomainSource::Verified)
        );
        // a source without a domain is meaningless
        let mut orphan = report(
            "LINKEDIN",
            "someone",
            serde_json::json!({ "claimed_company_domain_source": "CONTACT" }),
        );
        assert!(orphan.normalize().is_err());
        // unknown values are rejected when the request is parsed
        assert!(serde_json::from_value::<CreateReport>(serde_json::json!({
            "platform": "LINKEDIN", "handle": "x", "channel": "EMAIL", "summary": "s",
            "snapshot": { "claimed_company_domain": "acme.com", "claimed_company_domain_source": "TRUST_ME" },
        }))
        .is_err());
    }

    #[test]
    fn handle_is_normalised() {
        assert_eq!(normalize_handle("  @Some-Handle/ "), "some-handle");
    }

    #[test]
    fn urls_are_extracted_from_free_text() {
        let urls = extract_urls("clone https://example.org/a/b.git, then see (HTTP://x.test/y).");
        assert_eq!(urls, vec!["https://example.org/a/b.git", "http://x.test/y"]);
    }

    #[test]
    fn invisible_characters_do_not_make_a_new_handle() {
        for h in [
            "evil\u{200b}-hr",
            "@evil-hr\u{202e}",
            "\u{feff}evil-hr\u{3164}",
            "\u{200b}@evil-hr",
            "evil\u{e0068}-hr",
        ] {
            assert_eq!(normalize_handle(h), "evil-hr", "{h:?}");
        }
        assert_eq!(normalize_handle("홍길동"), "홍길동");
        assert!(
            report("LINKEDIN", "\u{200b}\u{3164}", serde_json::json!({}))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn urls_are_found_without_a_space_around_them() {
        let one = |s: &str| {
            let u = extract_urls(s);
            assert_eq!(u.len(), 1, "{s:?} -> {u:?}");
            u[0].clone()
        };
        for s in [
            "링크:https://evil.test/a",
            "여기서 받으세요(https://evil.test/a)입니다",
            "[문서](https://evil.test/a)",
            "<a href=\"https://evil.test/a\">x</a>",
            "「https://evil.test/a」에서",
            "Link=HTTPS://evil.test/a",
            "**https://evil.test/a**",
            "https:\u{ad}//ev\u{200b}il.test/a",
            "\u{2060}https://evil.test/a\u{202c}",
        ] {
            assert_eq!(one(s), "https://evil.test/a", "{s:?}");
        }
        // A particle after the host or the port is not part of the host.
        assert_eq!(one("https://evil.test에서 받으세요"), "https://evil.test");
        assert_eq!(one("https://evil.test:8443으로"), "https://evil.test:8443");
        // Hosts, paths and brackets that do belong to the link stay.
        for s in [
            "https://한글.한국/",
            "https://shop가.example/x",
            "https://en.wikipedia.org/wiki/A_(b)",
            "https://blog.example/글/제목",
            "http://[::1]:8080/x",
            "https://a.example/?u=https://b.example/",
        ] {
            assert_eq!(one(s), s);
        }
        assert_eq!(
            extract_urls("https://a.test/x,https://b.test/y;http://c.test"),
            ["https://a.test/x", "https://b.test/y", "http://c.test"]
        );
        assert!(extract_urls("https:// http://. see http and https").is_empty());
        // Linear in the length of the text, whatever it is made of.
        let start = std::time::Instant::now();
        for s in [
            "https://",
            "https://a가",
            "https://a,",
            "http",
            "https://([",
        ] {
            extract_urls(&s.repeat(100_000));
        }
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }

    #[test]
    fn defanged_links_are_read() {
        for s in [
            "hxxps://evil[.]test/a",
            "HXXPS[://]evil(.)test/a 조심하세요",
            "https[:]//evil[dot]test/a",
        ] {
            assert_eq!(extract_urls(s), ["https://evil.test/a"], "{s:?}");
        }
        assert_eq!(refang("가[나] (주) 3.5 [1] hxx"), "가[나] (주) 3.5 [1] hxx");
        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.urls = vec![" hxxp://evil[.]test ".into()];
        r.normalize().unwrap();
        assert_eq!(r.urls, ["http://evil.test"]);
    }

    #[test]
    fn report_bounds_reject_oversized_nul_and_bad_profile_urls() {
        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.profile_url = Some("javascript:alert(1)".into());
        assert!(r.normalize().is_err());

        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.snapshot.profile_image_hash = Some("a".repeat(300));
        assert!(r.normalize().is_err());

        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.summary = "hello\0world".into();
        assert!(r.normalize().is_err());

        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.urls = vec!["https://example.com/".to_string() + &"a".repeat(2100)];
        assert!(r.normalize().is_err());

        let mut r = report("LINKEDIN", "someone", serde_json::json!({}));
        r.summary = "가".repeat(5000);
        r.profile_url = Some("  https://linkedin.com/in/someone  ".into());
        r.normalize().unwrap();
        assert_eq!(
            r.profile_url.as_deref(),
            Some("https://linkedin.com/in/someone")
        );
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
        assert!(Role::Analyst.require_reviewer().is_ok());
        assert!(Role::Admin.require_reviewer().is_err());
        assert!(Role::Member.require_reviewer().is_err());
    }
}
