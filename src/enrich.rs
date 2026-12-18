//! Optional LinkedIn profile enrichment for *reported* profiles (`LINKEDIN_ENRICH=true`, off by
//! default).
//!
//! When a report names a LinkedIn profile url, the evaluation worker can ask a profile API
//! (Monid's `sft` provider, `/free/linkedin/enrich`, by default) for the public profile behind that url and store
//! the answer in `profile_enrichments`. Evaluation then fills snapshot fields the reporter left
//! empty (title, company, location, bio, followers); what the reporter wrote always wins.
//!
//! What this deliberately does not do:
//! * search: only the url of a filed report is ever sent, so the "no lookups of accounts nobody
//!   reported" rule of the service still holds;
//! * send anything else: the request carries the canonical `https://www.linkedin.com/in/<slug>/`
//!   and nothing about the report or the reporter;
//! * block evaluation: a failed or skipped lookup is logged and the report is scored without it.
//!
//! The data comes from a third party (the API's providers), not from LinkedIn's official API.
//! Whether that is acceptable is the operator's decision; that is why it is opt-in.

use std::time::{Duration, Instant};

use anyhow::Context;
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sqlx::{PgExecutor, PgPool, Row};
use url::Url;
use uuid::Uuid;

use crate::domain::SnapshotInput;

pub const DEFAULT_API_URL: &str = "https://api.monid.ai";
pub const DEFAULT_PROVIDER: &str = "sft";
pub const DEFAULT_ENDPOINT: &str = "/free/linkedin/enrich";
/// Monid's free tier: 30 profile reads per workspace per UTC day. Past it calls are billed.
pub const DEFAULT_DAILY_LIMIT: u32 = 30;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// How long an asynchronous run is polled before the lookup is given up for this evaluation.
const POLL_BUDGET: Duration = Duration::from_secs(60);
const POLL_EVERY: Duration = Duration::from_secs(3);
const MAX_BODY: usize = 1 << 20;

const MAX_SHORT: usize = 300;
const MAX_ABOUT: usize = 4000;

#[derive(Debug, Clone)]
pub struct EnrichConfig {
    pub api_url: String,
    pub api_key: String,
    pub provider: String,
    pub endpoint: String,
    /// Lookups per UTC day (0 = no limit). Counts stored answers, so it holds across restarts
    /// and workers.
    pub daily_limit: u32,
}

impl EnrichConfig {
    /// `LINKEDIN_ENRICH*` settings. `None` unless `LINKEDIN_ENRICH=true`; any other
    /// `LINKEDIN_ENRICH_*` setting without it is an error, so a typo cannot hide that it is off.
    pub fn from(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Option<Self>> {
        let get = |k: &str| {
            get(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let enabled = match get("LINKEDIN_ENRICH")
            .map(|v| v.to_ascii_lowercase())
            .as_deref()
        {
            None | Some("false" | "0" | "no") => false,
            Some("true" | "1" | "yes") => true,
            Some(_) => anyhow::bail!("LINKEDIN_ENRICH must be true or false"),
        };
        const OTHERS: [&str; 5] = [
            "LINKEDIN_ENRICH_API_KEY",
            "LINKEDIN_ENRICH_API_URL",
            "LINKEDIN_ENRICH_PROVIDER",
            "LINKEDIN_ENRICH_ENDPOINT",
            "LINKEDIN_ENRICH_DAILY_LIMIT",
        ];
        if !enabled {
            if let Some(k) = OTHERS.iter().find(|k| get(k).is_some()) {
                anyhow::bail!("{k} is set but LINKEDIN_ENRICH is not true");
            }
            return Ok(None);
        }
        let api_key = get("LINKEDIN_ENRICH_API_KEY")
            .context("LINKEDIN_ENRICH_API_KEY is required with LINKEDIN_ENRICH=true")?;
        anyhow::ensure!(
            api_key.chars().all(|c| c.is_ascii_graphic()),
            "LINKEDIN_ENRICH_API_KEY must be printable ascii without spaces"
        );
        let api_url = get("LINKEDIN_ENRICH_API_URL").unwrap_or_else(|| DEFAULT_API_URL.into());
        api_url_ok(&api_url).context(
            "LINKEDIN_ENRICH_API_URL must be an https url (http only for a host on the internal \
             network) with no credentials, query or fragment",
        )?;
        let provider = get("LINKEDIN_ENRICH_PROVIDER").unwrap_or_else(|| DEFAULT_PROVIDER.into());
        anyhow::ensure!(
            provider.len() <= 64
                && provider
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
            "LINKEDIN_ENRICH_PROVIDER must be a provider slug"
        );
        let endpoint = get("LINKEDIN_ENRICH_ENDPOINT").unwrap_or_else(|| DEFAULT_ENDPOINT.into());
        anyhow::ensure!(
            endpoint.starts_with('/')
                && endpoint.len() <= 200
                && endpoint
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.')),
            "LINKEDIN_ENRICH_ENDPOINT must be an endpoint path such as /free/linkedin/enrich"
        );
        let daily_limit = match get("LINKEDIN_ENRICH_DAILY_LIMIT") {
            Some(v) => v.parse::<u32>().ok().filter(|n| *n <= 100_000).context(
                "LINKEDIN_ENRICH_DAILY_LIMIT must be a number between 0 (no limit) and 100000",
            )?,
            None => DEFAULT_DAILY_LIMIT,
        };
        Ok(Some(Self {
            api_url: api_url.trim_end_matches('/').to_owned(),
            api_key,
            provider,
            endpoint,
            daily_limit,
        }))
    }

    pub fn source(&self) -> String {
        format!("{}:{}", self.provider, self.endpoint)
    }
}

/// https, or http (for an internal relay); a host; no credentials, query or fragment.
pub fn api_url_ok(raw: &str) -> Option<()> {
    let u = Url::parse(raw).ok()?;
    (matches!(u.scheme(), "http" | "https")
        && u.host().is_some()
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.fragment().is_none())
    .then_some(())
}

/// The canonical public profile url for a LinkedIn member profile link, or `None` for anything
/// else (company pages, posts, look-alike hosts, other sites). Only this url is ever sent.
pub fn linkedin_profile_url(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let with_scheme = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    let u = Url::parse(&with_scheme).ok()?;
    if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some()
    {
        return None;
    }
    // `Url` turns a non-ascii host into punycode, so `lіnkedin.com` (Cyrillic і) does not match.
    let host = u.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host != "linkedin.com" && !host.ends_with(".linkedin.com") {
        return None;
    }
    let mut segs = u.path_segments()?.filter(|s| !s.is_empty());
    if segs.next()? != "in" {
        return None;
    }
    let slug = segs.next()?;
    // Slugs are letters (any script, percent-encoded), digits, `-` and `_`.
    let slug_ok = (3..=200).contains(&slug.len())
        && percent_decode(slug).is_some_and(|s| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        });
    slug_ok.then(|| format!("https://www.linkedin.com/in/{slug}/"))
}

fn percent_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next()?, bytes.next()?];
            out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

/// Public profile facts as the API returned them (trimmed, bounded).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    pub headline: Option<String>,
    pub current_title: Option<String>,
    pub current_company: Option<String>,
    pub location: Option<String>,
    pub about: Option<String>,
    pub followers_count: Option<i32>,
}

impl Profile {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Found(Profile),
    NotFound,
}

/// A stored answer, as evaluation reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub source: String,
    pub profile_url: String,
    pub fetched_at: DateTime<Utc>,
    pub lookup: Lookup,
}

fn clip(s: &str, max: usize) -> Option<String> {
    let t: String = s
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect::<String>()
        .trim()
        .chars()
        .take(max)
        .collect();
    (!t.is_empty()).then_some(t)
}

fn text_of(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        // `{"name": "Acme"}` style company objects
        Value::Object(o) => ["name", "title", "text", "default"]
            .iter()
            .find_map(|k| o.get(*k).and_then(Value::as_str)),
        _ => None,
    }
}

fn pick<'a>(o: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| o.get(*k).and_then(text_of))
        .filter(|s| !s.trim().is_empty())
}

/// `4027`, `"4,027"`, `"4,027 followers"` → 4027. Abbreviations (`"4K"`) are not guessed.
fn count_of(v: &Value) -> Option<i32> {
    match v {
        Value::Number(n) => n.as_i64().and_then(|n| i32::try_from(n).ok()),
        Value::String(s) => {
            let s = s.trim();
            let num: String = s
                .chars()
                .take_while(|c| c.is_ascii_digit() || matches!(c, ',' | '.' | ' '))
                .filter(char::is_ascii_digit)
                .collect();
            let rest =
                s.trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, ',' | '.' | ' '));
            if num.is_empty() || rest.starts_with(|c: char| c.is_ascii_alphabetic() && c != 'f') {
                return None; // "4.0K", "1M"
            }
            num.parse().ok()
        }
        _ => None,
    }
}

/// The profile object inside a run's `output`: the object itself, the first element of a list,
/// or one level of `data` / `profile` / `result` wrapping.
fn profile_object(output: &Value) -> Option<&Map<String, Value>> {
    let v = match output {
        Value::Array(a) => a.first()?,
        v => v,
    };
    let o = v.as_object()?;
    for k in ["profile", "data", "result", "person"] {
        if let Some(inner) = o.get(k) {
            if let Some(found) = profile_object(inner) {
                return Some(found);
            }
        }
    }
    Some(o)
}

/// Reads profile facts from an enrich response. Field names differ between providers, so the
/// usual spellings are accepted; anything unrecognised is ignored rather than guessed.
pub fn parse_profile(output: &Value) -> Option<Profile> {
    let o = profile_object(output)?;
    let current = [
        "experience",
        "experiences",
        "positions",
        "roles",
        "work_experience",
    ]
    .iter()
    .find_map(|k| o.get(*k).and_then(Value::as_array))
    .and_then(|roles| roles.iter().find_map(Value::as_object));
    let p = Profile {
        headline: pick(o, &["headline", "occupation", "subtitle"]).and_then(|s| clip(s, MAX_SHORT)),
        current_title: pick(
            o,
            &[
                "title",
                "current_title",
                "currentTitle",
                "job_title",
                "jobTitle",
            ],
        )
        .or_else(|| current.and_then(|r| pick(r, &["title", "position", "role", "job_title"])))
        .and_then(|s| clip(s, MAX_SHORT)),
        current_company: pick(
            o,
            &[
                "current_company",
                "currentCompany",
                "company",
                "company_name",
                "companyName",
            ],
        )
        .or_else(|| {
            current.and_then(|r| {
                pick(
                    r,
                    &[
                        "company",
                        "company_name",
                        "companyName",
                        "organization",
                        "subtitle",
                    ],
                )
            })
        })
        .and_then(|s| clip(s, MAX_SHORT)),
        location: pick(
            o,
            &["location", "locationName", "location_name", "geo", "city"],
        )
        .and_then(|s| clip(s, MAX_SHORT)),
        about: pick(o, &["about", "summary", "bio", "description"])
            .and_then(|s| clip(s, MAX_ABOUT)),
        followers_count: [
            "followers",
            "followers_count",
            "followerCount",
            "follower_count",
            "followersCount",
        ]
        .iter()
        .find_map(|k| o.get(*k).and_then(count_of))
        .filter(|n| *n >= 0),
    };
    (!p.is_empty()).then_some(p)
}

/// Fills the snapshot fields the reporter left empty. Returns the names of the filled fields.
pub fn merge(snapshot: &mut SnapshotInput, p: &Profile) -> Vec<&'static str> {
    fn fill<T: Clone>(
        slot: &mut Option<T>,
        v: &Option<T>,
        name: &'static str,
        out: &mut Vec<&'static str>,
    ) {
        if slot.is_none() {
            if let Some(v) = v {
                *slot = Some(v.clone());
                out.push(name);
            }
        }
    }
    let empty = |s: &Option<String>| s.as_deref().is_none_or(|s| s.trim().is_empty());
    let mut filled = Vec::new();
    if empty(&snapshot.claimed_title) {
        snapshot.claimed_title = None;
    }
    if empty(&snapshot.claimed_company) {
        snapshot.claimed_company = None;
    }
    if empty(&snapshot.claimed_location) {
        snapshot.claimed_location = None;
    }
    if empty(&snapshot.bio_text) {
        snapshot.bio_text = None;
    }
    let title = p.current_title.clone().or_else(|| p.headline.clone());
    fill(
        &mut snapshot.claimed_title,
        &title,
        "claimed_title",
        &mut filled,
    );
    fill(
        &mut snapshot.claimed_company,
        &p.current_company,
        "claimed_company",
        &mut filled,
    );
    fill(
        &mut snapshot.claimed_location,
        &p.location,
        "claimed_location",
        &mut filled,
    );
    fill(&mut snapshot.bio_text, &p.about, "bio_text", &mut filled);
    fill(
        &mut snapshot.followers_count,
        &p.followers_count,
        "followers_count",
        &mut filled,
    );
    filled
}

pub struct Enricher {
    http: reqwest::Client,
    cfg: EnrichConfig,
}

fn run_id_ok(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

impl Enricher {
    pub fn new(cfg: EnrichConfig) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            // The key goes only to the configured host.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("persona-guard")
            .build()?;
        Ok(Self { http, cfg })
    }

    pub fn config(&self) -> &EnrichConfig {
        &self.cfg
    }

    async fn call(&self, req: reqwest::RequestBuilder) -> Result<(u16, Value), String> {
        let resp = req
            .bearer_auth(&self.cfg.api_key)
            .send()
            .await
            .map_err(|e| format!("request failed: {}", e.without_url()))?;
        let status = resp.status().as_u16();
        let body = crate::read_bounded_body(resp, MAX_BODY)
            .await
            .map_err(str::to_owned)?;
        let v = serde_json::from_slice(&body).map_err(|_| format!("http {status}: not json"))?;
        Ok((status, v))
    }

    /// Looks up one canonical profile url (see [`linkedin_profile_url`]).
    pub async fn fetch(&self, profile_url: &str) -> Result<Lookup, String> {
        let (mut http_status, mut run) = self
            .call(
                self.http
                    .post(format!("{}/v1/run", self.cfg.api_url))
                    .json(&json!({
                        "provider": self.cfg.provider,
                        "endpoint": self.cfg.endpoint,
                        // Monid wraps the endpoint's request body in `input.body`.
                        "input": { "body": { "url": profile_url } },
                    })),
            )
            .await?;
        let started = Instant::now();
        loop {
            let status = run.get("status").and_then(Value::as_str).unwrap_or("");
            match status {
                "READY" | "RUNNING" | "PENDING" => {}
                "COMPLETED" => return completed(&run, http_status),
                "" => {
                    // `{"code": 401, "message": "..."}`
                    let msg = run
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("error");
                    return Err(format!(
                        "http {http_status}: {}",
                        clip(msg, 200).unwrap_or_default()
                    ));
                }
                other => {
                    let reason = run.get("reason").and_then(Value::as_str).unwrap_or("");
                    return Err(format!(
                        "run {}: {}",
                        clip(other, 20).unwrap_or_default(),
                        clip(reason, 200).unwrap_or_default()
                    ));
                }
            }
            if started.elapsed() >= POLL_BUDGET {
                return Err("run did not finish in time".into());
            }
            let id = run
                .get("runId")
                .and_then(Value::as_str)
                .filter(|id| run_id_ok(id))
                .ok_or("run without a usable runId")?
                .to_owned();
            tokio::time::sleep(POLL_EVERY).await;
            (http_status, run) = self
                .call(self.http.get(format!("{}/v1/runs/{id}", self.cfg.api_url)))
                .await?;
        }
    }
}

/// A `COMPLETED` run: the provider answered, `providerResponse.httpStatus` says how.
fn completed(run: &Value, http_status: u16) -> Result<Lookup, String> {
    let provider_status = run
        .pointer("/providerResponse/httpStatus")
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(http_status));
    match provider_status {
        404 => Ok(Lookup::NotFound),
        200..=299 => match run.get("output") {
            None | Some(Value::Null) => Ok(Lookup::NotFound),
            Some(Value::Array(a)) if a.is_empty() => Ok(Lookup::NotFound),
            Some(out) => parse_profile(out)
                .map(Lookup::Found)
                .ok_or_else(|| "output has no recognised profile fields".into()),
        },
        s => Err(format!("provider answered http {s}")),
    }
}

pub async fn load(e: impl PgExecutor<'_>, report_id: Uuid) -> Result<Option<Stored>, sqlx::Error> {
    let Some(r) = sqlx::query(
        "SELECT source, status, profile_url, fetched_at, headline, current_title,
                current_company, location, about, followers_count
         FROM profile_enrichments WHERE report_id = $1",
    )
    .bind(report_id)
    .fetch_optional(e)
    .await?
    else {
        return Ok(None);
    };
    let status: String = r.try_get("status")?;
    let lookup = if status == "FOUND" {
        Lookup::Found(Profile {
            headline: r.try_get("headline")?,
            current_title: r.try_get("current_title")?,
            current_company: r.try_get("current_company")?,
            location: r.try_get("location")?,
            about: r.try_get("about")?,
            followers_count: r.try_get("followers_count")?,
        })
    } else {
        Lookup::NotFound
    };
    Ok(Some(Stored {
        source: r.try_get("source")?,
        profile_url: r.try_get("profile_url")?,
        fetched_at: r.try_get("fetched_at")?,
        lookup,
    }))
}

async fn store(
    pool: &PgPool,
    report_id: Uuid,
    source: &str,
    profile_url: &str,
    lookup: &Lookup,
) -> Result<(), sqlx::Error> {
    let empty = Profile::default();
    let (status, p) = match lookup {
        Lookup::Found(p) => ("FOUND", p),
        Lookup::NotFound => ("NOT_FOUND", &empty),
    };
    sqlx::query(
        "INSERT INTO profile_enrichments
           (report_id, source, status, profile_url, headline, current_title, current_company,
            location, about, followers_count, retention_until)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, r.retention_until
         FROM reports r WHERE r.id = $1
         ON CONFLICT (report_id) DO NOTHING",
    )
    .bind(report_id)
    .bind(source)
    .bind(status)
    .bind(profile_url)
    .bind(&p.headline)
    .bind(&p.current_title)
    .bind(&p.current_company)
    .bind(&p.location)
    .bind(&p.about)
    .bind(p.followers_count)
    .execute(pool)
    .await?;
    Ok(())
}

async fn used_today(pool: &PgPool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM profile_enrichments
         WHERE fetched_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'",
    )
    .fetch_one(pool)
    .await
}

/// Looks the report's profile up once, if enrichment is on, the report has none stored yet and
/// today's budget allows. Failures are logged and leave nothing stored, so a later
/// re-assessment tries again. Returns the stored answer, if any.
pub async fn ensure(
    pool: &PgPool,
    enricher: Option<&Enricher>,
    report_id: Uuid,
    profile_url: Option<&str>,
) -> Result<Option<Stored>, sqlx::Error> {
    if let Some(stored) = load(pool, report_id).await? {
        return Ok(Some(stored));
    }
    let (Some(enricher), Some(url)) = (enricher, profile_url.and_then(linkedin_profile_url)) else {
        return Ok(None);
    };
    let limit = enricher.cfg.daily_limit;
    if limit > 0 && used_today(pool).await? >= i64::from(limit) {
        tracing::warn!(%report_id, limit, "LinkedIn enrichment skipped: daily limit reached");
        return Ok(None);
    }
    match enricher.fetch(&url).await {
        Ok(lookup) => {
            store(pool, report_id, &enricher.cfg.source(), &url, &lookup).await?;
            load(pool, report_id).await
        }
        Err(error) => {
            tracing::warn!(%report_id, %error, "LinkedIn enrichment failed; scoring without it");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_member_profile_urls_are_sent_in_canonical_form() {
        for (raw, want) in [
            ("https://www.linkedin.com/in/jane-doe-123/", "jane-doe-123"),
            ("linkedin.com/in/jane-doe-123", "jane-doe-123"),
            (
                "  https://kr.linkedin.com/in/jane_doe?utm_source=x#top ",
                "jane_doe",
            ),
            (
                "http://www.linkedin.com/in/jane-doe/detail/contact-info/",
                "jane-doe",
            ),
            (
                "https://www.linkedin.com/in/%EA%B9%80%EC%B2%A0%EC%88%98",
                "%EA%B9%80%EC%B2%A0%EC%88%98",
            ),
        ] {
            assert_eq!(
                linkedin_profile_url(raw).as_deref(),
                Some(format!("https://www.linkedin.com/in/{want}/").as_str()),
                "{raw}"
            );
        }
        for bad in [
            "https://www.linkedin.com/company/acme",
            "https://www.linkedin.com/in/",
            "https://www.linkedin.com/posts/x",
            "https://linkedin.com.evil.example/in/jane",
            "https://evil-linkedin.com/in/jane",
            "https://lіnkedin.com/in/jane", // Cyrillic і
            "https://user:pw@www.linkedin.com/in/jane",
            "ftp://www.linkedin.com/in/jane",
            "https://www.linkedin.com/in/ab",
            "https://www.linkedin.com/in/a<b>c",
            "https://www.linkedin.com/in/a%2Fb%2Fc",
            "https://www.linkedin.com/in/abc%ZZ",
            "jane-doe",
        ] {
            assert_eq!(linkedin_profile_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn parses_common_profile_shapes() {
        let flat = json!({
            "name": "Jane Doe", "headline": "Senior Recruiter at Acme",
            "location": "Seoul, South Korea", "about": "  Hiring engineers.  ",
            "followers": "4,027 followers",
            "experience": [
                {"title": "Senior Technical Recruiter", "company": {"name": "Acme"}, "start": "2024"},
                {"title": "Recruiter", "company": "Old Co"}
            ]
        });
        assert_eq!(
            parse_profile(&flat),
            Some(Profile {
                headline: Some("Senior Recruiter at Acme".into()),
                current_title: Some("Senior Technical Recruiter".into()),
                current_company: Some("Acme".into()),
                location: Some("Seoul, South Korea".into()),
                about: Some("Hiring engineers.".into()),
                followers_count: Some(4027),
            })
        );
        let wrapped = json!([{ "data": { "occupation": "CTO", "companyName": "Beta",
                                         "followerCount": 12, "geo": {"default": "Berlin"} } }]);
        let p = parse_profile(&wrapped).unwrap();
        assert_eq!(p.headline.as_deref(), Some("CTO"));
        assert_eq!(p.current_company.as_deref(), Some("Beta"));
        assert_eq!(p.location.as_deref(), Some("Berlin"));
        assert_eq!(p.followers_count, Some(12));
        assert_eq!(parse_profile(&json!({"unrelated": 1})), None);
        assert_eq!(parse_profile(&json!("text")), None);
    }

    #[test]
    fn follower_counts_are_not_guessed() {
        assert_eq!(count_of(&json!(500)), Some(500));
        assert_eq!(count_of(&json!("1,234")), Some(1234));
        assert_eq!(count_of(&json!("500+ followers")), Some(500));
        assert_eq!(count_of(&json!("4K")), None);
        assert_eq!(count_of(&json!("1.2M followers")), None);
        assert_eq!(count_of(&json!(-1)), Some(-1)); // filtered out by parse_profile
        assert_eq!(count_of(&json!(1e12)), None);
    }

    #[test]
    fn reporter_input_wins_and_only_gaps_are_filled() {
        let mut s = SnapshotInput {
            claimed_title: Some("Recruiter".into()),
            claimed_company: Some("   ".into()),
            ..Default::default()
        };
        let p = Profile {
            headline: Some("CEO at Acme".into()),
            current_title: None,
            current_company: Some("Acme".into()),
            location: Some("Seoul".into()),
            about: None,
            followers_count: Some(3),
        };
        let filled = merge(&mut s, &p);
        assert_eq!(
            filled,
            ["claimed_company", "claimed_location", "followers_count"]
        );
        assert_eq!(s.claimed_title.as_deref(), Some("Recruiter"));
        assert_eq!(s.claimed_company.as_deref(), Some("Acme"));
        assert_eq!(s.bio_text, None);

        let mut blank = SnapshotInput::default();
        merge(&mut blank, &p);
        assert_eq!(
            blank.claimed_title.as_deref(),
            Some("CEO at Acme"),
            "headline as fallback"
        );
    }

    #[test]
    fn completed_runs() {
        let found = json!({"status": "COMPLETED", "providerResponse": {"httpStatus": 200},
                           "output": {"headline": "CTO"}});
        assert!(matches!(completed(&found, 200), Ok(Lookup::Found(_))));
        let missing = json!({"status": "COMPLETED", "providerResponse": {"httpStatus": 404},
                             "output": null});
        assert_eq!(completed(&missing, 404), Ok(Lookup::NotFound));
        let broken = json!({"status": "COMPLETED", "providerResponse": {"httpStatus": 500}});
        assert!(completed(&broken, 500).is_err());
        let odd = json!({"status": "COMPLETED", "output": {"x": 1}});
        assert!(completed(&odd, 200).is_err());
    }

    #[test]
    fn config_is_off_unless_asked_and_strict_when_on() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert!(EnrichConfig::from(env(&[])).unwrap().is_none());
        assert!(EnrichConfig::from(env(&[("LINKEDIN_ENRICH", "false")]))
            .unwrap()
            .is_none());
        assert!(EnrichConfig::from(env(&[("LINKEDIN_ENRICH_API_KEY", "k")])).is_err());
        assert!(EnrichConfig::from(env(&[("LINKEDIN_ENRICH", "true")])).is_err());
        assert!(EnrichConfig::from(env(&[("LINKEDIN_ENRICH", "maybe")])).is_err());
        let c = EnrichConfig::from(env(&[
            ("LINKEDIN_ENRICH", "TRUE"),
            ("LINKEDIN_ENRICH_API_KEY", "monid_live_x"),
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(c.api_url, DEFAULT_API_URL);
        assert_eq!(c.source(), "sft:/free/linkedin/enrich");
        assert_eq!(c.daily_limit, 30);
        for (k, v) in [
            ("LINKEDIN_ENRICH_API_URL", "https://user:pw@api.example"),
            ("LINKEDIN_ENRICH_API_URL", "ftp://api.example"),
            ("LINKEDIN_ENRICH_ENDPOINT", "free/linkedin/enrich"),
            ("LINKEDIN_ENRICH_ENDPOINT", "/x?y=1"),
            ("LINKEDIN_ENRICH_PROVIDER", "a b"),
            ("LINKEDIN_ENRICH_DAILY_LIMIT", "-1"),
        ] {
            let get = move |q: &str| match q {
                "LINKEDIN_ENRICH" => Some("true".to_string()),
                "LINKEDIN_ENRICH_API_KEY" => Some("k".to_string()),
                q if q == k => Some(v.to_string()),
                _ => None,
            };
            assert!(EnrichConfig::from(get).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn run_ids_are_checked_before_they_go_into_a_path() {
        assert!(run_id_ok("run_01HXYZ-abc"));
        assert!(!run_id_ok("../admin"));
        assert!(!run_id_ok(""));
    }

    /// A real answer of `sft:/free/linkedin/enrich` (public figure, trimmed), as observed live.
    #[test]
    fn parses_the_real_monid_answer() {
        let output = json!({
            "name": "Satya Nadella", "headline": "Chairman and CEO at Microsoft",
            "title": "Chairman and CEO", "company": "Microsoft",
            "location": "Redmond, Washington, United States",
            "linkedinUrl": "https://www.linkedin.com/in/satyanadella",
            "bio": "As chairman and CEO of Microsoft, I define my mission.",
            "followers": 12411724, "avatarUrl": "https://media.licdn.com/x",
            "experience": [
                {"title": "Chairman and CEO", "company": "Microsoft", "startDate": "2014-02", "endDate": null},
                {"title": "Board Member", "company": "Starbucks", "startDate": "2017", "endDate": "2024"}
            ],
            "education": [{"school": "UChicago", "degree": null}], "skills": []
        });
        assert_eq!(
            parse_profile(&output),
            Some(Profile {
                headline: Some("Chairman and CEO at Microsoft".into()),
                current_title: Some("Chairman and CEO".into()),
                current_company: Some("Microsoft".into()),
                location: Some("Redmond, Washington, United States".into()),
                about: Some("As chairman and CEO of Microsoft, I define my mission.".into()),
                followers_count: Some(12_411_724),
            })
        );
    }

    /// Calls the real API. `LINKEDIN_ENRICH_API_KEY=... cargo test live_ -- --ignored`
    #[tokio::test]
    #[ignore = "needs a Monid key and network access"]
    async fn live_enrich_answers_found_and_not_found() {
        let key = std::env::var("LINKEDIN_ENRICH_API_KEY").expect("LINKEDIN_ENRICH_API_KEY");
        let cfg = EnrichConfig::from(|k| match k {
            "LINKEDIN_ENRICH" => Some("true".into()),
            "LINKEDIN_ENRICH_API_KEY" => Some(key.clone()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        let e = Enricher::new(cfg).unwrap();
        match e.fetch("https://www.linkedin.com/in/satyanadella/").await {
            Ok(Lookup::Found(p)) => {
                assert_eq!(p.current_company.as_deref(), Some("Microsoft"));
                assert!(p.followers_count.is_some_and(|n| n > 1000), "{p:?}");
            }
            other => panic!("expected a profile, got {other:?}"),
        }
        assert_eq!(
            e.fetch("https://www.linkedin.com/in/zz-no-such-person-qx81743/")
                .await,
            Ok(Lookup::NotFound)
        );
    }
}
