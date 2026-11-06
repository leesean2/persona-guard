//! Registry lookups (RDAP) for the identity domains of a report.
//!
//! A claimed company domain is only the contact's word. Whether it is registered, and since when,
//! is a fact the contact cannot choose, so it is asked of the authoritative registry:
//!
//! 1. IANA's RDAP bootstrap file maps each TLD to its registry's RDAP service (cached in memory
//!    for a day). TLDs without an RDAP service give `UNKNOWN`, never a guess.
//! 2. `GET <service>/domain/<registered domain>`: 200 means registered (with the registration date
//!    when the registry publishes one), 404 means the domain does not exist, anything else or a
//!    network failure is `UNKNOWN`.
//!
//! Answers are stored in `domain_checks` and reused (registered: 30 days, not found: 1 day,
//! unknown: 1 hour). Rules only read stored answers, so re-assessment and rule simulation are
//! reproducible and never touch the network. A failed lookup never replaces a known answer.
//!
//! Only registered domain names leave the process (to IANA's bootstrap host: nothing; to the
//! registry: the domain). Set `DOMAIN_CHECKS=false` to disable lookups entirely.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::Mutex;
use url::Url;

use crate::db;
use crate::detection::{DomainChecks, DomainStatus};

pub const DEFAULT_BOOTSTRAP_URL: &str = "https://data.iana.org/rdap/dns.json";
const BOOTSTRAP_TTL: Duration = Duration::from_secs(24 * 3600);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole request; registries usually answer within a second or two.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The bootstrap file is ~70 KB and a domain object a few KB; anything far larger is not RDAP.
const MAX_BODY: usize = 1 << 20;

/// How long a stored answer is reused before the registry is asked again.
pub fn fresh_for(status: DomainStatus) -> chrono::Duration {
    match status {
        DomainStatus::Registered => chrono::Duration::days(30),
        DomainStatus::NotFound => chrono::Duration::days(1),
        DomainStatus::Unknown => chrono::Duration::hours(1),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lookup {
    Registered(Option<DateTime<Utc>>),
    NotFound,
    /// Why it could not be decided.
    Unknown(String),
}

impl Lookup {
    pub fn status(&self) -> DomainStatus {
        match self {
            Self::Registered(_) => DomainStatus::Registered,
            Self::NotFound => DomainStatus::NotFound,
            Self::Unknown(_) => DomainStatus::Unknown,
        }
    }
}

/// IANA's DNS bootstrap file: `{"services": [[["com","net"], ["https://rdap.example/"]], ...]}`.
#[derive(Debug, Clone, Default)]
pub struct Bootstrap {
    services: Vec<(Vec<String>, Vec<String>)>,
}

impl Bootstrap {
    pub fn parse(v: &Value) -> Option<Self> {
        let services = v
            .get("services")?
            .as_array()?
            .iter()
            .filter_map(|s| {
                let s = s.as_array()?;
                let tlds = s
                    .first()?
                    .as_array()?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_ascii_lowercase)
                    .collect();
                let urls = s
                    .get(1)?
                    .as_array()?
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect();
                Some((tlds, urls))
            })
            .collect();
        Some(Self { services })
    }

    /// The RDAP service for `domain`'s TLD; https is preferred and, with `https_only`, required.
    pub fn base_for(&self, domain: &str, https_only: bool) -> Option<&str> {
        let tld = domain.rsplit('.').next()?;
        let (_, urls) = self
            .services
            .iter()
            .find(|(tlds, _)| tlds.iter().any(|t| t == tld))?;
        urls.iter()
            .find(|u| u.starts_with("https://"))
            .or_else(|| {
                urls.iter()
                    .find(|u| !https_only && u.starts_with("http://"))
            })
            .map(String::as_str)
    }
}

/// The registration date in an RDAP domain object (`events[eventAction=registration]`).
pub fn registration_date(v: &Value) -> Option<DateTime<Utc>> {
    v.get("events")?
        .as_array()?
        .iter()
        .find(|e| e.get("eventAction").and_then(Value::as_str) == Some("registration"))?
        .get("eventDate")?
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

/// `<base>/domain/<domain>`. `domain` must already be a registered domain in ASCII; anything else
/// is refused so that report input can never shape the request beyond the domain name.
pub fn rdap_url(base: &str, domain: &str) -> Option<Url> {
    let ok = !domain.is_empty()
        && domain.contains('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-');
    if !ok {
        return None;
    }
    let mut base = Url::parse(base).ok()?;
    if !base.path().ends_with('/') {
        let path = format!("{}/", base.path());
        base.set_path(&path);
    }
    base.join(&format!("domain/{domain}")).ok()
}

pub struct Checker {
    http: reqwest::Client,
    bootstrap_url: String,
    https_only: bool,
    bootstrap: Mutex<Option<(Instant, Arc<Bootstrap>)>>,
}

impl Checker {
    /// Production checker: https only, short timeout, at most 3 redirects.
    pub fn new(bootstrap_url: impl Into<String>) -> Self {
        Self::build(bootstrap_url.into(), true)
    }

    /// Allows plain http, for tests against a local fake registry.
    pub fn insecure_for_tests(bootstrap_url: impl Into<String>) -> Self {
        Self::build(bootstrap_url.into(), false)
    }

    fn build(bootstrap_url: String, https_only: bool) -> Self {
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TIMEOUT)
            // Lookups are rare, and some registries (Verisign among them) drop idle connections
            // without a TLS close_notify, which makes a reused pooled connection fail at once.
            .pool_max_idle_per_host(0)
            .redirect(reqwest::redirect::Policy::limited(3))
            .https_only(https_only)
            .user_agent("persona-guard (RDAP domain check)")
            .build()
            .expect("static reqwest configuration");
        Self {
            http,
            bootstrap_url,
            https_only,
            bootstrap: Mutex::new(None),
        }
    }

    /// [`Self::get_json_once`], retried once after a network failure. A transient failure would
    /// otherwise leave the queued assessment without the registry facts until someone re-assesses.
    async fn get_json(&self, url: &str) -> Result<(u16, Option<Value>), String> {
        match self.get_json_once(url).await {
            Err(first) => {
                tracing::debug!(%url, error = %first, "RDAP request failed, retrying once");
                tokio::time::sleep(Duration::from_millis(300)).await;
                self.get_json_once(url).await
            }
            ok => ok,
        }
    }

    async fn get_json_once(&self, url: &str) -> Result<(u16, Option<Value>), String> {
        let resp = self
            .http
            .get(url)
            .header(
                reqwest::header::ACCEPT,
                "application/rdap+json, application/json",
            )
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    "timeout".to_string()
                } else if e.is_connect() {
                    "connection failed".to_string()
                } else {
                    "request failed".to_string()
                }
            })?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Ok((status, None));
        }
        let body = resp.bytes().await.map_err(|_| "body read failed")?;
        if body.len() > MAX_BODY {
            return Err("response too large".into());
        }
        let v = serde_json::from_slice(&body).map_err(|_| "invalid json")?;
        Ok((200, Some(v)))
    }

    async fn bootstrap(&self) -> Result<Arc<Bootstrap>, String> {
        let mut cached = self.bootstrap.lock().await;
        if let Some((at, b)) = cached.as_ref() {
            if at.elapsed() < BOOTSTRAP_TTL {
                return Ok(b.clone());
            }
        }
        let b = match self.get_json(&self.bootstrap_url).await? {
            (200, Some(v)) => Bootstrap::parse(&v).ok_or("unexpected bootstrap format")?,
            (code, _) => return Err(format!("bootstrap http {code}")),
        };
        let b = Arc::new(b);
        *cached = Some((Instant::now(), b.clone()));
        Ok(b)
    }

    /// Asks the registry about one registered domain (ASCII, e.g. `acme.co.kr`).
    pub async fn lookup(&self, domain: &str) -> Lookup {
        let bootstrap = match self.bootstrap().await {
            Ok(b) => b,
            Err(e) => return Lookup::Unknown(e),
        };
        let tld = domain.rsplit('.').next().unwrap_or("");
        let Some(base) = bootstrap.base_for(domain, self.https_only) else {
            return Lookup::Unknown(format!("no RDAP service for .{tld}"));
        };
        let Some(url) = rdap_url(base, domain) else {
            return Lookup::Unknown("not a registered domain name".into());
        };
        match self.get_json(url.as_str()).await {
            Ok((200, Some(v))) => Lookup::Registered(registration_date(&v)),
            Ok((404, _)) => Lookup::NotFound,
            Ok((code, _)) => Lookup::Unknown(format!("http {code}")),
            Err(e) => Lookup::Unknown(e),
        }
    }
}

/// Stored answers for `domains` (registered domains, ASCII). With a checker, domains without a
/// fresh answer are looked up first; without one, only stored answers are returned.
pub async fn checks_for(
    pool: &PgPool,
    checker: Option<&Checker>,
    domains: &[String],
) -> Result<DomainChecks, sqlx::Error> {
    let stored = db::load_domain_checks(pool, domains).await?;
    let Some(checker) = checker else {
        return Ok(stored);
    };
    let now = Utc::now();
    let mut changed = false;
    for d in domains {
        let previous = stored.get(d);
        if previous.is_some_and(|c| now - c.checked_at < fresh_for(c.status)) {
            continue;
        }
        match checker.lookup(d).await {
            Lookup::Unknown(e) if previous.is_some_and(|c| c.status != DomainStatus::Unknown) => {
                tracing::warn!(domain = %d, error = %e, "domain lookup failed; keeping the previous answer");
            }
            result => {
                if let Lookup::Unknown(e) = &result {
                    tracing::info!(domain = %d, error = %e, "domain lookup undecided");
                }
                let (registered_at, error) = match &result {
                    Lookup::Registered(at) => (*at, None),
                    Lookup::NotFound => (None, None),
                    Lookup::Unknown(e) => (None, Some(e.as_str())),
                };
                db::upsert_domain_check(pool, d, result.status(), registered_at, error).await?;
                changed = true;
            }
        }
    }
    if changed {
        db::load_domain_checks(pool, domains).await
    } else {
        Ok(stored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bootstrap() -> Bootstrap {
        Bootstrap::parse(&json!({
            "services": [
                [["com", "net"], ["http://rdap.example/com/", "https://rdap.example/com/v1/"]],
                [["kr"], ["https://rdap.kr.example/"]],
                [["onlyhttp"], ["http://plain.example/"]],
            ]
        }))
        .unwrap()
    }

    #[test]
    fn bootstrap_picks_the_tld_service_and_prefers_https() {
        let b = bootstrap();
        assert_eq!(
            b.base_for("acme.com", true),
            Some("https://rdap.example/com/v1/")
        );
        assert_eq!(
            b.base_for("acme.co.kr", true),
            Some("https://rdap.kr.example/")
        );
        assert_eq!(b.base_for("acme.onlyhttp", true), None);
        assert_eq!(
            b.base_for("acme.onlyhttp", false),
            Some("http://plain.example/")
        );
        assert_eq!(b.base_for("acme.xyz", false), None);
    }

    #[test]
    fn registration_date_is_read_from_events() {
        let v = json!({ "objectClassName": "domain", "events": [
            { "eventAction": "last changed", "eventDate": "2024-01-02T00:00:00Z" },
            { "eventAction": "registration", "eventDate": "1997-09-15T04:00:00Z" },
        ]});
        assert_eq!(
            registration_date(&v).map(|d| d.to_rfc3339()),
            Some("1997-09-15T04:00:00+00:00".to_string())
        );
        assert_eq!(registration_date(&json!({ "events": [] })), None);
        assert_eq!(registration_date(&json!({})), None);
    }

    /// Manual check against the real IANA bootstrap and registries:
    /// `cargo test real_registries -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "needs internet access"]
    async fn real_registries_answer() {
        use chrono::Datelike;
        let c = Checker::new(DEFAULT_BOOTSTRAP_URL);
        for d in ["google.com", "naver.com", "example.org"] {
            let r = c.lookup(d).await;
            println!("{d}: {r:?}");
            assert!(matches!(r, Lookup::Registered(_)), "{d}: {r:?}");
        }
        match c.lookup("google.com").await {
            Lookup::Registered(Some(at)) => assert!(at.year() < 2000, "{at}"),
            other => panic!("google.com: {other:?}"),
        }
        let missing = "persona-guard-unregistered-7f3a9c2e.com";
        let r = c.lookup(missing).await;
        println!("{missing}: {r:?}");
        assert_eq!(r, Lookup::NotFound);
        let kr = c.lookup("naver.co.kr").await;
        println!("naver.co.kr: {kr:?}");
    }

    #[test]
    fn request_url_contains_nothing_but_the_domain() {
        let u = rdap_url("https://rdap.example/com/v1", "acme.com").unwrap();
        assert_eq!(u.as_str(), "https://rdap.example/com/v1/domain/acme.com");
        let u = rdap_url("https://rdap.example/com/v1/", "xn--cme-8cd.com").unwrap();
        assert_eq!(
            u.as_str(),
            "https://rdap.example/com/v1/domain/xn--cme-8cd.com"
        );
        for bad in [
            "",
            "acme",
            "../admin.com",
            "acme.com/x",
            "acme.com?q=1",
            "a b.com",
            "ACME.com",
        ] {
            assert!(rdap_url("https://rdap.example/", bad).is_none(), "{bad}");
        }
    }
}
