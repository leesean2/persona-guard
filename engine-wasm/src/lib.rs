//! The server's rule engine, compiled to WebAssembly for the browser extension's offline check.
//!
//! The rule code is not copied: the modules below are the server's own source files, so the
//! extension and the server always score alike. What the server reads from its database comes in
//! as optional input instead: the person's own indicator list (`iocs`) and registry answers they
//! chose to look up (`domain_checks`). Without them, and without the "seen on another report"
//! signal (there are no other reports on a device), the rules that need them stay silent.
//!
//! The interface is three plain exports and JSON, so no binding generator is needed:
//! `pg_alloc(len) -> ptr`, `pg_evaluate(ptr, len) -> (out_ptr << 32 | out_len)` and
//! `pg_free(ptr, len)`. Input: `{"lang": "ko"|"en", "now": RFC 3339, "report": <POST /reports
//! body>, "iocs": {"domains": [], "handles": []}, "domain_checks": {"example.com": {"status":
//! "REGISTERED", "registered_at": RFC 3339}}}`. Output: `{"score", "level", "engine_version", "signals", "recommended_actions",
//! "lookup_domains"}` or
//! `{"error": "..."}`.
//!
//! Tested from JavaScript against the built file (`extension/test/engine.test.js`): `cargo test`
//! here would also compile the shared modules' own unit tests, which need the server crate.

#[path = "../../src/i18n.rs"]
pub mod i18n;

#[path = "../../src/domain.rs"]
pub mod domain;

#[path = "../../src/redact.rs"]
pub mod redact;

#[path = "../../src/scoring.rs"]
pub mod scoring;

#[path = "../../src/detection/mod.rs"]
pub mod detection;

/// Stand-in for the server's `error::AppError` (which is tied to axum and sqlx): the shared
/// modules only build these values, and the offline check only needs the message.
pub mod error {
    #[derive(Debug)]
    pub enum AppError {
        BadRequest(String),
        Forbidden,
        Denied(String),
    }

    impl AppError {
        pub fn bad_request(msg: impl Into<String>) -> Self {
            Self::BadRequest(msg.into())
        }

        pub fn denied(msg: impl Into<String>) -> Self {
            Self::Denied(msg.into())
        }
    }

    impl std::fmt::Display for AppError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::BadRequest(m) | Self::Denied(m) => f.write_str(m),
                Self::Forbidden => f.write_str("forbidden"),
            }
        }
    }
}

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use detection::{DomainCheck, DomainChecks, DomainStatus, Engine, IocSet, RuleContext};
use domain::{normalize_handle, CreateReport};

#[derive(Deserialize)]
struct Input {
    #[serde(default)]
    lang: String,
    /// The browser's clock: `Utc::now()` is not available in WebAssembly without JavaScript glue.
    now: DateTime<Utc>,
    report: CreateReport,
    /// The person's own threat indicators (imported on this device): domains and handles.
    #[serde(default)]
    iocs: IocInput,
    /// Registry answers the person chose to look up, by registered domain.
    #[serde(default)]
    domain_checks: HashMap<String, DomainInput>,
}

#[derive(Deserialize, Default)]
struct IocInput {
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    handles: Vec<String>,
}

#[derive(Deserialize)]
struct DomainInput {
    /// `REGISTERED`, `NOT_FOUND` or `UNKNOWN`.
    status: String,
    registered_at: Option<DateTime<Utc>>,
}

/// Scores one report body. Pure: nothing leaves the function.
pub fn evaluate_json(input: &[u8]) -> String {
    let out = match serde_json::from_slice::<Input>(input) {
        Ok(i) => {
            let lang = i18n::Lang::parse(&i.lang).unwrap_or(i18n::Lang::Ko);
            i18n::with(lang, || evaluate(i.now, i.report, i.iocs, i.domain_checks))
        }
        Err(e) => json!({ "error": format!("bad input: {e}") }),
    };
    out.to_string()
}

fn evaluate(
    now: DateTime<Utc>,
    mut body: CreateReport,
    iocs_in: IocInput,
    checks_in: HashMap<String, DomainInput>,
) -> Value {
    if let Err(e) = body.normalize() {
        return json!({ "error": e.to_string() });
    }
    let handle = normalize_handle(&body.handle);
    let urls = body.all_urls();
    let messages: Vec<detection::ContextMessage> = body
        .messages
        .iter()
        .map(|m| detection::ContextMessage {
            inbound: m.direction == "INBOUND",
            body: m.body.trim().to_string(),
        })
        .collect();
    // Indicators are compared lower-cased, like the server's list.
    let iocs = IocSet {
        domains: iocs_in
            .domains
            .iter()
            .map(|d| d.trim().to_lowercase())
            .filter(|d| !d.is_empty())
            .collect(),
        handles: iocs_in
            .handles
            .iter()
            .map(|h| normalize_handle(h))
            .filter(|h| !h.is_empty())
            .collect(),
    };
    let domain_checks: DomainChecks = checks_in
        .into_iter()
        .filter_map(|(d, c)| {
            Some((
                d.to_lowercase(),
                DomainCheck {
                    status: DomainStatus::parse(&c.status)?,
                    registered_at: c.registered_at,
                    checked_at: now,
                },
            ))
        })
        .collect();
    let lookup = detection::lookup_domains(&body.snapshot, &urls);
    let engine = Engine::with_defaults();
    let e = engine.evaluate(&RuleContext {
        now,
        contact_at: body.first_contact_at,
        handle: &handle,
        snapshot: &body.snapshot,
        request_types: &body.request_types,
        attachments_received: body.attachments_received,
        urls: &urls,
        iocs: &iocs,
        image_hash_seen_elsewhere: false,
        messages: &messages,
        template_reuse_accounts: 0,
        domain_checks: &domain_checks,
    });
    let actions =
        scoring::recommended_actions_for(e.level, e.signals.iter().map(|s| s.rule.as_str()), true);
    json!({
        "score": e.score,
        "level": e.level,
        "engine_version": e.engine_version,
        "signals": e.signals,
        "recommended_actions": actions,
        // Registered domains a registry lookup would be worth (the panel asks only if the person
        // chooses to).
        "lookup_domains": lookup,
    })
}

#[no_mangle]
pub extern "C" fn pg_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// # Safety
/// `ptr`/`len` must come from `pg_alloc(len)` or from the result of `pg_evaluate`.
#[no_mangle]
pub unsafe extern "C" fn pg_free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len));
}

/// # Safety
/// `ptr`/`len` must be a buffer from `pg_alloc(len)` holding the input JSON.
#[no_mangle]
pub unsafe extern "C" fn pg_evaluate(ptr: *const u8, len: usize) -> u64 {
    let input = std::slice::from_raw_parts(ptr, len);
    let out = evaluate_json(input).into_bytes().into_boxed_slice();
    let out_len = out.len();
    let out_ptr = Box::into_raw(out) as *mut u8;
    ((out_ptr as usize as u64) << 32) | out_len as u64
}
