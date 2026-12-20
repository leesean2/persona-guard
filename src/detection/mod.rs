//! Rule-based detection engine.
//!
//! Every rule is a small struct implementing [`Rule`]. Weights, thresholds and activation come
//! from [`RuleConfig`] (loaded from the `detection_rules` table), so analysts can tune behaviour
//! without redeploying. [`RULE_SPECS`] is the single source of truth for defaults and is also
//! used to seed the database.

mod brand;
mod content;
mod image;
mod ioc;
mod lookalike;
pub mod meeting;
mod metadata;
mod normalize;
mod registration;
mod request;
mod sender;
pub mod sequence;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::domain::{RequestType, RiskLevel, SnapshotInput};
use crate::scoring::{self, Signal};

mod context;
pub use context::*;

/// Rule parameters that hold a list of domains. They are validated on write so that a typo
/// (`acmecom`) is rejected instead of silently protecting or allowing nothing.
const DOMAIN_LIST_PARAMS: &[&str] = &[
    "protected_domains",
    "allow_domains",
    "trusted_domains",
    "free_mail_domains",
];
const MAX_DOMAIN_LIST: usize = 200;
const MAX_PARAMS_BYTES: usize = 32_768;

/// A domain as written by an admin (`Acme.com`, `https://acme.com/`, `acme.com.`) in the form
/// rules compare against: lower-case host, punycode decoded, no root dot (and never an IP literal).
pub fn normalize_domain(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.len() > 1024
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let raw_host = host_of(raw)?;
    if is_ip_host(&raw_host) {
        return None;
    }
    let host = lookalike::display_host(&raw_host);
    (host.len() <= 253 && host.contains('.') && !host.starts_with('.')).then_some(host)
}

/// Checks the domain-list parameters and serialized size of any rule. Used by `PUT /rules/:code`
/// and `POST /rules/simulate`; other parameters are not inspected structurally.
pub fn validate_params(params: &Value) -> Result<(), String> {
    if serde_json::to_string(params).map_or(usize::MAX, |s| s.len()) > MAX_PARAMS_BYTES {
        return Err(format!("params exceeds {MAX_PARAMS_BYTES} bytes"));
    }
    for key in DOMAIN_LIST_PARAMS {
        let Some(v) = params.get(*key) else { continue };
        let list = v
            .as_array()
            .ok_or_else(|| format!("{key} must be an array of domains"))?;
        if list.len() > MAX_DOMAIN_LIST {
            return Err(format!("{key} may hold at most {MAX_DOMAIN_LIST} domains"));
        }
        for item in list {
            let s = item
                .as_str()
                .ok_or_else(|| format!("{key} must contain strings only"))?;
            if normalize_domain(s).is_none() {
                return Err(format!("{key}: '{s}' is not a domain"));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleConfig {
    pub weight: f64,
    pub is_critical: bool,
    pub params: Value,
    pub is_active: bool,
}

impl RuleConfig {
    pub fn param_i64(&self, key: &str, default: i64) -> i64 {
        self.params
            .get(key)
            .and_then(Value::as_i64)
            .unwrap_or(default)
    }

    /// A domain-list parameter, normalised with [`normalize_domain`]; invalid entries are skipped
    /// (they cannot be stored through the API, see [`validate_params`]).
    pub fn param_domains(&self, key: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .param_strings(key)
            .iter()
            .filter_map(|s| normalize_domain(s))
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// A JSON array of strings, trimmed and lower-cased; empty when missing or the wrong type.
    pub fn param_strings(&self, key: &str) -> Vec<String> {
        self.params
            .get(key)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }
}

pub struct Hit {
    pub explanation: String,
    pub evidence: Value,
}

pub trait Rule: Send + Sync {
    fn code(&self) -> &'static str;
    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit>;
}

pub struct RuleSpec {
    pub code: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub explanation_template: &'static str,
    pub weight: f64,
    pub is_critical: bool,
    pub params_json: &'static str,
}

impl RuleSpec {
    pub fn default_config(&self) -> RuleConfig {
        RuleConfig {
            weight: self.weight,
            is_critical: self.is_critical,
            params: serde_json::from_str(self.params_json).unwrap_or(Value::Null),
            is_active: true,
        }
    }
}

mod specs;
pub use specs::RULE_SPECS;

pub fn spec_for(code: &str) -> Option<&'static RuleSpec> {
    RULE_SPECS.iter().find(|s| s.code == code)
}

fn all_rules() -> Vec<Box<dyn Rule>> {
    vec![
        Box::new(metadata::NewAccount),
        Box::new(metadata::ClaimMismatch),
        Box::new(sender::SenderDomainLookalike),
        Box::new(sender::SenderDomainMismatch),
        Box::new(metadata::LowActivityHighClaim),
        Box::new(metadata::FollowImbalance),
        Box::new(request::FileInstall),
        Box::new(request::CodingTestExternal),
        Box::new(request::ChannelMove),
        Box::new(request::VideoAvoid),
        Box::new(request::RemoteControl),
        Box::new(request::ActionDuringCall),
        Box::new(request::UnscheduledCall),
        Box::new(ioc::DomainMatch),
        Box::new(ioc::DomainLookalike),
        Box::new(brand::BrandLookalike),
        Box::new(meeting::MeetingLookalike),
        Box::new(registration::DomainUnregistered),
        Box::new(registration::DomainNew),
        Box::new(registration::LinkDomainNew),
        Box::new(ioc::HandleMatch),
        Box::new(image::HashReuse),
        Box::new(content::TemplateReuse),
        Box::new(sequence::GroomingSequence),
        Box::new(sequence::DirectPayloadRequest),
    ]
}

#[derive(Debug, Clone, Serialize)]
pub struct Evaluation {
    pub score: f64,
    pub level: RiskLevel,
    pub engine_version: String,
    pub signals: Vec<Signal>,
}

pub struct Engine {
    rules: Vec<(Box<dyn Rule>, RuleConfig, &'static RuleSpec)>,
    version: String,
}

impl Engine {
    /// Builds an engine from defaults, overridden per rule code by `overrides` (from the DB).
    /// Inactive rules are dropped.
    pub fn new(overrides: &HashMap<String, RuleConfig>) -> Self {
        let mut rules = Vec::new();
        for rule in all_rules() {
            let Some(spec) = spec_for(rule.code()) else {
                continue;
            };
            let cfg = overrides
                .get(rule.code())
                .cloned()
                .unwrap_or_else(|| spec.default_config());
            if cfg.is_active {
                rules.push((rule, cfg, spec));
            }
        }
        let version = fingerprint(&rules);
        Self { rules, version }
    }

    pub fn with_defaults() -> Self {
        Self::new(&HashMap::new())
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn evaluate(&self, ctx: &RuleContext<'_>) -> Evaluation {
        let mut signals: Vec<Signal> = self
            .rules
            .iter()
            .filter_map(|(rule, cfg, spec)| {
                rule.evaluate(ctx, cfg).map(|hit| Signal {
                    rule: spec.code.to_string(),
                    category: spec.category,
                    contribution: cfg.weight,
                    explanation: hit.explanation,
                    evidence: hit.evidence,
                    critical: cfg.is_critical,
                })
            })
            .collect();
        signals.sort_by(|a, b| b.contribution.total_cmp(&a.contribution));
        let (score, level) = scoring::combine(&signals);
        Evaluation {
            score,
            level,
            engine_version: self.version.clone(),
            signals,
        }
    }
}

/// Stable 64-bit FNV-1a over the active rule set, so a stored assessment can be tied to the
/// exact configuration that produced it.
fn fingerprint(rules: &[(Box<dyn Rule>, RuleConfig, &'static RuleSpec)]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    let mut feed = |bytes: &[u8]| {
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x100000001b3);
        }
    };
    for (rule, cfg, _) in rules {
        feed(rule.code().as_bytes());
        feed(&cfg.weight.to_bits().to_le_bytes());
        feed(&[u8::from(cfg.is_critical)]);
        feed(cfg.params.to_string().as_bytes());
    }
    format!(
        "{}-{:012x}",
        env!("CARGO_PKG_VERSION"),
        h & 0xffff_ffff_ffff
    )
}

#[cfg(test)]
mod tests;
