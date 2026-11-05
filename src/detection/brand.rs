//! Impersonation of the organisation's own (or otherwise protected) domains.
//!
//! `IOC_DOMAIN_LOOKALIKE` only knows domains that threat intel already reported as bad. A lure
//! aimed at *this* organisation usually imitates something good instead: its own careers site,
//! SSO portal or a partner. Admins list those domains in the rule parameter `protected_domains`
//! (`PUT /rules/NET_BRAND_LOOKALIKE`, previewable with `POST /rules/simulate`); the list is empty
//! by default because it is specific to each deployment.
//!
//! The same resemblance test as for IOCs is used (see `lookalike`). The genuine domains and their
//! subdomains are, of course, never reported.

use serde_json::json;

use super::ioc::{is_allowed, lookalike_params, MAX_REPORTED};
use super::lookalike::{classify, display_host, Kind};
use super::{host_of, Hit, Rule, RuleConfig, RuleContext};

pub struct BrandLookalike;

fn is_genuine(host: &str, protected: &[String]) -> bool {
    protected
        .iter()
        .any(|p| host == p || host.ends_with(&format!(".{p}")))
}

impl Rule for BrandLookalike {
    fn code(&self) -> &'static str {
        "NET_BRAND_LOOKALIKE"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let protected = cfg.param_domains("protected_domains");
        if protected.is_empty() {
            return None;
        }
        let params = lookalike_params(cfg);
        let allow = cfg.param_domains("allow_domains");

        let mut hosts: Vec<String> = ctx
            .urls
            .iter()
            .filter_map(|u| host_of(u))
            .map(|h| display_host(&h))
            .collect();
        hosts.sort();
        hosts.dedup();

        let found: Vec<(String, String, Kind)> = hosts
            .into_iter()
            .filter(|h| !is_genuine(h, &protected) && !is_allowed(h, &allow))
            .filter_map(|h| {
                protected
                    .iter()
                    .find_map(|p| classify(&h, p, &params).map(|k| (p.clone(), k)))
                    .map(|(p, k)| (h, p, k))
            })
            .collect();
        let (host, brand, kind) = found.first()?;
        Some(Hit {
            explanation: format!(
                "링크 도메인 {host}이(가) 보호 대상 도메인 {brand}을(를) 사칭 ({})",
                kind.describe()
            ),
            evidence: json!({
                "matches": found
                    .iter()
                    .take(MAX_REPORTED)
                    .map(|(h, p, k)| json!({ "host": h, "protected": p, "kind": k.as_str() }))
                    .collect::<Vec<_>>(),
            }),
        })
    }
}
