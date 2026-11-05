use serde_json::json;

use super::{host_of, Hit, Rule, RuleConfig, RuleContext};

pub struct DomainMatch;

impl Rule for DomainMatch {
    fn code(&self) -> &'static str {
        "IOC_DOMAIN_MATCH"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        let mut matched: Vec<String> = ctx
            .urls
            .iter()
            .filter_map(|u| host_of(u))
            .filter_map(|h| ctx.iocs.match_domain(&h))
            .collect();
        matched.sort();
        matched.dedup();
        (!matched.is_empty()).then(|| Hit {
            explanation: format!("링크 도메인 {}이(가) 위협 지표와 일치", matched.join(", ")),
            evidence: json!({ "matched_domains": matched }),
        })
    }
}

pub struct HandleMatch;

impl Rule for HandleMatch {
    fn code(&self) -> &'static str {
        "IOC_HANDLE_MATCH"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, _cfg: &RuleConfig) -> Option<Hit> {
        ctx.iocs.handles.contains(ctx.handle).then(|| Hit {
            explanation: format!("계정 핸들 '{}'이(가) 위협 지표와 일치", ctx.handle),
            evidence: json!({ "handle": ctx.handle }),
        })
    }
}
