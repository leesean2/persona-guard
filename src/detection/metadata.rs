use serde_json::json;

use super::{Hit, Rule, RuleConfig, RuleContext};

const SENIORITY_TOKENS: &[&str] = &[
    "senior", "sr", "lead", "principal", "staff", "head", "director", "chief", "cto", "ceo", "vp",
    "founder",
];
const SENIORITY_KOREAN: &[&str] = &["시니어", "리드", "책임", "수석", "이사", "대표", "팀장"];

/// Returns the first seniority marker found in a job title.
fn seniority_claim(title: &str) -> Option<String> {
    let lower = title.to_lowercase();
    if let Some(tok) = lower
        .split(|c: char| !c.is_alphanumeric())
        .find(|t| SENIORITY_TOKENS.contains(t))
    {
        return Some(tok.to_string());
    }
    SENIORITY_KOREAN
        .iter()
        .find(|k| lower.contains(**k))
        .map(|k| k.to_string())
}

fn age_days(ctx: &RuleContext<'_>) -> Option<i64> {
    ctx.snapshot
        .account_created_at
        .map(|created| (ctx.now - created).num_days())
}

fn non_empty(s: &Option<String>) -> Option<&str> {
    s.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

pub struct NewAccount;

impl Rule for NewAccount {
    fn code(&self) -> &'static str {
        "META_NEW_ACCOUNT"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let limit = cfg.param_i64("days", 90);
        let days = age_days(ctx)?;
        (0..limit).contains(&days).then(|| Hit {
            explanation: format!("계정 생성 후 {days}일 경과 (기준 {limit}일 미만)"),
            evidence: json!({ "account_age_days": days, "limit_days": limit }),
        })
    }
}

pub struct ClaimMismatch;

impl Rule for ClaimMismatch {
    fn code(&self) -> &'static str {
        "META_CLAIM_MISMATCH"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let limit = cfg.param_i64("days", 180);
        let days = age_days(ctx)?;
        if !(0..limit).contains(&days) {
            return None;
        }
        let title = non_empty(&ctx.snapshot.claimed_title)?;
        let marker = seniority_claim(title)?;
        Some(Hit {
            explanation: format!("생성 {days}일 된 계정이 고위 직함('{title}')을 주장"),
            evidence: json!({ "account_age_days": days, "claimed_title": title, "marker": marker }),
        })
    }
}

pub struct LowActivityHighClaim;

impl Rule for LowActivityHighClaim {
    fn code(&self) -> &'static str {
        "META_LOW_ACTIVITY_HIGH_CLAIM"
    }

    fn evaluate(&self, ctx: &RuleContext<'_>, cfg: &RuleConfig) -> Option<Hit> {
        let max_posts = cfg.param_i64("max_posts", 3);
        let max_followers = cfg.param_i64("max_followers", 100);
        let posts = i64::from(ctx.snapshot.post_count?);
        let followers = i64::from(ctx.snapshot.followers_count?);
        let makes_claims = non_empty(&ctx.snapshot.claimed_title).is_some()
            || non_empty(&ctx.snapshot.claimed_company).is_some();
        (makes_claims && posts <= max_posts && followers <= max_followers).then(|| Hit {
            explanation: format!("게시물 {posts}개·팔로워 {followers}명뿐인데 경력 정보를 내세움"),
            evidence: json!({ "posts": posts, "followers": followers }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seniority_matches_tokens_not_substrings() {
        assert_eq!(seniority_claim("Sr. Engineer").as_deref(), Some("sr"));
        assert_eq!(seniority_claim("Head of Platform").as_deref(), Some("head"));
        assert_eq!(seniority_claim("Staffing Coordinator"), None);
        assert_eq!(seniority_claim("수석 연구원").as_deref(), Some("수석"));
        assert_eq!(seniority_claim("Developer"), None);
    }
}
