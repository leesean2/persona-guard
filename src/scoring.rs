use serde::Serialize;
use serde_json::Value;

use crate::domain::RiskLevel;

#[derive(Debug, Clone, Serialize)]
pub struct Signal {
    pub rule: String,
    pub category: &'static str,
    pub contribution: f64,
    pub explanation: String,
    pub evidence: Value,
    #[serde(skip)]
    pub critical: bool,
}

pub fn level_for_score(score: f64) -> RiskLevel {
    match score {
        s if s < 30.0 => RiskLevel::Low,
        s if s < 55.0 => RiskLevel::Medium,
        s if s < 80.0 => RiskLevel::High,
        _ => RiskLevel::Critical,
    }
}

/// `score = min(100, sum(contributions))`. A critical signal forces `Critical` regardless of score.
pub fn combine(signals: &[Signal]) -> (f64, RiskLevel) {
    let score = signals
        .iter()
        .map(|s| s.contribution)
        .sum::<f64>()
        .clamp(0.0, 100.0);
    let level = if signals.iter().any(|s| s.critical) {
        RiskLevel::Critical
    } else {
        level_for_score(score)
    };
    (score, level)
}

/// Plain-language next steps for the reporter. Deliberately conservative: never "block", only
/// "stop and verify" — the final judgement belongs to a human analyst.
pub fn recommended_actions<'a>(
    level: RiskLevel,
    rule_codes: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let codes: Vec<&str> = rule_codes.into_iter().collect();
    let has = |c: &str| codes.contains(&c);
    let mut out = Vec::new();

    if has("REQ_FILE_INSTALL") || has("REQ_CODING_TEST_EXTERNAL") {
        out.push("받은 파일·저장소를 업무 기기에서 실행하거나 설치하지 마세요.".to_string());
    }
    if has("IOC_DOMAIN_MATCH") || has("IOC_HANDLE_MATCH") {
        out.push(
            "알려진 위협 지표와 일치합니다. 링크를 열지 말고 즉시 보안팀에 알리세요.".to_string(),
        );
    }
    if has("REQ_CHANNEL_MOVE") || has("REQ_VIDEO_AVOID") {
        out.push(
            "처음 대화한 채널이 아닌 별도 경로(공식 회사 메일·전화)로 상대 신원을 재확인하세요."
                .to_string(),
        );
    }
    if level >= RiskLevel::High {
        out.push("대화 기록과 링크를 보존한 채 보안팀 검토를 기다리세요.".to_string());
    } else if level == RiskLevel::Medium {
        out.push("파일·링크 요청이 있으면 응하기 전에 보안팀에 문의하세요.".to_string());
    }
    if out.is_empty() {
        out.push(
            "현재 뚜렷한 위험 신호는 없습니다. 이상한 요청이 이어지면 다시 신고하세요.".to_string(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sig(c: f64, critical: bool) -> Signal {
        Signal {
            rule: "T".into(),
            category: "METADATA",
            contribution: c,
            explanation: String::new(),
            evidence: json!({}),
            critical,
        }
    }

    #[test]
    fn thresholds() {
        assert_eq!(level_for_score(0.0), RiskLevel::Low);
        assert_eq!(level_for_score(29.99), RiskLevel::Low);
        assert_eq!(level_for_score(30.0), RiskLevel::Medium);
        assert_eq!(level_for_score(55.0), RiskLevel::High);
        assert_eq!(level_for_score(80.0), RiskLevel::Critical);
    }

    #[test]
    fn score_is_capped() {
        let (score, level) = combine(&[sig(70.0, false), sig(70.0, false)]);
        assert_eq!(score, 100.0);
        assert_eq!(level, RiskLevel::Critical);
    }

    #[test]
    fn critical_signal_overrides_low_score() {
        let (score, level) = combine(&[sig(5.0, true)]);
        assert_eq!(score, 5.0);
        assert_eq!(level, RiskLevel::Critical);
    }

    #[test]
    fn actions_are_never_empty() {
        assert!(!recommended_actions(RiskLevel::Low, []).is_empty());
        let a = recommended_actions(RiskLevel::High, ["REQ_FILE_INSTALL"]);
        assert!(a.iter().any(|s| s.contains("실행하거나 설치하지")));
    }
}
