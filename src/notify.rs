//! Outbound alerts for high-risk reports (Slack-compatible incoming webhook).
//!
//! The payload deliberately carries ids, level, score and rule codes only — no handle, summary or
//! message text — so the alert channel never becomes a second copy of the personal data.

use std::time::Duration;

use serde_json::json;
use uuid::Uuid;

use crate::{domain::RiskLevel, AppState};

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("static reqwest client configuration is valid")
}

pub fn payload(
    report_id: Uuid,
    case_id: Uuid,
    level: RiskLevel,
    score: f64,
    rules: &[String],
) -> serde_json::Value {
    json!({
        "text": format!(
            "[persona-guard] {} 위험 신고 접수 (점수 {:.0}) — 케이스 {}",
            level.as_str(), score, case_id
        ),
        "report_id": report_id,
        "case_id": case_id,
        "level": level.as_str(),
        "score": score,
        "rules": rules,
    })
}

/// Fire-and-forget: a slow or failing webhook must never delay or fail the report itself.
pub fn high_risk(
    st: &AppState,
    report_id: Uuid,
    case_id: Uuid,
    level: RiskLevel,
    score: f64,
    rules: Vec<String>,
) {
    if level < RiskLevel::High {
        return;
    }
    tracing::warn!(%report_id, level = level.as_str(), "high-risk report filed");
    let Some(url) = st.webhook_url.clone() else { return };
    let client = st.http.clone();
    let body = payload(report_id, case_id, level, score, &rules);
    tokio::spawn(async move {
        match client.post(&url).json(&body).send().await {
            Ok(res) if res.status().is_success() => {}
            Ok(res) => tracing::error!(status = %res.status(), "alert webhook rejected the request"),
            Err(e) => tracing::error!(error = %e, "alert webhook failed"),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_has_no_personal_fields() {
        let p = payload(Uuid::nil(), Uuid::nil(), RiskLevel::High, 70.0, &["REQ_FILE_INSTALL".into()]);
        let keys: Vec<_> = p.as_object().unwrap().keys().cloned().collect();
        for k in ["handle", "summary", "body", "bio_text"] {
            assert!(!keys.contains(&k.to_string()));
        }
        assert_eq!(p["level"], "HIGH");
    }
}
