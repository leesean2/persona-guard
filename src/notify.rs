//! Outbound alerts for high-risk reports (Slack-compatible incoming webhook).
//!
//! The payload deliberately carries ids, level, score and rule codes only — no handle, summary or
//! message text — so the alert channel never becomes a second copy of the personal data.
//!
//! Delivery uses a transactional outbox (`alert_deliveries`):
//!
//! * [`enqueue`] runs inside the transaction that stores the assessment, so an alert exists if and
//!   only if the assessment does. A crash between "assessment saved" and "alert sent" no longer
//!   loses it, and an evaluation attempt that loses its lease rolls its alert back with it.
//! * [`deliver_one`] claims rows with `FOR UPDATE SKIP LOCKED`, POSTs them and retries transient
//!   failures (network errors, timeouts, 408/425/429, 5xx) with exponential backoff, up to
//!   `max_attempts`. Other 4xx and 3xx answers are configuration errors and fail at once.
//! * Delivery is **at least once**: if the process dies after the receiver accepted a POST but
//!   before the row is marked, it is sent again. Every request carries the same `Idempotency-Key`
//!   header and `delivery_id` field for a given alert so a receiver can drop duplicates.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sqlx::{PgExecutor, PgPool, Row};
use uuid::Uuid;

use crate::{domain::RiskLevel, queue::backoff_secs, AppState};

/// A `RUNNING` delivery untouched for this long belongs to a dead worker (requests time out
/// after 5 seconds, so a live worker never holds a lease this long).
pub const STALE_AFTER_SECS: f64 = 120.0;
const IDLE_POLL: Duration = Duration::from_secs(2);

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        // Following a redirect would turn the POST into a GET, or send the alert somewhere the
        // operator never configured. Treat a redirect as a configuration error instead.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("static reqwest client configuration is valid")
}

pub fn payload(
    report_id: Uuid,
    case_id: Uuid,
    level: RiskLevel,
    score: f64,
    rules: &[String],
) -> Value {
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

pub fn should_alert(level: RiskLevel) -> bool {
    level >= RiskLevel::High
}

/// Queues an alert. Call it inside the transaction that stores the assessment.
pub async fn enqueue(
    e: impl PgExecutor<'_>,
    report_id: Uuid,
    payload: &Value,
) -> Result<Uuid, sqlx::Error> {
    sqlx::query_scalar(
        "INSERT INTO alert_deliveries (report_id, payload) VALUES ($1, $2) RETURNING id",
    )
    .bind(report_id)
    .bind(payload)
    .fetch_one(e)
    .await
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    /// Worth trying again later.
    Retry(String),
    /// Will not get better by retrying (bad url, auth, payload rejected, redirect).
    Permanent(String),
}

/// How the receiver's HTTP status is treated.
pub fn classify_status(status: u16) -> Outcome {
    match status {
        200..=299 => Outcome::Delivered,
        408 | 425 | 429 | 500..=599 => Outcome::Retry(format!("receiver answered {status}")),
        _ => Outcome::Permanent(format!("receiver answered {status}")),
    }
}

struct Claimed {
    id: Uuid,
    payload: Value,
    attempts: i32,
    max_attempts: i32,
    /// Lease marker; every later write for this attempt must still match it.
    locked_at: DateTime<Utc>,
}

async fn claim(pool: &PgPool) -> Result<Option<Claimed>, sqlx::Error> {
    let row = sqlx::query(
        "UPDATE alert_deliveries SET status = 'RUNNING', locked_at = now(), attempts = attempts + 1
         WHERE id = (
             SELECT id FROM alert_deliveries
             WHERE (status = 'PENDING' AND run_after <= now())
                OR (status = 'RUNNING' AND locked_at < now() - make_interval(secs => $1::float8))
             ORDER BY run_after, created_at
             FOR UPDATE SKIP LOCKED LIMIT 1)
         RETURNING id, payload, attempts, max_attempts, locked_at",
    )
    .bind(STALE_AFTER_SECS)
    .fetch_optional(pool)
    .await?;
    row.map(|r| {
        Ok(Claimed {
            id: r.try_get("id")?,
            payload: r.try_get("payload")?,
            attempts: r.try_get("attempts")?,
            max_attempts: r.try_get("max_attempts")?,
            locked_at: r.try_get("locked_at")?,
        })
    })
    .transpose()
}

async fn send(st: &AppState, url: &str, c: &Claimed) -> (Outcome, Option<i32>) {
    let mut body = c.payload.clone();
    if let Some(o) = body.as_object_mut() {
        o.insert("delivery_id".into(), json!(c.id));
    }
    match st
        .http
        .post(url)
        .header("Idempotency-Key", c.id.to_string())
        .json(&body)
        .send()
        .await
    {
        Ok(res) => {
            let status = res.status().as_u16();
            (classify_status(status), Some(i32::from(status)))
        }
        // Timeouts, refused connections, DNS failures. `without_url`: a Slack-style webhook url
        // carries its secret in the path and must not end up in logs or in `last_error`.
        Err(e) => (
            Outcome::Retry(format!("request failed: {}", e.without_url())),
            None,
        ),
    }
}

/// Records the outcome if this attempt still holds the lease. Returns the new status, or `None`
/// when the lease was lost (another worker took the row over).
async fn finish(
    pool: &PgPool,
    c: &Claimed,
    outcome: &Outcome,
    http_status: Option<i32>,
) -> Result<Option<String>, sqlx::Error> {
    let q = match outcome {
        Outcome::Delivered => sqlx::query_scalar(
            "UPDATE alert_deliveries
             SET status = 'DONE', finished_at = now(), locked_at = NULL, last_error = NULL,
                 last_status = $3
             WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
             RETURNING status",
        )
        .bind(c.id)
        .bind(c.locked_at)
        .bind(http_status),
        Outcome::Retry(msg) => sqlx::query_scalar(
            "UPDATE alert_deliveries SET
                 status = CASE WHEN attempts >= max_attempts THEN 'FAILED' ELSE 'PENDING' END,
                 run_after = now() + make_interval(secs => $3::float8),
                 finished_at = CASE WHEN attempts >= max_attempts THEN now() END,
                 locked_at = NULL, last_error = $4, last_status = $5
             WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
             RETURNING status",
        )
        .bind(c.id)
        .bind(c.locked_at)
        .bind(backoff_secs(c.attempts))
        .bind(msg.chars().take(500).collect::<String>())
        .bind(http_status),
        Outcome::Permanent(msg) => sqlx::query_scalar(
            "UPDATE alert_deliveries
             SET status = 'FAILED', finished_at = now(), locked_at = NULL, last_error = $3,
                 last_status = $4
             WHERE id = $1 AND status = 'RUNNING' AND locked_at = $2
             RETURNING status",
        )
        .bind(c.id)
        .bind(c.locked_at)
        .bind(msg.chars().take(500).collect::<String>())
        .bind(http_status),
    };
    q.fetch_optional(pool).await
}

/// Claims and attempts one alert. `Ok(true)` means one was handled (whatever the outcome);
/// `Ok(false)` when there is nothing due, or no webhook is configured (rows then wait).
pub async fn deliver_one(st: &AppState) -> Result<bool, sqlx::Error> {
    let Some(url) = st.webhook_url.as_deref() else {
        return Ok(false);
    };
    let Some(c) = claim(&st.pool).await? else {
        return Ok(false);
    };
    if c.attempts > c.max_attempts {
        // Only reachable when earlier attempts died without recording a result.
        finish(
            &st.pool,
            &c,
            &Outcome::Permanent("exceeded max attempts".into()),
            None,
        )
        .await?;
        return Ok(true);
    }
    let (outcome, http_status) = send(st, url, &c).await;
    match finish(&st.pool, &c, &outcome, http_status)
        .await?
        .as_deref()
    {
        None => {
            tracing::warn!(alert = %c.id, "alert lease lost while sending; another worker owns it")
        }
        Some("FAILED") => {
            tracing::error!(alert = %c.id, attempt = c.attempts, ?outcome, "alert delivery failed permanently")
        }
        Some("PENDING") => {
            tracing::warn!(alert = %c.id, attempt = c.attempts, ?outcome, "alert delivery will be retried")
        }
        _ => {}
    }
    Ok(true)
}

/// Starts the delivery worker. Rows left `RUNNING` by a crash are picked up through the
/// stale-lease rule.
///
/// Like the evaluation workers it finishes the alert in flight and then stops once `shutdown`
/// turns `true` (or its sender is dropped).
pub fn spawn_deliverer(
    st: AppState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tracing::info!("alert delivery worker started");
        while !*shutdown.borrow() {
            match deliver_one(&st).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => tracing::error!(error = ?e, "alert poll failed"),
            }
            tokio::select! {
                _ = tokio::time::sleep(IDLE_POLL) => {}
                r = shutdown.changed() => if r.is_err() { break },
            }
        }
        tracing::info!("alert delivery worker stopped");
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_has_no_personal_fields() {
        let p = payload(
            Uuid::nil(),
            Uuid::nil(),
            RiskLevel::High,
            70.0,
            &["REQ_FILE_INSTALL".into()],
        );
        let keys: Vec<_> = p.as_object().unwrap().keys().cloned().collect();
        for k in ["handle", "summary", "body", "bio_text"] {
            assert!(!keys.contains(&k.to_string()));
        }
        assert_eq!(p["level"], "HIGH");
    }

    #[test]
    fn transient_answers_are_retried_and_configuration_errors_are_not() {
        assert_eq!(classify_status(200), Outcome::Delivered);
        assert_eq!(classify_status(204), Outcome::Delivered);
        for s in [408, 425, 429, 500, 502, 503] {
            assert!(matches!(classify_status(s), Outcome::Retry(_)), "{s}");
        }
        for s in [301, 302, 400, 401, 403, 404, 410] {
            assert!(matches!(classify_status(s), Outcome::Permanent(_)), "{s}");
        }
    }

    #[test]
    fn only_high_and_critical_alert() {
        assert!(!should_alert(RiskLevel::Low) && !should_alert(RiskLevel::Medium));
        assert!(should_alert(RiskLevel::High) && should_alert(RiskLevel::Critical));
    }
}
