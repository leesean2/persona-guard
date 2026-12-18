//! `GET /metrics` — Prometheus text format, for the operator's monitoring (not for analysts).
//!
//! Off unless `METRICS_TOKEN` is set (then 404, as if it did not exist); with it, the request
//! must carry `Authorization: Bearer <that token>`. Only counts and ages: no report content, no
//! handles, no user ids.

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};
use sqlx::Row;

use crate::AppState;

/// Compares through fixed-size digests, so the time taken does not depend on how many leading
/// characters of a guess are right.
fn token_matches(given: &str, expected: &str) -> bool {
    let a = Sha256::digest(given.as_bytes());
    let b = Sha256::digest(expected.as_bytes());
    a.iter().zip(b.iter()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn authorized(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| token_matches(t.trim(), expected))
}

fn gauge(out: &mut String, name: &str, help: &str) {
    out.push_str(&format!("# HELP {name} {help}\n# TYPE {name} gauge\n"));
}

async fn by_status(
    st: &AppState,
    sql: &'static str,
    known: &[&str],
) -> Result<Vec<(String, i64)>, sqlx::Error> {
    let rows = sqlx::query(sql).fetch_all(&st.pool).await?;
    let mut seen: Vec<(String, i64)> = known.iter().map(|k| (k.to_string(), 0)).collect();
    for r in rows {
        let (k, n): (String, i64) = (r.try_get("k")?, r.try_get("n")?);
        match seen.iter_mut().find(|(s, _)| *s == k) {
            Some(e) => e.1 = n,
            None => seen.push((k, n)),
        }
    }
    Ok(seen)
}

async fn render(st: &AppState) -> Result<String, sqlx::Error> {
    let mut out = String::new();
    gauge(&mut out, "persona_guard_up", "1 while the process answers.");
    out.push_str("persona_guard_up 1\n");

    let jobs = by_status(
        st,
        "SELECT status AS k, count(*)::bigint AS n FROM evaluation_jobs GROUP BY status",
        &["PENDING", "RUNNING", "DONE", "FAILED"],
    )
    .await?;
    gauge(
        &mut out,
        "persona_guard_evaluation_jobs",
        "Evaluation jobs by status.",
    );
    for (k, n) in &jobs {
        out.push_str(&format!(
            "persona_guard_evaluation_jobs{{status=\"{k}\"}} {n}\n"
        ));
    }
    let oldest: Option<f64> = sqlx::query(
        "SELECT extract(epoch FROM now() - min(created_at))::float8 AS v
         FROM evaluation_jobs WHERE status = 'PENDING' AND run_after <= now()",
    )
    .fetch_one(&st.pool)
    .await?
    .try_get("v")?;
    gauge(
        &mut out,
        "persona_guard_evaluation_oldest_pending_seconds",
        "Age of the oldest runnable evaluation job (0 when none).",
    );
    out.push_str(&format!(
        "persona_guard_evaluation_oldest_pending_seconds {:.0}\n",
        oldest.unwrap_or(0.0).max(0.0)
    ));

    let alerts = by_status(
        st,
        "SELECT status AS k, count(*)::bigint AS n FROM alert_deliveries GROUP BY status",
        &["PENDING", "RUNNING", "DONE", "FAILED"],
    )
    .await?;
    gauge(
        &mut out,
        "persona_guard_alert_deliveries",
        "Alert deliveries by status.",
    );
    for (k, n) in &alerts {
        out.push_str(&format!(
            "persona_guard_alert_deliveries{{status=\"{k}\"}} {n}\n"
        ));
    }

    let cases = by_status(
        st,
        "SELECT status::text AS k, count(*)::bigint AS n FROM cases GROUP BY status",
        &["NEW"],
    )
    .await?;
    gauge(&mut out, "persona_guard_cases", "Cases by status.");
    for (k, n) in &cases {
        out.push_str(&format!("persona_guard_cases{{status=\"{k}\"}} {n}\n"));
    }

    let reports: i64 = sqlx::query("SELECT count(*)::bigint AS n FROM reports")
        .fetch_one(&st.pool)
        .await?
        .try_get("n")?;
    gauge(
        &mut out,
        "persona_guard_reports",
        "Reports currently stored (retention removes old ones).",
    );
    out.push_str(&format!("persona_guard_reports {reports}\n"));
    Ok(out)
}

pub async fn metrics(State(st): State<AppState>, headers: HeaderMap) -> Response {
    let Some(expected) = st.metrics_token.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !authorized(&headers, expected) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            "unauthorized",
        )
            .into_response();
    }
    match render(&st).await {
        Ok(body) => (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        Err(e) => {
            tracing::warn!(error = %e, "metrics query failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_bearer_token_passes() {
        let mut h = HeaderMap::new();
        assert!(!authorized(&h, "secret-token-0123456789"));
        h.insert(
            header::AUTHORIZATION,
            "Bearer secret-token-0123456789".parse().unwrap(),
        );
        assert!(authorized(&h, "secret-token-0123456789"));
        h.insert(
            header::AUTHORIZATION,
            "Bearer secret-token-0123456780".parse().unwrap(),
        );
        assert!(!authorized(&h, "secret-token-0123456789"));
        h.insert(
            header::AUTHORIZATION,
            "secret-token-0123456789".parse().unwrap(),
        );
        assert!(!authorized(&h, "secret-token-0123456789"));
    }
}
