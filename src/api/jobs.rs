use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{auth::Auth, db, domain::Role, error::AppError, queue::JobStatus, AppState};

/// `GET /stats/queue` — backlog health for analysts: counts per status, how long the oldest
/// runnable job has been waiting, and how many are being retried.
pub async fn stats(
    State(st): State<AppState>,
    Auth(claims): Auth,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    let counts = sqlx::query(
        "SELECT status AS k, count(*)::bigint AS n FROM evaluation_jobs GROUP BY status",
    )
    .fetch_all(&st.pool)
    .await?;
    let mut by_status = Map::new();
    for s in ["PENDING", "RUNNING", "DONE", "FAILED"] {
        by_status.insert(s.to_string(), json!(0));
    }
    for r in &counts {
        by_status.insert(
            r.try_get::<String, _>("k")?,
            json!(r.try_get::<i64, _>("n")?),
        );
    }
    let row = sqlx::query(
        "SELECT extract(epoch FROM now() - min(created_at))::float8 AS oldest,
                count(*) FILTER (WHERE attempts > 0)::bigint AS retrying
         FROM evaluation_jobs WHERE status = 'PENDING' AND run_after <= now()
            OR status = 'PENDING' AND attempts > 0",
    )
    .fetch_one(&st.pool)
    .await?;
    let alert_counts = sqlx::query(
        "SELECT status AS k, count(*)::bigint AS n FROM alert_deliveries GROUP BY status",
    )
    .fetch_all(&st.pool)
    .await?;
    let mut alerts = Map::new();
    for s in ["PENDING", "RUNNING", "DONE", "FAILED"] {
        alerts.insert(s.to_string(), json!(0));
    }
    for r in &alert_counts {
        alerts.insert(
            r.try_get::<String, _>("k")?,
            json!(r.try_get::<i64, _>("n")?),
        );
    }
    Ok(Json(json!({
        "by_status": by_status,
        "oldest_pending_seconds": row.try_get::<Option<f64>, _>("oldest")?,
        "retrying": row.try_get::<i64, _>("retrying")?,
        "alerts_by_status": alerts,
    })))
}

#[derive(Deserialize)]
pub struct ListParams {
    status: Option<String>,
    limit: Option<i64>,
}

/// `GET /jobs` — admin only: job rows including the last error text (which may mention internals).
pub async fn list(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<ListParams>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Admin)?;
    if p.status
        .as_deref()
        .is_some_and(|s| JobStatus::parse(s).is_none())
    {
        return Err(AppError::bad_request("unknown status"));
    }
    let rows = sqlx::query(
        "SELECT id, report_id, status, attempts, max_attempts, run_after, last_error, created_at,
                finished_at
         FROM evaluation_jobs WHERE ($1::text IS NULL OR status = $1)
         ORDER BY created_at DESC LIMIT $2",
    )
    .bind(p.status)
    .bind(p.limit.unwrap_or(50).clamp(1, 200))
    .fetch_all(&st.pool)
    .await?;
    let items = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "report_id": r.try_get::<Uuid, _>("report_id")?,
                "status": r.try_get::<String, _>("status")?,
                "attempts": r.try_get::<i32, _>("attempts")?,
                "max_attempts": r.try_get::<i32, _>("max_attempts")?,
                "run_after": r.try_get::<DateTime<Utc>, _>("run_after")?,
                "last_error": r.try_get::<Option<String>, _>("last_error")?,
                "created_at": r.try_get::<DateTime<Utc>, _>("created_at")?,
                "finished_at": r.try_get::<Option<DateTime<Utc>>, _>("finished_at")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "items": items })))
}

/// `POST /jobs/:id/retry` — admin requeues a FAILED job with a fresh attempt budget.
pub async fn retry(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Admin)?;
    let report_id: Uuid = sqlx::query_scalar(
        "UPDATE evaluation_jobs
         SET status = 'PENDING', attempts = 0, run_after = now(), last_error = NULL,
             finished_at = NULL, locked_at = NULL
         WHERE id = $1 AND status = 'FAILED'
         RETURNING report_id",
    )
    .bind(id)
    // Only FAILED jobs can be retried; anything else is indistinguishable from "not found".
    .fetch_optional(&st.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    st.queue_wake.notify_one();
    db::audit(
        &st.pool,
        claims.sub,
        "RETRY_JOB",
        "report",
        Some(report_id),
        json!({ "job_id": id }),
    )
    .await;
    Ok(Json(json!({ "id": id, "status": "PENDING" })))
}
