use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::Auth,
    db,
    domain::{CaseVerdict, RiskLevel, Role},
    error::AppError,
    AppState,
};

#[derive(Deserialize)]
pub struct ListParams {
    status: Option<String>,
    level: Option<String>,
}

/// `GET /cases` — analyst queue, most severe first.
pub async fn list(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<ListParams>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    if let Some(s) = &p.status {
        if !["NEW", "IN_REVIEW", "CLOSED"].contains(&s.as_str()) {
            return Err(AppError::bad_request("unknown status"));
        }
    }
    if let Some(l) = &p.level {
        if RiskLevel::parse(l).is_none() {
            return Err(AppError::bad_request("unknown level"));
        }
    }
    let rows = sqlx::query(
        "SELECT c.id, c.report_id, c.status::text AS status, c.verdict::text AS verdict,
                c.assigned_to, c.opened_at, l.level::text AS level, l.score::float8 AS score,
                a.platform::text AS platform, a.handle
         FROM cases c
         JOIN reports r ON r.id = c.report_id
         JOIN external_accounts a ON a.id = r.account_id
         LEFT JOIN LATERAL (
             SELECT level, score FROM assessments x
             WHERE x.report_id = r.id ORDER BY x.created_at DESC LIMIT 1
         ) l ON TRUE
         WHERE ($1::text IS NULL OR c.status::text = $1)
           AND ($2::text IS NULL OR l.level::text = $2)
         ORDER BY l.level DESC NULLS LAST, c.opened_at DESC
         LIMIT 200",
    )
    .bind(p.status)
    .bind(p.level)
    .fetch_all(&st.pool)
    .await?;

    let items = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "report_id": r.try_get::<Uuid, _>("report_id")?,
                "status": r.try_get::<String, _>("status")?,
                "verdict": r.try_get::<Option<String>, _>("verdict")?,
                "assigned_to": r.try_get::<Option<Uuid>, _>("assigned_to")?,
                "opened_at": r.try_get::<DateTime<Utc>, _>("opened_at")?,
                "level": r.try_get::<Option<String>, _>("level")?,
                "score": r.try_get::<Option<f64>, _>("score")?,
                "platform": r.try_get::<String, _>("platform")?,
                "handle": r.try_get::<String, _>("handle")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "items": items })))
}

/// `GET /cases/:id` — case, reported account, latest assessment and the event timeline.
pub async fn get_one(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    let c = sqlx::query(
        "SELECT c.id, c.report_id, c.status::text AS status, c.verdict::text AS verdict,
                c.verdict_note, c.assigned_to, c.opened_at, c.closed_at,
                a.platform::text AS platform, a.handle, l.level::text AS level,
                l.score::float8 AS score
         FROM cases c
         JOIN reports r ON r.id = c.report_id
         JOIN external_accounts a ON a.id = r.account_id
         LEFT JOIN LATERAL (
             SELECT level, score FROM assessments x
             WHERE x.report_id = r.id ORDER BY x.created_at DESC LIMIT 1
         ) l ON TRUE
         WHERE c.id = $1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    let events = sqlx::query(
        "SELECT id, actor_id, event_type, body, created_at
         FROM case_events WHERE case_id = $1 ORDER BY created_at, id",
    )
    .bind(id)
    .fetch_all(&st.pool)
    .await?
    .iter()
    .map(|e| -> Result<Value, sqlx::Error> {
        Ok(json!({
            "id": e.try_get::<Uuid, _>("id")?,
            "actor_id": e.try_get::<Uuid, _>("actor_id")?,
            "type": e.try_get::<String, _>("event_type")?,
            "body": e.try_get::<Option<String>, _>("body")?,
            "created_at": e.try_get::<DateTime<Utc>, _>("created_at")?,
        }))
    })
    .collect::<Result<Vec<_>, _>>()?;

    db::audit(
        &st.pool,
        claims.sub,
        "VIEW_CASE",
        "case",
        Some(id),
        json!({}),
    )
    .await;

    Ok(Json(json!({
        "id": id,
        "report_id": c.try_get::<Uuid, _>("report_id")?,
        "status": c.try_get::<String, _>("status")?,
        "verdict": c.try_get::<Option<String>, _>("verdict")?,
        "verdict_note": c.try_get::<Option<String>, _>("verdict_note")?,
        "assigned_to": c.try_get::<Option<Uuid>, _>("assigned_to")?,
        "opened_at": c.try_get::<DateTime<Utc>, _>("opened_at")?,
        "closed_at": c.try_get::<Option<DateTime<Utc>>, _>("closed_at")?,
        "account": {
            "platform": c.try_get::<String, _>("platform")?,
            "handle": c.try_get::<String, _>("handle")?,
        },
        "level": c.try_get::<Option<String>, _>("level")?,
        "score": c.try_get::<Option<f64>, _>("score")?,
        "events": events,
    })))
}

/// Distinguishes "field absent" (`None`) from "explicit null" (`Some(None)`), so a PATCH can
/// both leave the assignee alone and clear it.
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

#[derive(Deserialize)]
pub struct PatchBody {
    status: Option<String>,
    #[serde(default, deserialize_with = "present")]
    assigned_to: Option<Option<Uuid>>,
}

/// `PATCH /cases/:id` — start review, reopen, assign or unassign.
/// Closing is only possible through `POST /cases/:id/verdict`, so a closed case always has a label.
pub async fn patch(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
    Json(body): Json<PatchBody>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    let new_status = match body.status.as_deref() {
        None => None,
        Some(s @ ("NEW" | "IN_REVIEW")) => Some(s),
        Some("CLOSED") => {
            return Err(AppError::bad_request(
                "close a case with POST /cases/:id/verdict",
            ))
        }
        Some(_) => return Err(AppError::bad_request("unknown status")),
    };
    if new_status.is_none() && body.assigned_to.is_none() {
        return Err(AppError::bad_request("nothing to update"));
    }

    let mut tx = st.pool.begin().await?;
    let current = sqlx::query(
        "SELECT status::text AS status, assigned_to FROM cases WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    let old_status: String = current.try_get("status")?;
    let old_assignee: Option<Uuid> = current.try_get("assigned_to")?;

    if let Some(Some(uid)) = body.assigned_to {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users
                            WHERE id = $1 AND is_active AND role IN ('ANALYST','ADMIN'))",
        )
        .bind(uid)
        .fetch_one(&mut *tx)
        .await?;
        if !ok {
            return Err(AppError::bad_request(
                "assignee must be an active analyst or admin",
            ));
        }
    }

    let set_assignee = body.assigned_to.is_some();
    let assignee = body.assigned_to.flatten();
    // Reopening a closed case drops the old label: it no longer describes the case.
    sqlx::query(
        "UPDATE cases SET
             status = COALESCE($2::text::case_status, status),
             assigned_to = CASE WHEN $3 THEN $4 ELSE assigned_to END,
             verdict = CASE WHEN $2::text IS NOT NULL AND status = 'CLOSED' THEN NULL ELSE verdict END,
             verdict_note = CASE WHEN $2::text IS NOT NULL AND status = 'CLOSED' THEN NULL ELSE verdict_note END,
             closed_at = CASE WHEN $2::text IS NOT NULL AND status = 'CLOSED' THEN NULL ELSE closed_at END
         WHERE id = $1",
    )
    .bind(id)
    .bind(new_status)
    .bind(set_assignee)
    .bind(assignee)
    .execute(&mut *tx)
    .await?;

    if let Some(s) = new_status.filter(|s| *s != old_status) {
        sqlx::query(
            "INSERT INTO case_events (case_id, actor_id, event_type, body)
             VALUES ($1, $2, 'STATUS_CHANGE', $3)",
        )
        .bind(id)
        .bind(claims.sub)
        .bind(format!("{old_status} -> {s}"))
        .execute(&mut *tx)
        .await?;
    }
    if set_assignee && assignee != old_assignee {
        sqlx::query(
            "INSERT INTO case_events (case_id, actor_id, event_type, body)
             VALUES ($1, $2, 'ASSIGN', $3)",
        )
        .bind(id)
        .bind(claims.sub)
        .bind(assignee.map_or_else(|| "unassigned".to_string(), |u| u.to_string()))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    db::audit(
        &st.pool,
        claims.sub,
        "UPDATE_CASE",
        "case",
        Some(id),
        json!({ "status": new_status, "assigned_to": assignee, "assignee_changed": set_assignee }),
    )
    .await;
    Ok(Json(json!({
        "id": id,
        "status": new_status.unwrap_or(&old_status),
        "assigned_to": if set_assignee { assignee } else { old_assignee },
    })))
}

#[derive(Deserialize)]
pub struct CommentBody {
    body: String,
}

/// `POST /cases/:id/comments` — analyst note on the case timeline.
pub async fn comment(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
    Json(body): Json<CommentBody>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    claims.role.require(Role::Analyst)?;
    let text = body.body.trim();
    if text.is_empty() || text.len() > 5000 {
        return Err(AppError::bad_request("comment must be 1-5000 characters"));
    }
    let event_id: Uuid = sqlx::query_scalar(
        "INSERT INTO case_events (case_id, actor_id, event_type, body)
         SELECT id, $2, 'COMMENT', $3 FROM cases WHERE id = $1
         RETURNING id",
    )
    .bind(id)
    .bind(claims.sub)
    .bind(text)
    .fetch_optional(&st.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    db::audit(
        &st.pool,
        claims.sub,
        "CASE_COMMENT",
        "case",
        Some(id),
        json!({ "event_id": event_id }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(json!({ "id": event_id }))))
}

#[derive(Deserialize)]
pub struct VerdictBody {
    verdict: CaseVerdict,
    note: Option<String>,
}

/// `POST /cases/:id/verdict` — close a case with a true/false-positive label (training feedback).
pub async fn verdict(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
    Json(body): Json<VerdictBody>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;
    if body.note.as_deref().is_some_and(|n| n.len() > 2000) {
        return Err(AppError::bad_request(
            "note must be at most 2000 characters",
        ));
    }

    let mut tx = st.pool.begin().await?;
    let report_id: Uuid = sqlx::query_scalar(
        "UPDATE cases
         SET verdict = $2::text::case_verdict, verdict_note = $3, status = 'CLOSED',
             closed_at = now(), assigned_to = COALESCE(assigned_to, $4)
         WHERE id = $1
         RETURNING report_id",
    )
    .bind(id)
    .bind(body.verdict.as_str())
    .bind(&body.note)
    .bind(claims.sub)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;

    sqlx::query(
        "INSERT INTO case_events (case_id, actor_id, event_type, body)
         VALUES ($1, $2, 'VERDICT', $3)",
    )
    .bind(id)
    .bind(claims.sub)
    .bind(body.verdict.as_str())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    db::audit(
        &st.pool,
        claims.sub,
        "CASE_VERDICT",
        "case",
        Some(id),
        json!({ "verdict": body.verdict.as_str(), "report_id": report_id }),
    )
    .await;

    Ok(Json(
        json!({ "id": id, "status": "CLOSED", "verdict": body.verdict.as_str() }),
    ))
}
