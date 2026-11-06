//! Analyst labels as data: how far collection has come, and a de-identified export for tuning.
//!
//! Rules are tuned with `POST /rules/simulate` against labelled cases, and a learned model would
//! need many more of them (see README, "실제 데이터"). These endpoints make the collection
//! measurable: how many decisive labels exist, how they are spread over risk levels, how often a
//! randomly sampled LOW/MEDIUM case turns out to be an attack (the rules' misses), and an export
//! that carries rule codes and verdicts but nothing about the people involved.

use axum::{
    extract::{Query, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{auth::Auth, db, domain::Role, error::AppError, AppState};

/// Decisive labels (TRUE/FALSE_POSITIVE) worth a weight review with `/rules/simulate`.
pub const WEIGHT_TUNING_TARGET: i64 = 100;
/// Decisive labels before a learned model is worth re-considering.
pub const ML_REVIEW_TARGET: i64 = 300;

/// `GET /stats/labels` — label collection progress (analysts+).
pub async fn stats(
    State(st): State<AppState>,
    Auth(claims): Auth,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Analyst)?;

    let verdicts = sqlx::query(
        "SELECT verdict::text AS k, count(*)::bigint AS n FROM cases
         WHERE verdict IS NOT NULL GROUP BY verdict",
    )
    .fetch_all(&st.pool)
    .await?;
    let mut by_verdict = Map::new();
    for v in ["TRUE_POSITIVE", "FALSE_POSITIVE", "UNDETERMINED"] {
        by_verdict.insert(v.into(), json!(0));
    }
    let mut decisive = 0;
    for r in &verdicts {
        let k: String = r.try_get("k")?;
        let n: i64 = r.try_get("n")?;
        if k != "UNDETERMINED" {
            decisive += n;
        }
        by_verdict.insert(k, json!(n));
    }

    // Per latest risk level: how many cases, how many labelled, and what the random review
    // sample says. For LOW/MEDIUM the sampled attack rate estimates what the rules miss.
    let levels = sqlx::query(
        "SELECT l.level::text AS level,
                count(*)::bigint AS cases,
                count(*) FILTER (WHERE c.verdict IS NOT NULL)::bigint AS labelled,
                count(*) FILTER (WHERE c.review_sampled_at IS NOT NULL)::bigint AS sampled,
                count(*) FILTER (WHERE c.review_sampled_at IS NOT NULL
                                   AND c.verdict IN ('TRUE_POSITIVE', 'FALSE_POSITIVE'))::bigint
                  AS sampled_decided,
                count(*) FILTER (WHERE c.review_sampled_at IS NOT NULL
                                   AND c.verdict = 'TRUE_POSITIVE')::bigint AS sampled_attacks
         FROM cases c
         LEFT JOIN LATERAL (
             SELECT level FROM assessments x
             WHERE x.report_id = c.report_id ORDER BY x.created_at DESC LIMIT 1
         ) l ON TRUE
         GROUP BY l.level
         ORDER BY l.level NULLS FIRST",
    )
    .fetch_all(&st.pool)
    .await?;
    let mut by_level = Map::new();
    for r in &levels {
        let level: Option<String> = r.try_get("level")?;
        let sampled_decided: i64 = r.try_get("sampled_decided")?;
        let sampled_attacks: i64 = r.try_get("sampled_attacks")?;
        by_level.insert(
            level.unwrap_or_else(|| "NOT_ASSESSED".into()),
            json!({
                "cases": r.try_get::<i64, _>("cases")?,
                "labelled": r.try_get::<i64, _>("labelled")?,
                "review_sampled": r.try_get::<i64, _>("sampled")?,
                "sampled_decided": sampled_decided,
                "sampled_attacks": sampled_attacks,
                // null until the sample has a decided label; small samples are only indicative
                "sampled_attack_rate": (sampled_decided > 0)
                    .then(|| sampled_attacks as f64 / sampled_decided as f64),
            }),
        );
    }

    let feedback = sqlx::query(
        "SELECT judgement AS k, count(*)::bigint AS n FROM signal_feedback GROUP BY judgement",
    )
    .fetch_all(&st.pool)
    .await?;
    let mut signal_feedback = Map::new();
    for j in ["CORRECT", "WRONG"] {
        signal_feedback.insert(j.into(), json!(0));
    }
    for r in &feedback {
        signal_feedback.insert(r.try_get("k")?, json!(r.try_get::<i64, _>("n")?));
    }

    let median_hours: Option<f64> = sqlx::query_scalar(
        "SELECT percentile_cont(0.5) WITHIN GROUP (
                    ORDER BY extract(epoch FROM closed_at - opened_at) / 3600.0)::float8
         FROM cases WHERE verdict IS NOT NULL AND closed_at IS NOT NULL",
    )
    .fetch_one(&st.pool)
    .await?;

    Ok(Json(json!({
        "by_verdict": by_verdict,
        "by_level": by_level,
        "signal_feedback": signal_feedback,
        "median_hours_to_verdict": median_hours,
        "progress": {
            "decisive_labels": decisive,
            "weight_tuning_target": WEIGHT_TUNING_TARGET,
            "ml_review_target": ML_REVIEW_TARGET,
            "ready_for_weight_tuning": decisive >= WEIGHT_TUNING_TARGET,
            "ready_for_ml_review": decisive >= ML_REVIEW_TARGET,
        },
    })))
}

#[derive(Deserialize)]
pub struct ExportParams {
    /// Page cursor: the `next_after` of the previous page.
    after: Option<Uuid>,
    limit: Option<i64>,
}

/// `GET /labels/export` — labelled cases as a de-identified dataset (admins only).
///
/// Each row pairs the verdict with the assessment the analyst was looking at (the latest one
/// created before the case was closed), its rule codes, level, score and engine version, plus
/// the per-signal feedback and whether the case came from the random review sample.
/// It contains no handle, message, domain, evidence or verdict note (free text): only what the
/// retention policy keeps anyway for rule tuning.
pub async fn export(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<ExportParams>,
) -> Result<Json<Value>, AppError> {
    claims.role.require(Role::Admin)?;
    let limit = p.limit.unwrap_or(500);
    if !(1..=1000).contains(&limit) {
        return Err(AppError::bad_request("limit must be between 1 and 1000"));
    }
    let rows = sqlx::query(
        "SELECT c.id, c.verdict::text AS verdict, c.closed_at::date::text AS closed_on,
                c.review_sampled_at IS NOT NULL AS review_sampled,
                j.level::text AS level, j.score::float8 AS score, j.engine_version,
                COALESCE((SELECT array_agg(d.code ORDER BY d.code)
                          FROM signals s JOIN detection_rules d ON d.id = s.rule_id
                          WHERE s.assessment_id = j.id), '{}') AS rules,
                COALESCE((SELECT jsonb_object_agg(f.rule_code, f.judgement)
                          FROM signal_feedback f WHERE f.case_id = c.id), '{}'::jsonb) AS feedback,
                (SELECT count(*) FROM assessments x WHERE x.report_id = c.report_id)::bigint
                  AS assessments
         FROM cases c
         LEFT JOIN LATERAL (
             SELECT id, level, score, engine_version FROM assessments x
             WHERE x.report_id = c.report_id AND x.created_at <= c.closed_at
             ORDER BY x.created_at DESC LIMIT 1
         ) j ON TRUE
         WHERE c.verdict IS NOT NULL AND ($1::uuid IS NULL OR c.id > $1)
         ORDER BY c.id
         LIMIT $2",
    )
    .bind(p.after)
    .bind(limit)
    .fetch_all(&st.pool)
    .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "case_id": r.try_get::<Uuid, _>("id")?,
                "verdict": r.try_get::<String, _>("verdict")?,
                "closed_on": r.try_get::<Option<String>, _>("closed_on")?,
                "review_sampled": r.try_get::<bool, _>("review_sampled")?,
                "level": r.try_get::<Option<String>, _>("level")?,
                "score": r.try_get::<Option<f64>, _>("score")?,
                "engine_version": r.try_get::<Option<String>, _>("engine_version")?,
                "rules": r.try_get::<Vec<String>, _>("rules")?,
                "signal_feedback": r.try_get::<Value, _>("feedback")?,
                "assessments": r.try_get::<i64, _>("assessments")?,
            }))
        })
        .collect::<Result<_, _>>()?;
    let next_after = (items.len() as i64 == limit)
        .then(|| {
            items
                .last()
                .and_then(|i| i["case_id"].as_str().map(String::from))
        })
        .flatten();
    db::audit(
        &st.pool,
        claims.sub,
        "EXPORT_LABELS",
        "case",
        None,
        json!({ "rows": items.len(), "after": p.after }),
    )
    .await;
    Ok(Json(json!({ "items": items, "next_after": next_after })))
}
