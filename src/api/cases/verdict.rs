//! `POST /cases/{id}/verdict`: one analyst's vote, the quorum decision and what follows from it
//! (closing the case, alerts, labels).

use std::collections::BTreeMap;

use axum::{
    extract::{Path, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::{Auth, TokenSource},
    db,
    domain::{check_text_bounds, CaseVerdict, RiskLevel},
    error::{ApiJson, AppError},
    notify::{self, VerdictAlerts},
    quorum::{self, Outcome as QuorumOutcome, Tally},
    redact::redact,
    AppState,
};

#[derive(Deserialize)]
pub struct VerdictBody {
    verdict: CaseVerdict,
    note: Option<String>,
    /// Optional per-signal judgement on the assessment being judged: rule code -> CORRECT|WRONG.
    /// Only rules that fired in the latest assessment may be judged.
    #[serde(default)]
    signal_feedback: std::collections::BTreeMap<String, SignalJudgement>,
    /// The review round the analyst was looking at (`votes.round`). Optional; when given and the
    /// case has since been reopened into another round, the vote is refused instead of silently
    /// counting in a round the analyst never saw.
    round: Option<i32>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignalJudgement {
    /// The signal's claim is true (the domain is new, the message did ask to run code, ...),
    /// whatever the case verdict.
    Correct,
    /// The signal's claim is false (it misread the message, the domain is old, ...).
    Wrong,
}

impl SignalJudgement {
    fn as_str(self) -> &'static str {
        match self {
            Self::Correct => "CORRECT",
            Self::Wrong => "WRONG",
        }
    }
}

const MAX_SIGNAL_FEEDBACK: usize = 32;

/// `POST /cases/:id/verdict` — record an analyst's verdict vote; close the case once a majority
/// of the quorum agrees (or the whole quorum has voted without one: UNDETERMINED / `NO_MAJORITY`).
/// A vote is final: an analyst votes once per round, so everyone in a round judged the case as it
/// was when they voted and nobody adjusts their vote to the others'. Closed cases refuse further
/// votes until an analyst reopens them (`PATCH /cases/:id`), which starts a new round.
/// Admins do not vote: case review is the analysts' job (see `Role::require_reviewer`).
///
/// One person, one vote. `case_votes` allows one vote per user id, so two more rules keep a user
/// id from standing for more or less than one independent person:
///
/// * where company SSO is configured, only SSO tokens may vote. A shared-secret (HS256) token
///   can be minted for any user id by whoever holds `JWT_SECRET`, so one person could vote as
///   three; an SSO token names the one person the identity provider signed in;
/// * whoever filed the report does not vote on its case: they are a party to it, not a reviewer.
pub async fn verdict(
    State(st): State<AppState>,
    Auth(claims): Auth,
    source: TokenSource,
    Path(id): Path<Uuid>,
    ApiJson(body): ApiJson<VerdictBody>,
) -> Result<Json<Value>, AppError> {
    claims.role.require_reviewer()?;
    if st.oidc.is_some() && source != TokenSource::Sso {
        return Err(AppError::denied(
            "votes need a company SSO token: a shared-secret token does not identify one person",
        ));
    }
    if let Some(n) = body.note.as_deref() {
        check_text_bounds(n, "note", 0, 2000)?;
    }
    let note = body.note.as_deref().map(redact);
    if body.signal_feedback.len() > MAX_SIGNAL_FEEDBACK {
        return Err(AppError::bad_request(format!(
            "at most {MAX_SIGNAL_FEEDBACK} signal_feedback entries"
        )));
    }
    if let Some(k) = body
        .signal_feedback
        .keys()
        .find(|k| k.is_empty() || k.len() > 64 || k.chars().any(char::is_control))
    {
        return Err(AppError::bad_request(format!(
            "signal_feedback: invalid rule code '{}'",
            k.chars().take(32).collect::<String>()
        )));
    }

    let mut tx = st.pool.begin().await?;
    // Lock the case row so concurrent votes in the same round are serialized and only the vote
    // that decides the round closes the case and queues the verdict alert.
    let (was_closed, round, report_id, reporter_id): (bool, i32, Uuid, Option<Uuid>) =
        sqlx::query_as(
            "SELECT c.status = 'CLOSED', c.review_round, c.report_id, r.reporter_id
             FROM cases c JOIN reports r ON r.id = c.report_id
             WHERE c.id = $1 FOR UPDATE OF c",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AppError::NotFound)?;
    if reporter_id == Some(claims.sub) {
        return Err(AppError::denied(
            "you reported this case; its reporter cannot vote on it",
        ));
    }
    if was_closed {
        return Err(AppError::conflict(
            "case is already closed; an analyst can reopen it for re-review",
        ));
    }
    if body.round.is_some_and(|r| r != round) {
        return Err(AppError::conflict(
            "the case was reopened for a new review round; reload it and vote again",
        ));
    }

    let latest_assessment: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM assessments WHERE report_id = $1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(report_id)
    .fetch_optional(&mut *tx)
    .await?;
    if !body.signal_feedback.is_empty() {
        let Some(assessment_id) = latest_assessment else {
            return Err(AppError::bad_request(
                "signal_feedback: the report has no assessment yet",
            ));
        };
        let fired: Vec<String> = sqlx::query_scalar(
            "SELECT d.code FROM signals s JOIN detection_rules d ON d.id = s.rule_id
             WHERE s.assessment_id = $1",
        )
        .bind(assessment_id)
        .fetch_all(&mut *tx)
        .await?;
        // Dropping `tx` on an error rolls the vote back too: all or nothing.
        if let Some(code) = body.signal_feedback.keys().find(|c| !fired.contains(c)) {
            return Err(AppError::bad_request(format!(
                "signal_feedback: {code} did not fire in the assessment being judged"
            )));
        }
    }

    let fb_map: BTreeMap<String, String> = body
        .signal_feedback
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().to_string()))
        .collect();
    let recorded = sqlx::query(
        "INSERT INTO case_votes (case_id, round, analyst_id, verdict, note, signal_feedback, assessment_id)
         VALUES ($1, $2, $3, $4::text::case_verdict, $5, $6, $7)
         ON CONFLICT (case_id, round, analyst_id) DO NOTHING",
    )
    .bind(id)
    .bind(round)
    .bind(claims.sub)
    .bind(body.verdict.as_str())
    .bind(&note)
    .bind(sqlx::types::Json(&fb_map))
    .bind(latest_assessment)
    .execute(&mut *tx)
    .await?;
    if recorded.rows_affected() == 0 {
        return Err(AppError::conflict(
            "you have already voted in this round; a vote cannot be changed",
        ));
    }

    let vote_rows = sqlx::query(
        "SELECT verdict::text AS verdict, note, signal_feedback
         FROM case_votes WHERE case_id = $1 AND round = $2
         ORDER BY created_at, analyst_id",
    )
    .bind(id)
    .bind(round)
    .fetch_all(&mut *tx)
    .await?;
    let mut verdicts = Vec::with_capacity(vote_rows.len());
    let mut notes = Vec::new();
    let mut feedbacks: Vec<BTreeMap<String, String>> = Vec::with_capacity(vote_rows.len());
    for r in &vote_rows {
        let v_str: String = r.try_get("verdict")?;
        if let Some(v) = CaseVerdict::parse(&v_str) {
            verdicts.push(v);
        }
        if let Some(n) = r
            .try_get::<Option<String>, _>("note")?
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            notes.push(n);
        }
        let fb: Value = r.try_get("signal_feedback")?;
        if let Some(obj) = fb.as_object() {
            let m = obj
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect();
            feedbacks.push(m);
        }
    }

    let tally = Tally::of(&verdicts);
    let quorum = st.verdict_quorum;
    let majority = quorum::majority(quorum);
    match quorum::tally(&verdicts, quorum) {
        QuorumOutcome::Pending { cast, remaining } => {
            sqlx::query(
                "UPDATE cases
                 SET status = 'IN_REVIEW', assigned_to = COALESCE(assigned_to, $2)
                 WHERE id = $1",
            )
            .bind(id)
            .bind(claims.sub)
            .execute(&mut *tx)
            .await?;
            // The timeline records that this analyst voted, not what: votes stay secret until the
            // case closes (the vote itself is in `case_votes`).
            sqlx::query(
                "INSERT INTO case_events (case_id, actor_id, event_type, body)
                 VALUES ($1, $2, 'VOTE', NULL)",
            )
            .bind(id)
            .bind(claims.sub)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;

            db::audit(
                &st.pool,
                claims.sub,
                "CASE_VOTE",
                "case",
                Some(id),
                // No verdict here: the audit log is readable while the case is still open, so
                // writing it would let its readers see open votes. The vote itself is kept in `case_votes` (and
                // shown as `ballots` once the case closes); the round's CASE_VERDICT entry
                // records the decision.
                json!({
                    "round": round,
                    "cast": cast,
                    "quorum": quorum,
                    "report_id": report_id,
                    "signal_feedback": body.signal_feedback.len(),
                }),
            )
            .await;

            Ok(Json(json!({
                "id": id,
                "status": "IN_REVIEW",
                "verdict": Value::Null,
                "verdict_basis": Value::Null,
                "my_verdict": body.verdict.as_str(),
                "signal_feedback": body.signal_feedback.len(),
                "alert_queued": false,
                "votes": {
                    "round": round,
                    "quorum": quorum,
                    "majority": majority,
                    "cast": cast,
                    "remaining": remaining,
                    "my_verdict": body.verdict.as_str(),
                    "tally": Value::Null,
                },
            })))
        }
        QuorumOutcome::Decided {
            verdict: final_verdict,
            basis,
        } => {
            let combined_note = (!notes.is_empty()).then(|| notes.join("\n"));
            sqlx::query(
                "UPDATE cases
                 SET verdict = $2::text::case_verdict, verdict_basis = $3, verdict_note = $4,
                     status = 'CLOSED', closed_at = now(), assigned_to = COALESCE(assigned_to, $5)
                 WHERE id = $1",
            )
            .bind(id)
            .bind(final_verdict.as_str())
            .bind(basis.as_str())
            .bind(&combined_note)
            .bind(claims.sub)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "INSERT INTO case_rounds (case_id, round, verdict, verdict_basis)
                 VALUES ($1, $2, $3::text::case_verdict, $4)
                 ON CONFLICT (case_id, round) DO UPDATE SET
                     verdict = EXCLUDED.verdict, verdict_basis = EXCLUDED.verdict_basis,
                     closed_at = now(), reopened_at = NULL, reopened_by = NULL,
                     reopen_reason = NULL",
            )
            .bind(id)
            .bind(round)
            .bind(final_verdict.as_str())
            .bind(basis.as_str())
            .execute(&mut *tx)
            .await?;

            let merged_feedback = quorum::merge_feedback(&feedbacks);
            sqlx::query("DELETE FROM signal_feedback WHERE case_id = $1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            if !merged_feedback.is_empty() {
                if let Some(assessment_id) = latest_assessment {
                    for (code, judgement) in &merged_feedback {
                        sqlx::query(
                            "INSERT INTO signal_feedback (case_id, rule_code, assessment_id, judgement, actor_id)
                             VALUES ($1, $2, $3, $4, $5)",
                        )
                        .bind(id)
                        .bind(code)
                        .bind(assessment_id)
                        .bind(judgement)
                        .bind(claims.sub)
                        .execute(&mut *tx)
                        .await?;
                    }
                }
            }

            // What the previous round concluded, for a re-review's alert. Read before this
            // round's VERDICT event is written.
            let previous: Option<CaseVerdict> = if round > 1 {
                // `case_rounds` knows it; a round reopened before that table existed is only on
                // the timeline.
                sqlx::query_scalar::<_, Option<String>>(
                    "SELECT COALESCE(
                         (SELECT verdict::text FROM case_rounds
                          WHERE case_id = $1 AND round = $2 - 1),
                         (SELECT body FROM case_events
                          WHERE case_id = $1 AND event_type = 'VERDICT'
                          ORDER BY created_at DESC LIMIT 1))",
                )
                .bind(id)
                .bind(round)
                .fetch_one(&mut *tx)
                .await?
                .and_then(|v| CaseVerdict::parse(&v))
            } else {
                None
            };

            if quorum > 1 {
                sqlx::query(
                    "INSERT INTO case_events (case_id, actor_id, event_type, body)
                     VALUES ($1, $2, 'VOTE', NULL)",
                )
                .bind(id)
                .bind(claims.sub)
                .execute(&mut *tx)
                .await?;
            }
            sqlx::query(
                "INSERT INTO case_events (case_id, actor_id, event_type, body)
                 VALUES ($1, $2, 'VERDICT', $3)",
            )
            .bind(id)
            .bind(claims.sub)
            .bind(final_verdict.as_str())
            .execute(&mut *tx)
            .await?;

            let mut alert_queued = false;
            // The verdict alert is part of the confirmed verdict: queued in this transaction, so
            // it exists exactly when the case closes (see `notify`). Voting in progress sends nothing.
            if st.webhook_url.is_some() && st.alert_verdict != VerdictAlerts::Off {
                let alerted = st.alert_verdict == VerdictAlerts::All
                    || report_was_alerted(&mut tx, report_id, st.alert_min_level).await?;
                if notify::should_alert_verdict(st.alert_verdict, true, alerted) {
                    let initial = initial_assessment(&mut tx, report_id).await?;
                    let count =
                        |j: &str| merged_feedback.values().filter(|v| v.as_str() == j).count();
                    let payload = notify::verdict_payload(
                        &notify::VerdictAlert {
                            report_id,
                            case_id: id,
                            verdict: final_verdict,
                            initial,
                            signals_correct: count("CORRECT"),
                            signals_wrong: count("WRONG"),
                            round,
                            previous,
                            basis,
                            tally,
                            quorum,
                            note: combined_note.as_deref(),
                        },
                        st.alert_detail,
                    );
                    notify::enqueue_kind(&mut *tx, report_id, notify::KIND_VERDICT, &payload)
                        .await?;
                    alert_queued = true;
                }
            }
            tx.commit().await?;

            db::audit(
                &st.pool,
                claims.sub,
                "CASE_VERDICT",
                "case",
                Some(id),
                json!({
                    "round": round,
                    "verdict": final_verdict.as_str(),
                    "verdict_basis": basis.as_str(),
                    "my_verdict": body.verdict.as_str(),
                    "cast": tally.cast(),
                    "quorum": quorum,
                    "report_id": report_id,
                    "signal_feedback": merged_feedback.len(),
                }),
            )
            .await;

            Ok(Json(json!({
                "id": id,
                "status": "CLOSED",
                "verdict": final_verdict.as_str(),
                "verdict_basis": basis.as_str(),
                "my_verdict": body.verdict.as_str(),
                "signal_feedback": merged_feedback.len(),
                "alert_queued": alert_queued,
                "votes": {
                    "round": round,
                    "quorum": quorum,
                    "majority": majority,
                    "cast": tally.cast(),
                    "remaining": 0,
                    "my_verdict": body.verdict.as_str(),
                    "tally": tally.to_json(),
                },
            })))
        }
    }
}

/// Whether the report raised (or would have raised) an assessment alert: an `ASSESSMENT` alert was
/// queued for it, or its first automatic assessment reached `min_level`. The first covers a report
/// that only got there on re-evaluation, the second one alerted before `ALERT_MIN_LEVEL` changed.
async fn report_was_alerted(
    tx: &mut sqlx::PgConnection,
    report_id: Uuid,
    min_level: RiskLevel,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM alert_deliveries WHERE report_id = $1 AND kind = 'ASSESSMENT')
             OR COALESCE((SELECT level >= $2::text::risk_level FROM assessments
                          WHERE report_id = $1 ORDER BY created_at ASC LIMIT 1), FALSE)",
    )
    .bind(report_id)
    .bind(min_level.as_str())
    .fetch_one(tx)
    .await
}

/// Level and score of the report's first automatic assessment.
async fn initial_assessment(
    tx: &mut sqlx::PgConnection,
    report_id: Uuid,
) -> Result<Option<(RiskLevel, f64)>, sqlx::Error> {
    let row: Option<(String, f64)> = sqlx::query_as(
        "SELECT level::text, score::float8 FROM assessments
         WHERE report_id = $1 ORDER BY created_at ASC LIMIT 1",
    )
    .bind(report_id)
    .fetch_optional(tx)
    .await?;
    Ok(row.and_then(|(l, s)| RiskLevel::parse(&l).map(|l| (l, s))))
}
