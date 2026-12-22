use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    auth::Auth,
    cluster,
    db::{self, NewReport},
    detection::{ContextMessage, DomainChecks, Engine, Evaluation, IocSet, RuleContext},
    domain::{
        extract_urls, normalize_handle, CreateReport, NewMessage, RiskLevel, Role,
        MAX_MESSAGES_PER_REPORT,
    },
    domaincheck,
    error::{ApiJson, AppError},
    queue, replay,
    scoring::{recommended_actions, Signal},
    text, AppState,
};

#[derive(Serialize)]
pub struct AssessmentOut {
    pub id: Option<Uuid>,
    pub score: f64,
    pub level: RiskLevel,
    pub engine_version: String,
    pub signals: Vec<Signal>,
    pub recommended_actions: Vec<String>,
}

impl AssessmentOut {
    fn from_eval(id: Option<Uuid>, e: &Evaluation) -> Self {
        Self {
            id,
            score: e.score,
            level: e.level,
            engine_version: e.engine_version.clone(),
            signals: e.signals.clone(),
            recommended_actions: recommended_actions(
                e.level,
                e.signals.iter().map(|s| s.rule.as_str()),
            ),
        }
    }
}

fn run_engine(
    engine: &Engine,
    body: &CreateReport,
    handle: &str,
    urls: &[String],
    iocs: &IocSet,
    image_seen: bool,
    domain_checks: &DomainChecks,
) -> Evaluation {
    // The conversation sent with the body (only the preview evaluates a body directly).
    let messages = &body
        .messages
        .iter()
        .map(|m| ContextMessage {
            inbound: m.direction == "INBOUND",
            body: m.body.trim().to_string(),
        })
        .collect::<Vec<_>>();
    engine.evaluate(&RuleContext {
        now: Utc::now(),
        contact_at: body.first_contact_at,
        handle,
        snapshot: &body.snapshot,
        request_types: &body.request_types,
        attachments_received: body.attachments_received,
        urls,
        iocs,
        image_hash_seen_elsewhere: image_seen,
        messages,
        template_reuse_accounts: 0,
        domain_checks,
    })
}

#[derive(Deserialize)]
pub struct CreateParams {
    /// Wait up to this many milliseconds (max 10000) for the evaluation and return it inline.
    wait_ms: Option<u64>,
}

const MAX_WAIT_MS: u64 = 10_000;

/// Requests allowed to wait for their evaluation (`?wait_ms`) at the same time. Each waiter
/// polls the database every 40 ms; past this many a request is answered at once with
/// `assessment_status: PENDING` (the client polls `GET /reports/:id`) instead of competing with
/// the analysts' requests for the 10 pooled connections.
const MAX_CONCURRENT_WAITS: usize = 16;
static WAITERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_CONCURRENT_WAITS);

/// How much of an assessment the caller may see.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AssessmentView {
    /// Analysts and admins: every signal with its explanation and evidence.
    Full,
    /// The reporter (a member): level, score, recommended actions and each signal as its rule
    /// code with the fixed label (`notify::rule_label`). No explanation or evidence: those quote
    /// threat intelligence — a look-alike's evidence names the IOC domain it resembles — and a
    /// member filing reports with varied domains could otherwise read the IOC list off them.
    Reporter,
}

impl AssessmentView {
    fn for_role(role: Role) -> Self {
        if role >= Role::Analyst {
            Self::Full
        } else {
            Self::Reporter
        }
    }
}

/// Latest assessment of a report as JSON (`null` before the first one exists).
async fn latest_assessment_json(
    pool: &sqlx::PgPool,
    report_id: Uuid,
    view: AssessmentView,
) -> Result<Value, AppError> {
    let Some(a) = sqlx::query(
        "SELECT id, score::float8 AS score, level::text AS level, engine_version, created_at
         FROM assessments WHERE report_id = $1 ORDER BY created_at DESC, id LIMIT 1",
    )
    .bind(report_id)
    .fetch_optional(pool)
    .await?
    else {
        return Ok(Value::Null);
    };
    let assessment_id: Uuid = a.try_get("id")?;
    let level: String = a.try_get("level")?;
    let sig_rows = sqlx::query(
        "SELECT d.code, d.category::text AS category, s.contribution::float8 AS contribution,
                s.explanation, s.evidence
         FROM signals s JOIN detection_rules d ON d.id = s.rule_id
         WHERE s.assessment_id = $1 ORDER BY s.contribution DESC, d.code",
    )
    .bind(assessment_id)
    .fetch_all(pool)
    .await?;
    let mut signals = Vec::new();
    let mut codes = Vec::new();
    for s in &sig_rows {
        let code: String = s.try_get("code")?;
        signals.push(match view {
            AssessmentView::Full => json!({
                "rule": code,
                "category": s.try_get::<String, _>("category")?,
                "contribution": s.try_get::<f64, _>("contribution")?,
                "explanation": s.try_get::<String, _>("explanation")?,
                "evidence": s.try_get::<Value, _>("evidence")?,
            }),
            AssessmentView::Reporter => json!({
                "rule": code,
                "category": s.try_get::<String, _>("category")?,
                "contribution": s.try_get::<f64, _>("contribution")?,
                "label": crate::notify::rule_label(&code),
            }),
        });
        codes.push(code);
    }
    let actions = recommended_actions(
        RiskLevel::parse(&level).unwrap_or(RiskLevel::Low),
        codes.iter().map(String::as_str),
    );
    Ok(json!({
        "id": assessment_id,
        "score": a.try_get::<f64, _>("score")?,
        "level": level,
        "engine_version": a.try_get::<String, _>("engine_version")?,
        "created_at": a.try_get::<chrono::DateTime<Utc>, _>("created_at")?,
        "signals": signals,
        "recommended_actions": actions,
    }))
}

/// `POST /reports` — file a report about an external contact.
///
/// The report, its case and an evaluation job are stored in one transaction; the assessment is
/// produced by a queue worker shortly after. Poll `GET /reports/:id` (`assessment_status`), or pass
/// `?wait_ms=N` to get the assessment inline when it finishes in time.
pub async fn create(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(params): Query<CreateParams>,
    ApiJson(mut body): ApiJson<CreateReport>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    body.normalize()?;
    let handle = normalize_handle(&body.handle);
    let urls = body.all_urls();
    let retention_until = Utc::now() + Duration::days(st.retention_days);

    let mut tx = st.pool.begin().await?;
    if st.reports_per_hour > 0 {
        // Serializes this reporter's concurrent filings, so a burst cannot all pass the count
        // below before any of them is inserted. Released at commit or rollback.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 7))")
            .bind(claims.sub.to_string())
            .execute(&mut *tx)
            .await?;
        let recent: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM reports
             WHERE reporter_id = $1 AND created_at > now() - interval '1 hour'",
        )
        .bind(claims.sub)
        .fetch_one(&mut *tx)
        .await?;
        if recent >= i64::from(st.reports_per_hour) {
            drop(tx);
            db::audit(
                &st.pool,
                claims.sub,
                "REPORT_RATE_LIMITED",
                "report",
                None,
                json!({ "last_hour": recent, "limit": st.reports_per_hour }),
            )
            .await;
            return Err(AppError::TooManyRequests(format!(
                "at most {} reports per hour; try again later",
                st.reports_per_hour
            )));
        }
    }
    let account_id = db::upsert_account(
        &mut *tx,
        body.platform,
        &handle,
        body.profile_url.as_deref(),
    )
    .await?;
    let snapshot_id =
        db::insert_snapshot(&mut *tx, account_id, &body.snapshot, retention_until).await?;
    let report_id = db::insert_report(
        &mut *tx,
        &NewReport {
            reporter_id: claims.sub,
            account_id,
            channel: body.channel,
            first_contact_at: body.first_contact_at,
            summary: body.summary.trim(),
            request_types: &body.request_types,
            attachments_received: body.attachments_received,
            action_taken: body.action_taken.as_deref(),
            urls: &body.urls,
            snapshot_id,
            retention_until,
        },
    )
    .await?;
    for m in &body.messages {
        insert_message(&mut *tx, report_id, m, retention_until).await?;
    }
    let case_id = db::insert_case(&mut *tx, report_id).await?;
    let job_id = queue::enqueue(&mut *tx, report_id).await?;
    tx.commit().await?;
    st.queue_wake.notify_one();

    db::audit(
        &st.pool,
        claims.sub,
        "CREATE_REPORT",
        "report",
        Some(report_id),
        json!({ "job_id": job_id, "urls": urls.len(), "messages": body.messages.len() }),
    )
    .await;

    let wait = std::time::Duration::from_millis(params.wait_ms.unwrap_or(0).min(MAX_WAIT_MS));
    let permit = (!wait.is_zero())
        .then(|| WAITERS.try_acquire().ok())
        .flatten();
    let status = match permit {
        Some(_permit) => queue::wait_for(&st.pool, job_id, wait).await?,
        None => queue::JobStatus::Pending,
    };
    let assessment = if status == queue::JobStatus::Done {
        latest_assessment_json(&st.pool, report_id, AssessmentView::for_role(claims.role)).await?
    } else {
        Value::Null
    };

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "report_id": report_id,
            "case_id": case_id,
            "assessment_status": status.as_str(),
            "assessment": assessment,
        })),
    ))
}

/// `POST /assessments/preview` — dry-run the current rule set (analysts only). Nothing is stored.
pub async fn preview(
    State(st): State<AppState>,
    Auth(claims): Auth,
    ApiJson(mut body): ApiJson<CreateReport>,
) -> Result<Json<AssessmentOut>, AppError> {
    claims.role.require(Role::Analyst)?;
    body.normalize()?;
    let handle = normalize_handle(&body.handle);
    let urls = body.all_urls();

    let rules = db::load_rules(&st.pool).await?;
    let iocs = db::load_iocs(&st.pool).await?;
    let engine = Engine::new(&db::rule_configs(&rules));
    let image_seen = match &body.snapshot.profile_image_hash {
        Some(h) => db::image_hash_seen_elsewhere(&st.pool, h, Uuid::nil()).await?,
        None => false,
    };
    // Registry answers are public facts about domains, not report data: the preview may fill the
    // shared lookup cache but stores nothing about the report itself.
    let domain_checks = domaincheck::checks_for(
        &st.pool,
        st.domain_checker.as_deref(),
        &replay::domain_names(&body.snapshot, &urls),
    )
    .await?;
    let eval = run_engine(
        &engine,
        &body,
        &handle,
        &urls,
        &iocs,
        image_seen,
        &domain_checks,
    );
    Ok(Json(AssessmentOut::from_eval(None, &eval)))
}

/// Pre-checks one user may run per minute. `/precheck` stores nothing, so the report limit does not
/// cover it, yet each call can start registry lookups and run the whole rule set.
const PRECHECK_PER_MINUTE: usize = 30;

type Seen = std::collections::HashMap<Uuid, std::collections::VecDeque<std::time::Instant>>;

/// Sliding-window counter per user, in memory (one process; a restart resets it, which is fine for
/// an abuse brake).
struct Limiter {
    window: std::time::Duration,
    max: usize,
    seen: std::sync::Mutex<Seen>,
}

impl Limiter {
    fn new(window: std::time::Duration, max: usize) -> Self {
        Self {
            window,
            max,
            seen: Default::default(),
        }
    }

    fn allow(&self, user: Uuid, now: std::time::Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() > 10_000 {
            // Bound the map: drop users with nothing left in the window.
            seen.retain(|_, q| {
                q.back()
                    .is_some_and(|t| now.duration_since(*t) < self.window)
            });
        }
        let q = seen.entry(user).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) >= self.window)
        {
            q.pop_front();
        }
        if q.len() >= self.max {
            return false;
        }
        q.push_back(now);
        true
    }
}

fn precheck_limiter() -> &'static Limiter {
    static L: std::sync::OnceLock<Limiter> = std::sync::OnceLock::new();
    L.get_or_init(|| Limiter::new(std::time::Duration::from_secs(60), PRECHECK_PER_MINUTE))
}

/// `POST /precheck` — a member asks about one profile or conversation they pasted themselves.
/// Same rules as the preview, but stateless and member-safe: nothing is stored (no report, no
/// audit row, no job), no cross-report lookup (shared image hashes) is made, and each signal is
/// only its rule code with the fixed label, never explanation or evidence (see `AssessmentView`).
/// The answer is advice only: it never blocks anything.
pub async fn precheck(
    State(st): State<AppState>,
    Auth(claims): Auth,
    ApiJson(mut body): ApiJson<CreateReport>,
) -> Result<Json<Value>, AppError> {
    if !precheck_limiter().allow(claims.sub, std::time::Instant::now()) {
        return Err(AppError::TooManyRequests(format!(
            "at most {PRECHECK_PER_MINUTE} pre-checks per minute; try again shortly"
        )));
    }
    body.normalize()?;
    let handle = normalize_handle(&body.handle);
    let urls = body.all_urls();
    let rules = db::load_rules(&st.pool).await?;
    let iocs = db::load_iocs(&st.pool).await?;
    let engine = Engine::new(&db::rule_configs(&rules));
    let domain_checks = domaincheck::checks_for(
        &st.pool,
        st.domain_checker.as_deref(),
        &replay::domain_names(&body.snapshot, &urls),
    )
    .await?;
    let eval = run_engine(&engine, &body, &handle, &urls, &iocs, false, &domain_checks);
    let out = AssessmentOut::from_eval(None, &eval);
    let signals: Vec<Value> = out
        .signals
        .iter()
        .map(|s| {
            json!({
                "rule": s.rule,
                "category": s.category,
                "contribution": s.contribution,
                "label": crate::notify::rule_label(&s.rule),
            })
        })
        .collect();
    Ok(Json(json!({
        "stored": false,
        "score": out.score,
        "level": out.level,
        "engine_version": out.engine_version,
        "signals": signals,
        "recommended_actions": out.recommended_actions,
    })))
}

/// Stores one message of a report's conversation (the caller has checked the owner and the cap).
/// Returns the message id and the urls found in it.
async fn insert_message(
    e: impl sqlx::PgExecutor<'_>,
    report_id: Uuid,
    m: &NewMessage,
    retention_until: chrono::DateTime<Utc>,
) -> Result<(Uuid, Vec<String>), AppError> {
    let urls = extract_urls(&m.body);
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO report_messages
           (report_id, sent_at, direction, body, extracted_urls, retention_until, simhash)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(report_id)
    .bind(m.sent_at)
    .bind(&m.direction)
    .bind(m.body.trim())
    .bind(&urls)
    .bind(retention_until)
    .bind(text::simhash(&m.body))
    .fetch_one(e)
    .await?;
    Ok((id, urls))
}

/// `POST /reports/:id/messages` — the reporter may attach raw message text (optional, sensitive).
/// Kept on the same retention clock as the report, so a report past its retention period (whose
/// text is already deleted) takes no new messages: 409. Non-owners get 404, analysts included.
pub async fn add_message(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
    ApiJson(mut body): ApiJson<NewMessage>,
) -> Result<(StatusCode, Json<Value>), AppError> {
    body.normalize()?;

    let mut tx = st.pool.begin().await?;
    // Lock the report row so concurrent posts cannot slip past the per-report cap.
    type Row = (Uuid, Uuid, Option<chrono::DateTime<Utc>>, bool);
    let (owner, account_id, retention_until, anonymized): Row = sqlx::query_as(
        "SELECT reporter_id, account_id, retention_until, anonymized_at IS NOT NULL
         FROM reports WHERE id = $1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;
    if owner != claims.sub {
        return Err(AppError::NotFound);
    }
    if anonymized || retention_until.is_some_and(|t| t < Utc::now()) {
        return Err(AppError::conflict(
            "the report is past its retention period; file a new report instead",
        ));
    }
    let existing: i64 =
        sqlx::query_scalar("SELECT count(*) FROM report_messages WHERE report_id = $1")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    if existing >= MAX_MESSAGES_PER_REPORT as i64 {
        return Err(AppError::bad_request(
            "message limit reached for this report",
        ));
    }

    // Reports from before the column existed have no date of their own.
    let retention_until =
        retention_until.unwrap_or_else(|| Utc::now() + Duration::days(st.retention_days));
    let (message_id, urls) = insert_message(&mut *tx, id, &body, retention_until).await?;
    tx.commit().await?;
    // A new inbound template may link this account to others; the assessment itself only
    // changes when an analyst reassesses.
    cluster::refresh_logged(&st.pool, account_id).await;

    // Never log the message text itself.
    db::audit(
        &st.pool,
        claims.sub,
        "ADD_MESSAGE",
        "report",
        Some(id),
        json!({ "message_id": message_id, "urls": urls.len() }),
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": message_id, "extracted_urls": urls })),
    ))
}

/// `POST /reports/:id/reassess` — re-run the current rules against the stored report (analysts+).
/// Appends a new assessment; earlier ones stay for reproducibility. Picks up newly added IOCs,
/// rule changes and message urls. If the snapshot was already purged, snapshot rules see no data.
pub async fn reassess(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
) -> Result<Json<AssessmentOut>, AppError> {
    claims.role.require(Role::Analyst)?;
    // Not while the case is being voted on: everyone in a round judges the same assessment, and
    // the per-signal feedback of their votes refers to it.
    let voting: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM cases c
                        JOIN case_votes v ON v.case_id = c.id AND v.round = c.review_round
                        WHERE c.report_id = $1 AND c.status <> 'CLOSED')",
    )
    .bind(id)
    .fetch_one(&st.pool)
    .await?;
    if voting {
        return Err(AppError::conflict(
            "the case is being voted on; re-assess after it is closed or before the first vote",
        ));
    }
    let mut inputs = replay::load_inputs(&st.pool, id)
        .await?
        .ok_or(AppError::NotFound)?;
    replay::refresh_domain_checks(&st.pool, st.domain_checker.as_deref(), &mut inputs).await?;
    let rules = db::load_rules(&st.pool).await?;
    let iocs = db::load_iocs(&st.pool).await?;
    let configs = db::rule_configs(&rules);
    let engine = Engine::new(&configs);
    let reuse =
        replay::template_reuse_accounts(&st.pool, &inputs, replay::template_distance(&configs))
            .await?;
    let eval = replay::evaluate(&engine, &inputs, &iocs, reuse);

    let mut tx = st.pool.begin().await?;
    // Re-check under row lock after RDAP lookups: an analyst may have cast the first vote while
    // `refresh_domain_checks` was on the network.
    let mid_round: Option<(bool, bool)> = sqlx::query_as(
        "SELECT c.status = 'CLOSED',
                EXISTS (SELECT 1 FROM case_votes v
                        WHERE v.case_id = c.id AND v.round = c.review_round)
         FROM cases c WHERE c.report_id = $1 FOR UPDATE OF c",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    if mid_round.is_some_and(|(closed, has_votes)| !closed && has_votes) {
        return Err(AppError::conflict(
            "the case is being voted on; re-assess after it is closed or before the first vote",
        ));
    }
    let assessment_id = db::persist_assessment(
        &mut tx,
        &rules,
        id,
        inputs.stored.account_id,
        inputs.stored.snapshot_id,
        &eval,
    )
    .await?;
    tx.commit().await?;
    cluster::refresh_logged(&st.pool, inputs.stored.account_id).await;

    db::audit(
        &st.pool,
        claims.sub,
        "REASSESS_REPORT",
        "report",
        Some(id),
        json!({ "level": eval.level.as_str(), "score": eval.score, "engine_version": eval.engine_version }),
    )
    .await;
    Ok(Json(AssessmentOut::from_eval(Some(assessment_id), &eval)))
}

/// `GET /reports/:id` — owner or analyst+. Non-owners get 404 so report ids cannot be probed.
pub async fn get_one(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, AppError> {
    let row = sqlx::query(
        "SELECT r.id, r.reporter_id, r.summary, r.channel::text AS channel,
                r.request_types::text[] AS request_types, r.attachments_received, r.action_taken,
                r.first_contact_at, r.created_at, r.retention_until,
                a.platform::text AS platform, a.handle, a.profile_url,
                c.id AS case_id, c.status::text AS case_status, c.verdict::text AS verdict
         FROM reports r
         JOIN external_accounts a ON a.id = r.account_id
         JOIN cases c ON c.report_id = r.id
         WHERE r.id = $1",
    )
    .bind(id)
    .fetch_optional(&st.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    let reporter: Uuid = row.try_get("reporter_id")?;
    if reporter != claims.sub && claims.role < Role::Analyst {
        return Err(AppError::NotFound);
    }

    let assessment =
        latest_assessment_json(&st.pool, id, AssessmentView::for_role(claims.role)).await?;
    // Reports that predate the queue have an assessment but no job.
    let assessment_status = match queue::latest_status(&st.pool, id).await? {
        Some(s) => s.as_str(),
        None if !assessment.is_null() => "DONE",
        None => "NONE",
    };

    // The conversation the reporter attached, in order. Analysts judge it alongside the signals;
    // the reporter sees their own. Gone (deleted) once the retention period has passed.
    let messages: Vec<Value> = sqlx::query(
        "SELECT direction, body, sent_at FROM report_messages
         WHERE report_id = $1 ORDER BY sent_at NULLS LAST, seq",
    )
    .bind(id)
    .fetch_all(&st.pool)
    .await?
    .iter()
    .map(|m| {
        Ok(json!({
            "direction": m.try_get::<Option<String>, _>("direction")?,
            "body": m.try_get::<Option<String>, _>("body")?,
            "sent_at": m.try_get::<Option<chrono::DateTime<Utc>>, _>("sent_at")?,
        }))
    })
    .collect::<Result<_, sqlx::Error>>()?;

    db::audit(
        &st.pool,
        claims.sub,
        "VIEW_REPORT",
        "report",
        Some(id),
        json!({}),
    )
    .await;

    Ok(Json(json!({
        "id": id,
        "case": {
            "id": row.try_get::<Uuid, _>("case_id")?,
            "status": row.try_get::<String, _>("case_status")?,
            "verdict": row.try_get::<Option<String>, _>("verdict")?,
        },
        "account": {
            "platform": row.try_get::<String, _>("platform")?,
            "handle": row.try_get::<String, _>("handle")?,
            "profile_url": row.try_get::<Option<String>, _>("profile_url")?,
        },
        "channel": row.try_get::<String, _>("channel")?,
        "summary": row.try_get::<String, _>("summary")?,
        "request_types": row.try_get::<Vec<String>, _>("request_types")?,
        "attachments_received": row.try_get::<bool, _>("attachments_received")?,
        "action_taken": row.try_get::<Option<String>, _>("action_taken")?,
        "first_contact_at": row.try_get::<Option<chrono::DateTime<Utc>>, _>("first_contact_at")?,
        "created_at": row.try_get::<chrono::DateTime<Utc>, _>("created_at")?,
        "retention_until": row.try_get::<Option<chrono::DateTime<Utc>>, _>("retention_until")?,
        "messages": messages,
        "assessment_status": assessment_status,
        "assessment": assessment,
    })))
}

#[derive(Deserialize)]
pub struct ListParams {
    level: Option<String>,
    limit: Option<i64>,
}

/// `GET /reports` — members see their own reports, analysts and admins see all.
pub async fn list(
    State(st): State<AppState>,
    Auth(claims): Auth,
    Query(p): Query<ListParams>,
) -> Result<Json<Value>, AppError> {
    if let Some(l) = &p.level {
        if RiskLevel::parse(l).is_none() {
            return Err(AppError::bad_request("unknown level"));
        }
    }
    let owner_filter = (claims.role < Role::Analyst).then_some(claims.sub);
    let rows = sqlx::query(
        "SELECT r.id, r.created_at, a.platform::text AS platform, a.handle,
                c.status::text AS status, l.level::text AS level, l.score::float8 AS score
         FROM reports r
         JOIN external_accounts a ON a.id = r.account_id
         JOIN cases c ON c.report_id = r.id
         LEFT JOIN LATERAL (
             SELECT level, score FROM assessments x
             WHERE x.report_id = r.id ORDER BY x.created_at DESC LIMIT 1
         ) l ON TRUE
         WHERE ($1::uuid IS NULL OR r.reporter_id = $1)
           AND ($2::text IS NULL OR l.level::text = $2)
         ORDER BY r.created_at DESC
         LIMIT $3",
    )
    .bind(owner_filter)
    .bind(p.level)
    .bind(p.limit.unwrap_or(50).clamp(1, 200))
    .fetch_all(&st.pool)
    .await?;

    let items = rows
        .iter()
        .map(|r| -> Result<Value, sqlx::Error> {
            Ok(json!({
                "id": r.try_get::<Uuid, _>("id")?,
                "created_at": r.try_get::<chrono::DateTime<Utc>, _>("created_at")?,
                "platform": r.try_get::<String, _>("platform")?,
                "handle": r.try_get::<String, _>("handle")?,
                "status": r.try_get::<String, _>("status")?,
                "level": r.try_get::<Option<String>, _>("level")?,
                "score": r.try_get::<Option<f64>, _>("score")?,
            }))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(json!({ "items": items })))
}

#[cfg(test)]
mod limiter_tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn allows_up_to_the_limit_per_user_then_recovers() {
        let l = Limiter::new(Duration::from_secs(60), 3);
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        let t0 = Instant::now();
        assert!(l.allow(a, t0) && l.allow(a, t0) && l.allow(a, t0));
        assert!(!l.allow(a, t0), "fourth call in the window is refused");
        assert!(l.allow(b, t0), "another user is not affected");
        assert!(!l.allow(a, t0 + Duration::from_secs(59)));
        assert!(
            l.allow(a, t0 + Duration::from_secs(61)),
            "the window slides"
        );
    }
}
