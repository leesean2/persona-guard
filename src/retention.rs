//! Data minimisation: raw messages and profile snapshots are deleted once `retention_until`
//! passes, and what still identifies the reported person is pseudonymized
//! ([`pseudonymize_expired`]). Rule codes, scores and verdicts are kept for rule tuning.

use std::time::Duration;

use sqlx::PgPool;

pub async fn purge_expired(pool: &PgPool) -> Result<(u64, u64), sqlx::Error> {
    let messages = sqlx::query(
        "DELETE FROM report_messages WHERE retention_until IS NOT NULL AND retention_until < now()",
    )
    .execute(pool)
    .await?
    .rows_affected();
    // assessments.snapshot_id is ON DELETE SET NULL, so history survives.
    let snapshots = sqlx::query(
        "DELETE FROM account_snapshots WHERE retention_until IS NOT NULL AND retention_until < now()",
    )
    .execute(pool)
    .await?
    .rows_affected();
    Ok((messages, snapshots))
}

/// Prefix of the stand-in handle an account gets once it is pseudonymized. A handle is only taken
/// for treated when it is exactly `removed-<own id>`: a real account may well be called
/// `removed-something`, and the prefix alone would exempt it.
pub const PSEUDONYM_PREFIX: &str = "removed-";

/// Pseudonymizes what still identifies a reported person after the raw text is gone: for every
/// report past its `retention_until`, the reporter's own write-up (`summary`, `action_taken`,
/// `urls`) is cleared and the rule explanations and evidence, which quote the handle, links and
/// message text, are replaced by the rule's generic description. When every report about an
/// account has been treated, its handle becomes `removed-<id>` and its profile url is dropped,
/// and the cluster links keep only the kind of link, not the values. Stored alerts are cut down to
/// their headline. Rule codes, scores, levels,
/// verdicts and votes stay, so rule tuning and quorum history still work. Runs once per report
/// (`anonymized_at`). Returns (reports treated, accounts pseudonymized).
pub async fn pseudonymize_expired(pool: &PgPool) -> Result<(u64, u64), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let reports = sqlx::query(
        "UPDATE reports SET summary = '', action_taken = NULL, urls = '{}', anonymized_at = now()
         WHERE anonymized_at IS NULL AND retention_until IS NOT NULL AND retention_until < now()",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    // Also for assessments made after the treatment (a re-assessment quotes the data again).
    sqlx::query(
        "UPDATE signals s SET explanation = d.description, evidence = '{}'::jsonb
         FROM assessments a, reports r, detection_rules d
         WHERE s.assessment_id = a.id AND a.report_id = r.id AND d.id = s.rule_id
           AND r.anonymized_at IS NOT NULL
           AND (s.evidence <> '{}'::jsonb OR s.explanation <> d.description)",
    )
    .execute(&mut *tx)
    .await?;
    // Alerts too: with ALERT_DETAIL=full they quote the handle, links and the analyst's note. What
    // stays is the `minimal` alert, so one that was not delivered yet can still go out. The first
    // line of `text` is the headline, which holds only the level or verdict and the case id.
    sqlx::query(
        "UPDATE alert_deliveries d
         SET payload = (d.payload - 'note' - 'reasons')
                       || jsonb_build_object('text', split_part(d.payload->>'text', E'\\n', 1))
         FROM reports r
         WHERE r.id = d.report_id AND r.anonymized_at IS NOT NULL
           AND (d.payload ? 'note' OR d.payload ? 'reasons'
                OR strpos(d.payload->>'text', E'\\n') > 0)",
    )
    .execute(&mut *tx)
    .await?;
    let accounts = sqlx::query(
        "UPDATE external_accounts e
         SET handle = $1 || replace(e.id::text, '-', ''), profile_url = NULL
         WHERE e.handle <> $1 || replace(e.id::text, '-', '')
           AND EXISTS (SELECT 1 FROM reports r WHERE r.account_id = e.id)
           AND NOT EXISTS (SELECT 1 FROM reports r
                           WHERE r.account_id = e.id AND r.anonymized_at IS NULL)",
    )
    .bind(PSEUDONYM_PREFIX)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if accounts > 0 {
        sqlx::query(
            "UPDATE cluster_members m
             SET link_evidence = (SELECT coalesce(jsonb_object_agg(k, 'true'::jsonb), '{}'::jsonb)
                                  FROM jsonb_object_keys(m.link_evidence) k)
             FROM external_accounts e
             WHERE e.id = m.account_id
               AND e.handle = $1 || replace(e.id::text, '-', '')",
        )
        .bind(PSEUDONYM_PREFIX)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok((reports, accounts))
}

/// Delivered alerts are only bookkeeping once the receiver has them.
pub const DELIVERED_ALERT_DAYS: i32 = 30;
/// Failed alerts stay longer so an admin can notice them and resend (`POST /alerts/:id/retry`).
pub const FAILED_ALERT_DAYS: i32 = 90;

/// Removes finished webhook deliveries (`alert_deliveries`) past their keep period. Rows still
/// PENDING or RUNNING are never touched. This bounds growth; what an alert quotes from a report goes
/// with the report's own retention period ([`pseudonymize_expired`]).
pub async fn purge_finished_alerts(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM alert_deliveries
         WHERE (status = 'DONE'   AND finished_at < now() - make_interval(days => $1))
            OR (status = 'FAILED' AND finished_at < now() - make_interval(days => $2))",
    )
    .bind(DELIVERED_ALERT_DAYS)
    .bind(FAILED_ALERT_DAYS)
    .execute(pool)
    .await?
    .rows_affected())
}

/// Registry answers are refreshed while in use; one nobody needed for a year is just clutter.
pub const DOMAIN_CHECK_DAYS: i32 = 365;

pub async fn purge_stale_domain_checks(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "DELETE FROM domain_checks WHERE checked_at < now() - make_interval(days => $1)",
    )
    .bind(DOMAIN_CHECK_DAYS)
    .execute(pool)
    .await?
    .rows_affected())
}

pub fn spawn(pool: PgPool) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tick.tick().await;
            match purge_expired(&pool).await {
                Ok((m, s)) if m + s > 0 => {
                    tracing::info!(messages = m, snapshots = s, "purged expired data")
                }
                Ok(_) => {}
                Err(e) => tracing::error!(error = ?e, "retention purge failed"),
            }
            match pseudonymize_expired(&pool).await {
                Ok((r, a)) if r + a > 0 => {
                    tracing::info!(reports = r, accounts = a, "pseudonymized expired reports")
                }
                Ok(_) => {}
                Err(e) => tracing::error!(error = ?e, "pseudonymization failed"),
            }
            match purge_finished_alerts(&pool).await {
                Ok(n) if n > 0 => tracing::info!(alerts = n, "purged finished alert deliveries"),
                Ok(_) => {}
                Err(e) => tracing::error!(error = ?e, "alert purge failed"),
            }
            match purge_stale_domain_checks(&pool).await {
                Ok(n) if n > 0 => tracing::info!(domains = n, "purged stale domain checks"),
                Ok(_) => {}
                Err(e) => tracing::error!(error = ?e, "domain check purge failed"),
            }
        }
    });
}
