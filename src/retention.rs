//! Data minimisation: raw messages and profile snapshots are deleted once `retention_until`
//! passes. Assessments and verdicts are kept (without the personal detail) for rule tuning.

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
        }
    });
}
