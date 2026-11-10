//! persona-guard: a defensive triage tool.
//!
//! Organisation members report external accounts that contacted them. The engine scores each
//! report with explainable rules and a human analyst makes the final call. There is deliberately
//! no endpoint for looking up arbitrary accounts that were not reported.

pub mod api;
pub mod auth;
pub mod cluster;
pub mod config;
pub mod db;
pub mod detection;
pub mod domain;
pub mod domaincheck;
pub mod error;
pub mod jwt_crypto;
pub mod notify;
pub mod oidc;
pub mod provision;
pub mod queue;
pub mod quorum;
pub mod replay;
pub mod retention;
pub mod scoring;
pub mod testseed;
pub mod text;

use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    /// HS256 shared secret; empty = HS256 tokens are refused (company SSO only).
    pub jwt_secret: String,
    /// Company SSO (OIDC, RS256/ES256 via JWKS); `None` = only HS256 tokens are accepted.
    pub oidc: Option<std::sync::Arc<oidc::Oidc>>,
    pub retention_days: i64,
    /// Slack-compatible incoming webhook for alerts; `None` disables alerts.
    pub webhook_url: Option<String>,
    /// Lowest risk level that triggers an alert (`ALERT_MIN_LEVEL`, default HIGH).
    pub alert_min_level: domain::RiskLevel,
    /// How much an alert explains (`ALERT_DETAIL`, default `reasons`).
    pub alert_detail: notify::AlertDetail,
    /// Which closed cases announce their verdict (`ALERT_VERDICT`, default `alerted`).
    pub alert_verdict: notify::VerdictAlerts,
    /// Analysts whose votes decide a case (`VERDICT_QUORUM`, odd, 3..=9, default 3; see `quorum`).
    pub verdict_quorum: u32,
    pub http: reqwest::Client,
    /// Wakes idle evaluation workers right after a job is enqueued (they also poll).
    pub queue_wake: std::sync::Arc<tokio::sync::Notify>,
    /// Creates/refreshes `users` rows from verified SSO tokens (see `provision`).
    pub provisioning: provision::Provisioning,
    /// RDAP lookups for identity domains (see `domaincheck`); `None` = stored answers only.
    pub domain_checker: Option<std::sync::Arc<domaincheck::Checker>>,
}
