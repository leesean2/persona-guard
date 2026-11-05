use axum::{
    routing::{get, post, put},
    Router,
};

use crate::AppState;

mod alerts;
mod audit;
mod cases;
mod clusters;
mod iocs;
mod jobs;
mod reports;
mod rules;
mod stats;

pub fn router(state: AppState) -> Router {
    let v1 = Router::new()
        .route("/reports", post(reports::create).get(reports::list))
        .route("/reports/:id", get(reports::get_one))
        .route("/reports/:id/messages", post(reports::add_message))
        .route("/reports/:id/reassess", post(reports::reassess))
        .route("/assessments/preview", post(reports::preview))
        .route("/cases", get(cases::list))
        .route("/cases/:id", get(cases::get_one).patch(cases::patch))
        .route("/cases/:id/comments", post(cases::comment))
        .route("/cases/:id/verdict", post(cases::verdict))
        .route("/clusters", get(clusters::list))
        .route("/clusters/:id", get(clusters::get_one))
        .route("/rules", get(rules::list))
        .route("/rules/simulate", post(rules::simulate))
        .route("/rules/:code", put(rules::update))
        .route("/iocs", get(iocs::list).post(iocs::create))
        .route("/iocs/import", post(iocs::import))
        .route("/jobs", get(jobs::list))
        .route("/jobs/:id/retry", post(jobs::retry))
        .route("/alerts", get(alerts::list))
        .route("/alerts/:id/retry", post(alerts::retry))
        .route("/stats/queue", get(jobs::stats))
        .route("/stats/summary", get(stats::summary))
        .route("/stats/top-signals", get(stats::top_signals))
        .route("/audit-logs", get(audit::list));

    Router::new()
        .route("/health", get(|| async { "ok" }))
        .nest("/api/v1", v1)
        .with_state(state)
}
