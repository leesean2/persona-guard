//! The analyst screen: three static files served by the app itself (no external requests, nothing
//! to install). The pages carry no data; everything comes from the JSON API with the analyst's own
//! bearer token, so the API's role checks are the only gate and the screen adds no new access.
//!
//! The token is typed into the page and kept in memory only (never in a cookie, URL or storage).
//! The screen builds its DOM with `textContent` only, because report fields (handles, messages,
//! URLs) come from the attacker, and a strict CSP forbids inline script and any other origin.

use axum::{
    http::{header, HeaderValue},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

use crate::AppState;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn asset(content_type: &'static str, body: &'static str) -> Response {
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/analyst",
            get(|| async {
                asset(
                    "text/html; charset=utf-8",
                    include_str!("../../static/analyst/index.html"),
                )
            }),
        )
        .route(
            "/analyst/app.js",
            get(|| async {
                asset(
                    "text/javascript; charset=utf-8",
                    include_str!("../../static/analyst/app.js"),
                )
            }),
        )
        .route(
            "/analyst/app.css",
            get(|| async {
                asset(
                    "text/css; charset=utf-8",
                    include_str!("../../static/analyst/app.css"),
                )
            }),
        )
}
