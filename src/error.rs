use axum::{
    extract::{rejection::JsonRejection, FromRequest, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::de::DeserializeOwned;
use serde_json::json;

#[derive(Debug)]
pub enum AppError {
    BadRequest(String),
    Conflict(String),
    Unauthorized,
    Forbidden,
    /// 403 with the reason spelled out: the caller's role is fine, a rule about this particular
    /// action excludes them (and telling them which one gives nothing away).
    Denied(String),
    NotFound,
    /// 429: the caller is over a rate limit; the message says which and when to retry.
    TooManyRequests(String),
    Internal(anyhow::Error),
}

impl AppError {
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::BadRequest(msg.into())
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::Conflict(msg.into())
    }

    pub fn denied(msg: impl Into<String>) -> Self {
        Self::Denied(msg.into())
    }
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        Self::Internal(e.into())
    }
}

impl From<anyhow::Error> for AppError {
    fn from(e: anyhow::Error) -> Self {
        Self::Internal(e)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self {
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, "BAD_REQUEST", m.clone()),
            AppError::Conflict(m) => (StatusCode::CONFLICT, "CONFLICT", m.clone()),
            AppError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "missing or invalid credentials".to_string(),
            ),
            AppError::Forbidden => (
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
                "insufficient permissions".to_string(),
            ),
            AppError::Denied(m) => (StatusCode::FORBIDDEN, "FORBIDDEN", m.clone()),
            AppError::TooManyRequests(m) => (
                StatusCode::TOO_MANY_REQUESTS,
                "TOO_MANY_REQUESTS",
                m.clone(),
            ),
            AppError::NotFound => (StatusCode::NOT_FOUND, "NOT_FOUND", "not found".to_string()),
            AppError::Internal(e) => {
                // Never leak internals to the client.
                tracing::error!(error = ?e, "internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL",
                    "internal error".to_string(),
                )
            }
        };
        (
            status,
            Json(json!({ "error": { "code": code, "message": message } })),
        )
            .into_response()
    }
}

/// `axum::Json` for request bodies, but a malformed body is answered in the same
/// `{"error": {"code", "message"}}` envelope as every other error (axum's own rejection is plain
/// text, which clients such as the browser extension cannot show). The status code is kept: 400
/// for a malformed or mistyped body, 413 for a body over the limit, 415 for a wrong content type.
/// A body that is not complete within [`BODY_TIMEOUT`] is answered with 408, so a client that
/// sends one byte at a time cannot hold connections open.
pub struct ApiJson<T>(pub T);

/// Time a client has to send its request body (at most 2 MB).
const BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match tokio::time::timeout(BODY_TIMEOUT, Json::<T>::from_request(req, state)).await {
            Ok(Ok(Json(value))) => Ok(Self(value)),
            Ok(Err(rejection)) => Err(json_rejection_response(&rejection)),
            Err(_) => Err((
                StatusCode::REQUEST_TIMEOUT,
                Json(json!({ "error": {
                    "code": "REQUEST_TIMEOUT",
                    "message": "the request body did not arrive in time",
                } })),
            )
                .into_response()),
        }
    }
}

fn json_rejection_response(rejection: &JsonRejection) -> Response {
    let status = rejection.status();
    let code = match status {
        StatusCode::PAYLOAD_TOO_LARGE => "PAYLOAD_TOO_LARGE",
        StatusCode::UNSUPPORTED_MEDIA_TYPE => "UNSUPPORTED_MEDIA_TYPE",
        _ => "BAD_REQUEST",
    };
    // 422 (valid JSON, wrong shape) is a client mistake like any other bad body: report it as 400.
    let status = if status == StatusCode::UNPROCESSABLE_ENTITY {
        StatusCode::BAD_REQUEST
    } else {
        status
    };
    (
        status,
        Json(json!({ "error": { "code": code, "message": rejection.body_text() } })),
    )
        .into_response()
}
