use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("not configured: {0}")]
    NotConfigured(String),

    #[error("too many requests: retry after {retry_after_secs} s")]
    TooManyRequests { retry_after_secs: u64 },

    #[error("restic error: {0}")]
    Restic(String),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("internal error: {0}")]
    Internal(#[from] anyhow::Error),
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
    code: &'static str,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, code, msg) = match &self {
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m.clone()),
            AppError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "unauthorized", m.clone()),
            AppError::Forbidden(m) => (StatusCode::FORBIDDEN, "forbidden", m.clone()),
            AppError::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m.clone()),
            AppError::Conflict(m) => (StatusCode::CONFLICT, "conflict", m.clone()),
            AppError::NotConfigured(m) => {
                (StatusCode::NOT_IMPLEMENTED, "not_configured", m.clone())
            }
            AppError::TooManyRequests { retry_after_secs } => {
                let body = ErrorBody {
                    error: format!("Too many attempts. Try again in {retry_after_secs} seconds."),
                    code: "too_many_requests",
                };
                let retry_after = [(header::RETRY_AFTER, retry_after_secs.to_string())];
                return (StatusCode::TOO_MANY_REQUESTS, retry_after, Json(body)).into_response();
            }
            AppError::Restic(m) => (StatusCode::BAD_GATEWAY, "restic_error", m.clone()),
            AppError::Database(e) => {
                let s = e.to_string();
                if s.contains("UNIQUE constraint failed") {
                    (
                        StatusCode::CONFLICT,
                        "conflict",
                        "A record with that name or identifier already exists".to_string(),
                    )
                } else {
                    tracing::error!(error = %e, "database error");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "database_error",
                        "Internal database error".to_string(),
                    )
                }
            }
            AppError::Internal(e) => {
                tracing::error!(error = %e, "internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "Internal server error".to_string(),
                )
            }
        };

        (status, Json(ErrorBody { error: msg, code })).into_response()
    }
}

pub type AppResult<T> = Result<T, AppError>;
