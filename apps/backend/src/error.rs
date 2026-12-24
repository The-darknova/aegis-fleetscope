use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use thiserror::Error;
use tonic::Status;
use utoipa::ToSchema;

#[derive(Debug, Error)]
pub enum BackendError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("database error: {0}")]
    Database(#[from] aegis_database::DatabaseError),

    #[error("PKI error: {0}")]
    Pki(String),

    #[error("cryptography error: {0}")]
    Crypto(String),

    #[error("messaging error: {0}")]
    Nats(String),

    #[error("unauthenticated: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
}

impl IntoResponse for BackendError {
    fn into_response(self) -> Response {
        let (status, code, message) = match &self {
            BackendError::Unauthorized(msg) => {
                (StatusCode::UNAUTHORIZED, "unauthorized", msg.clone())
            }
            BackendError::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", msg.clone()),
            BackendError::BadRequest(msg) | BackendError::Pki(msg) => {
                (StatusCode::BAD_REQUEST, "bad_request", msg.clone())
            }
            BackendError::Validation(msg) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_error",
                msg.clone(),
            ),
            BackendError::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", msg.clone()),
            BackendError::Conflict(msg) => (StatusCode::CONFLICT, "conflict", msg.clone()),
            BackendError::Database(aegis_database::DatabaseError::Forbidden(msg)) => {
                (StatusCode::FORBIDDEN, "forbidden", msg.clone())
            }
            BackendError::Database(aegis_database::DatabaseError::NotFound(msg)) => {
                (StatusCode::NOT_FOUND, "not_found", msg.clone())
            }
            BackendError::Database(aegis_database::DatabaseError::Validation(msg)) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_error",
                msg.clone(),
            ),
            BackendError::Database(aegis_database::DatabaseError::Conflict(msg)) => {
                (StatusCode::CONFLICT, "conflict", msg.clone())
            }
            BackendError::Database(aegis_database::DatabaseError::Sqlx(sqlx::Error::Database(
                db_err,
            ))) if db_err.code().as_deref() == Some("23505") => (
                StatusCode::CONFLICT,
                "conflict",
                "resource already exists".to_string(),
            ),
            BackendError::Config(_)
            | BackendError::Database(_)
            | BackendError::Crypto(_)
            | BackendError::Nats(_)
            | BackendError::Internal(_) => {
                tracing::error!(error = %self, "internal server error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "internal server error".to_string(),
                )
            }
        };

        (
            status,
            Json(ApiErrorBody {
                code: code.to_string(),
                message,
            }),
        )
            .into_response()
    }
}

impl From<BackendError> for Status {
    fn from(err: BackendError) -> Self {
        match err {
            BackendError::Unauthorized(msg) => Status::unauthenticated(msg),
            BackendError::Forbidden(msg) => Status::permission_denied(msg),
            BackendError::BadRequest(msg)
            | BackendError::Validation(msg)
            | BackendError::Pki(msg) => Status::invalid_argument(msg),
            BackendError::NotFound(msg) => Status::not_found(msg),
            BackendError::Conflict(msg) => Status::already_exists(msg),
            BackendError::Database(aegis_database::DatabaseError::Forbidden(msg)) => {
                Status::permission_denied(msg)
            }
            BackendError::Config(_)
            | BackendError::Database(_)
            | BackendError::Crypto(_)
            | BackendError::Nats(_)
            | BackendError::Internal(_) => Status::internal("internal server error"),
        }
    }
}
