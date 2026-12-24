use thiserror::Error;
use tonic::Status;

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

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl From<BackendError> for Status {
    fn from(err: BackendError) -> Self {
        match err {
            BackendError::Unauthorized(msg) => Status::unauthenticated(msg),
            BackendError::Forbidden(msg) => Status::permission_denied(msg),
            BackendError::BadRequest(msg) | BackendError::Pki(msg) => Status::invalid_argument(msg),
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
