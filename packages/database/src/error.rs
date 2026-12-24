use thiserror::Error;

pub type Result<T, E = DatabaseError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum DatabaseError {
    #[error("database query failed: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("database migration failed: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),

    #[error("invalid organization role: {0}")]
    InvalidRole(String),

    #[error("invalid actor type: {0}")]
    InvalidActorType(String),

    #[error("missing tenant context")]
    MissingTenantContext,

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("conflict: {0}")]
    Conflict(String),
}
