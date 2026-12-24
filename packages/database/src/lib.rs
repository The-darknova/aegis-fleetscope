//! PostgreSQL + TimescaleDB persistence and RLS tenant isolation helpers.

pub mod error;
pub mod repos;
pub mod tenant;

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
pub use sqlx::PgPool;

pub use error::{DatabaseError, Result};
pub use tenant::{with_tenant_tx, ActorType, OrgRole, TenantBoxFuture, TenantContext};

/// Builds a connection pool intended for schema migrations (`aegis_migrator`).
pub async fn migrator_pool(database_url: &str) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(10))
        .connect(database_url)
        .await?;
    Ok(pool)
}

/// Builds a runtime application connection pool (`aegis_app`, `NOBYPASSRLS`).
pub async fn app_pool(database_url: &str, max_connections: u32) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections.max(1))
        .acquire_timeout(Duration::from_secs(10))
        .connect(database_url)
        .await?;
    Ok(pool)
}

/// Runs embedded SQLx migrations from `packages/database/migrations`.
pub async fn migrate(pool: &PgPool) -> Result<()> {
    sqlx::migrate!("./migrations").run(pool).await?;
    Ok(())
}
