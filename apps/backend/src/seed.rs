use aegis_database::{with_tenant_tx, PgPool, TenantContext};
use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::password::hash_password;
use crate::error::BackendError;

pub(crate) const DEV_DEFAULT_ENROLL_TOKEN: &str = "aegis-dev-enroll-token";
pub(crate) const DEV_DEFAULT_OWNER_PASSWORD: &str = "AegisDev!2026";

/// Seeds idempotent local development data (organization, owner user, default host group, dev enrollment token).
pub async fn run_dev_seed(pool: &PgPool) -> Result<(), BackendError> {
    let env_val = std::env::var("AEGIS_ENV").unwrap_or_else(|_| "dev".to_string());
    if !matches!(
        env_val.trim().to_ascii_lowercase().as_str(),
        "dev" | "development"
    ) {
        return Err(BackendError::Forbidden(
            "refusing to run dev seed outside AEGIS_ENV=dev".to_string(),
        ));
    }

    let default_org_id = Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap();
    let default_user_id = Uuid::parse_str("00000000-0000-0000-0000-000000000010").unwrap();
    let host_group_id = Uuid::parse_str("00000000-0000-0000-0000-000000000020").unwrap();
    let token_id = Uuid::parse_str("00000000-0000-0000-0000-000000000030").unwrap();

    let org_id = sqlx::query_scalar!(
        r#"
        INSERT INTO organizations (id, slug, name, require_two_person_remediation)
        VALUES ($1, 'aegis-dev', 'Aegis Dev Org', false)
        ON CONFLICT (slug) DO UPDATE SET updated_at = now()
        RETURNING id
        "#,
        default_org_id,
    )
    .fetch_one(pool)
    .await
    .map_err(aegis_database::DatabaseError::from)?;

    let owner_pw = std::env::var("AEGIS_DEV_OWNER_PASSWORD")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEV_DEFAULT_OWNER_PASSWORD.to_string());
    let owner_hash = hash_password(owner_pw).await?;

    let user_id = sqlx::query_scalar!(
        r#"
        INSERT INTO users (id, email, display_name, password_hash, auth_provider, is_active)
        VALUES ($1, 'owner@aegis.local', 'Dev Owner', $2, 'local', true)
        ON CONFLICT (email) DO UPDATE
        SET password_hash = COALESCE(users.password_hash, EXCLUDED.password_hash),
            updated_at = now()
        RETURNING id
        "#,
        default_user_id,
        owner_hash,
    )
    .fetch_one(pool)
    .await
    .map_err(aegis_database::DatabaseError::from)?;

    let token_plain = std::env::var("AEGIS_DEV_ENROLL_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEV_DEFAULT_ENROLL_TOKEN.to_string());
    let token_hash: [u8; 32] = Sha256::digest(token_plain.as_bytes()).into();
    let expires_at = Utc::now() + Duration::hours(24);

    let ctx = TenantContext::for_system(org_id);
    with_tenant_tx(pool, &ctx, move |tx| {
        let token_hash_vec = token_hash.to_vec();
        Box::pin(async move {
            sqlx::query!(
                r#"
                INSERT INTO org_memberships (org_id, user_id, role)
                VALUES ($1, $2, 'owner')
                ON CONFLICT (org_id, user_id) DO NOTHING
                "#,
                org_id,
                user_id,
            )
            .execute(&mut **tx)
            .await?;

            sqlx::query!(
                r#"
                INSERT INTO host_groups (id, org_id, name, description)
                VALUES ($1, $2, 'default', 'Default dev host group')
                ON CONFLICT (org_id, name) DO NOTHING
                "#,
                host_group_id,
                org_id,
            )
            .execute(&mut **tx)
            .await?;

            sqlx::query!(
                r#"
                INSERT INTO enrollment_tokens (
                    id, org_id, host_group_id, label, token_hash,
                    max_uses, used_count, expires_at, created_by
                )
                VALUES ($1, $2, $3, 'dev-local-token', $4, 100, 0, $5, $6)
                ON CONFLICT (id) DO UPDATE
                SET token_hash = EXCLUDED.token_hash,
                    expires_at = EXCLUDED.expires_at,
                    revoked_at = NULL,
                    max_uses = 100,
                    used_count = 0
                "#,
                token_id,
                org_id,
                host_group_id,
                token_hash_vec,
                expires_at,
                user_id,
            )
            .execute(&mut **tx)
            .await?;

            Ok::<(), aegis_database::DatabaseError>(())
        })
    })
    .await?;

    tracing::info!(%org_id, %host_group_id, "seeded local dev org, owner, host group, and enrollment token");
    Ok(())
}
