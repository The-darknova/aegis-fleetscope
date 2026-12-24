use std::str::FromStr;

use chrono::{DateTime, Utc};
use sqlx::types::JsonValue;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{DatabaseError, Result};
use crate::tenant::{with_tenant_tx, OrgRole, TenantContext};

#[derive(Debug, Clone)]
pub struct LoginUserRecord {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub password_hash: Option<String>,
    pub auth_provider: String,
    pub oidc_issuer: Option<String>,
    pub oidc_subject: Option<String>,
    pub is_active: bool,
}

#[derive(Debug, Clone)]
pub struct UserMembershipRecord {
    pub org_id: Uuid,
    pub org_slug: String,
    pub org_name: String,
    pub role: OrgRole,
    pub allowed_host_group_ids: Vec<Uuid>,
}

#[derive(Debug, Clone)]
pub struct OrgOidcConfigRecord {
    pub org_id: Uuid,
    pub org_slug: String,
    pub oidc_config: Option<JsonValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshRotationOutcome {
    Rotated {
        user_id: Uuid,
        org_id: Uuid,
        family_id: Uuid,
    },
    Reused {
        user_id: Uuid,
        org_id: Uuid,
        family_id: Uuid,
    },
    Expired {
        user_id: Uuid,
        org_id: Uuid,
        family_id: Uuid,
    },
    NotFound,
}

pub async fn lookup_user_for_login(pool: &PgPool, email: &str) -> Result<Option<LoginUserRecord>> {
    let row = sqlx::query!(
        r#"
        SELECT
            user_id AS "user_id!",
            email AS "email!",
            display_name AS "display_name!",
            password_hash,
            auth_provider AS "auth_provider!",
            oidc_issuer,
            oidc_subject,
            is_active AS "is_active!"
        FROM aegis_lookup_user_for_login($1)
        "#,
        email
    )
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| LoginUserRecord {
        user_id: r.user_id,
        email: r.email,
        display_name: r.display_name,
        password_hash: r.password_hash,
        auth_provider: r.auth_provider,
        oidc_issuer: r.oidc_issuer,
        oidc_subject: r.oidc_subject,
        is_active: r.is_active,
    }))
}

pub async fn lookup_user_by_id(pool: &PgPool, user_id: Uuid) -> Result<Option<LoginUserRecord>> {
    let row = sqlx::query!(
        r#"
        SELECT
            id AS user_id,
            email,
            display_name,
            password_hash,
            auth_provider,
            oidc_issuer,
            oidc_subject,
            is_active
        FROM users
        WHERE id = $1
        LIMIT 1
        "#,
        user_id
    )
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| LoginUserRecord {
        user_id: r.user_id,
        email: r.email,
        display_name: r.display_name,
        password_hash: r.password_hash,
        auth_provider: r.auth_provider,
        oidc_issuer: r.oidc_issuer,
        oidc_subject: r.oidc_subject,
        is_active: r.is_active,
    }))
}

pub async fn lookup_user_memberships(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<Vec<UserMembershipRecord>> {
    let rows = sqlx::query!(
        r#"
        SELECT
            org_id AS "org_id!",
            org_slug AS "org_slug!",
            org_name AS "org_name!",
            role AS "role!",
            allowed_host_group_ids AS "allowed_host_group_ids!"
        FROM aegis_lookup_user_memberships($1)
        "#,
        user_id
    )
    .fetch_all(pool)
    .await?;

    rows.into_iter()
        .map(|r| {
            let role = OrgRole::from_str(&r.role)?;
            Ok(UserMembershipRecord {
                org_id: r.org_id,
                org_slug: r.org_slug,
                org_name: r.org_name,
                role,
                allowed_host_group_ids: r.allowed_host_group_ids,
            })
        })
        .collect()
}

pub async fn lookup_org_oidc_config(
    pool: &PgPool,
    org_slug: &str,
) -> Result<Option<OrgOidcConfigRecord>> {
    let row = sqlx::query!(
        r#"
        SELECT
            org_id AS "org_id!",
            org_slug AS "org_slug!",
            oidc_config
        FROM aegis_lookup_org_oidc_config($1)
        "#,
        org_slug
    )
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| OrgOidcConfigRecord {
        org_id: r.org_id,
        org_slug: r.org_slug,
        oidc_config: r.oidc_config,
    }))
}

pub async fn insert_refresh_token(
    pool: &PgPool,
    user_id: Uuid,
    org_id: Uuid,
    token_hash: &[u8],
    family_id: Uuid,
    expires_at: DateTime<Utc>,
) -> Result<Uuid> {
    let id = sqlx::query_scalar!(
        r#"
        INSERT INTO refresh_tokens (user_id, org_id, token_hash, family_id, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id
        "#,
        user_id,
        org_id,
        token_hash,
        family_id,
        expires_at,
    )
    .fetch_one(pool)
    .await?;
    Ok(id)
}

/// Atomically rotates a refresh token and revokes the entire `family_id` on reuse.
pub async fn rotate_refresh_token(
    pool: &PgPool,
    old_token_hash: &[u8],
    new_token_hash: &[u8],
    new_expires_at: DateTime<Utc>,
) -> Result<RefreshRotationOutcome> {
    let mut tx = pool.begin().await?;

    let row = sqlx::query!(
        r#"
        SELECT id, user_id, org_id, family_id, expires_at, revoked_at
        FROM refresh_tokens
        WHERE token_hash = $1
        LIMIT 1
        FOR UPDATE
        "#,
        old_token_hash,
    )
    .fetch_optional(&mut *tx)
    .await?;

    let Some(token) = row else {
        tx.rollback().await?;
        return Ok(RefreshRotationOutcome::NotFound);
    };

    if token.revoked_at.is_some() {
        sqlx::query!(
            r#"
            UPDATE refresh_tokens
            SET revoked_at = COALESCE(revoked_at, now())
            WHERE family_id = $1
            "#,
            token.family_id,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(RefreshRotationOutcome::Reused {
            user_id: token.user_id,
            org_id: token.org_id,
            family_id: token.family_id,
        });
    }

    if token.expires_at <= Utc::now() {
        sqlx::query!(
            r#"
            UPDATE refresh_tokens
            SET revoked_at = now()
            WHERE id = $1
            "#,
            token.id,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(RefreshRotationOutcome::Expired {
            user_id: token.user_id,
            org_id: token.org_id,
            family_id: token.family_id,
        });
    }

    sqlx::query!(
        r#"
        UPDATE refresh_tokens
        SET revoked_at = now()
        WHERE id = $1
        "#,
        token.id,
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        r#"
        INSERT INTO refresh_tokens (user_id, org_id, token_hash, family_id, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        "#,
        token.user_id,
        token.org_id,
        new_token_hash,
        token.family_id,
        new_expires_at,
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(RefreshRotationOutcome::Rotated {
        user_id: token.user_id,
        org_id: token.org_id,
        family_id: token.family_id,
    })
}

pub async fn revoke_refresh_family(pool: &PgPool, family_id: Uuid) -> Result<u64> {
    let res = sqlx::query!(
        r#"
        UPDATE refresh_tokens
        SET revoked_at = COALESCE(revoked_at, now())
        WHERE family_id = $1
        "#,
        family_id,
    )
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

pub async fn lookup_refresh_token_owner(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<(Uuid, Uuid, Uuid)>> {
    let row = sqlx::query!(
        r#"
        SELECT user_id, org_id, family_id
        FROM aegis_lookup_refresh_token($1)
        "#,
        token_hash,
    )
    .fetch_optional(pool)
    .await?;

    let Some(r) = row else {
        return Ok(None);
    };
    let (Some(user_id), Some(org_id), Some(family_id)) = (r.user_id, r.org_id, r.family_id) else {
        return Ok(None);
    };
    Ok(Some((user_id, org_id, family_id)))
}

pub async fn revoke_refresh_by_hash(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<(Uuid, Uuid, Uuid)>> {
    let Some((user_id, org_id, family_id)) = lookup_refresh_token_owner(pool, token_hash).await?
    else {
        return Ok(None);
    };
    revoke_refresh_family(pool, family_id).await?;
    Ok(Some((user_id, org_id, family_id)))
}

/// Upserts an OIDC-authenticated user and synchronizes their organization membership role.
/// Matches strictly on `(oidc_issuer, oidc_subject)` first; if matching by email, only links
/// existing `auth_provider = 'oidc'` accounts whose issuer/subject are unset or identical.
pub async fn upsert_oidc_user_and_membership(
    pool: &PgPool,
    org_id: Uuid,
    email: &str,
    display_name: &str,
    oidc_issuer: &str,
    oidc_subject: &str,
    role: OrgRole,
) -> Result<UserMembershipRecord> {
    let canonical_email = email.trim().to_ascii_lowercase();
    let mut user_tx = pool.begin().await?;

    let by_subject = sqlx::query!(
        r#"
        SELECT id, auth_provider, oidc_issuer, oidc_subject, is_active
        FROM users
        WHERE oidc_issuer = $1 AND oidc_subject = $2
        LIMIT 1
        FOR UPDATE
        "#,
        oidc_issuer,
        oidc_subject,
    )
    .fetch_optional(&mut *user_tx)
    .await?;

    let user_id = if let Some(u) = by_subject {
        if !u.is_active {
            user_tx.rollback().await?;
            return Err(DatabaseError::Forbidden(
                "user account is disabled".to_string(),
            ));
        }
        if u.auth_provider != "oidc" {
            user_tx.rollback().await?;
            return Err(DatabaseError::Forbidden(
                "OIDC subject conflicts with local authentication account".to_string(),
            ));
        }
        sqlx::query!(
            r#"UPDATE users SET display_name = $2, updated_at = now() WHERE id = $1"#,
            u.id,
            display_name,
        )
        .execute(&mut *user_tx)
        .await?;
        u.id
    } else {
        let by_email = sqlx::query!(
            r#"
            SELECT id, auth_provider, oidc_issuer, oidc_subject, is_active
            FROM users
            WHERE email = $1
            LIMIT 1
            FOR UPDATE
            "#,
            canonical_email,
        )
        .fetch_optional(&mut *user_tx)
        .await?;

        if let Some(u) = by_email {
            if !u.is_active {
                user_tx.rollback().await?;
                return Err(DatabaseError::Forbidden(
                    "user account is disabled".to_string(),
                ));
            }
            let same_oidc_binding = u.oidc_issuer.as_deref() == Some(oidc_issuer)
                && u.oidc_subject.as_deref() == Some(oidc_subject);
            let unbound_oidc = u.auth_provider == "oidc" && u.oidc_issuer.is_none();
            if u.auth_provider != "oidc" || (!unbound_oidc && !same_oidc_binding) {
                user_tx.rollback().await?;
                return Err(DatabaseError::Forbidden(
                    "OIDC identity conflicts with an existing account for this email".to_string(),
                ));
            }
            sqlx::query!(
                r#"
                UPDATE users
                SET display_name = $2, oidc_issuer = $3, oidc_subject = $4, updated_at = now()
                WHERE id = $1
                "#,
                u.id,
                display_name,
                oidc_issuer,
                oidc_subject,
            )
            .execute(&mut *user_tx)
            .await?;
            u.id
        } else {
            sqlx::query_scalar!(
                r#"
                INSERT INTO users (
                    email, display_name, auth_provider, oidc_issuer, oidc_subject, is_active
                )
                VALUES ($1, $2, 'oidc', $3, $4, true)
                RETURNING id
                "#,
                canonical_email,
                display_name,
                oidc_issuer,
                oidc_subject,
            )
            .fetch_one(&mut *user_tx)
            .await?
        }
    };

    user_tx.commit().await?;

    let ctx = TenantContext::for_system(org_id);
    let membership = with_tenant_tx(pool, &ctx, move |tx| {
        Box::pin(async move {
            sqlx::query!(
                r#"
                INSERT INTO org_memberships (org_id, user_id, role)
                VALUES ($1, $2, $3)
                ON CONFLICT (org_id, user_id) DO UPDATE
                SET role = EXCLUDED.role
                "#,
                org_id,
                user_id,
                role.as_str(),
            )
            .execute(&mut **tx)
            .await?;

            let row = sqlx::query!(
                r#"
                SELECT
                    o.slug AS org_slug,
                    o.name AS org_name,
                    m.allowed_host_group_ids
                FROM org_memberships AS m
                INNER JOIN organizations AS o ON o.id = m.org_id
                WHERE m.org_id = $1 AND m.user_id = $2
                LIMIT 1
                "#,
                org_id,
                user_id,
            )
            .fetch_one(&mut **tx)
            .await?;

            Ok::<UserMembershipRecord, DatabaseError>(UserMembershipRecord {
                org_id,
                org_slug: row.org_slug,
                org_name: row.org_name,
                role,
                allowed_host_group_ids: row.allowed_host_group_ids,
            })
        })
    })
    .await?;

    Ok(membership)
}
