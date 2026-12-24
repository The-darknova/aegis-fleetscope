use chrono::{DateTime, Utc};
use sqlx::types::JsonValue;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::error::{DatabaseError, Result};
use crate::repos::fleet::{insert_audit_log_tx, json_empty, json_obj, NewAuditLog};
use crate::tenant::{with_tenant_tx, ActorType, OrgRole, TenantContext};

pub(crate) async fn ensure_host_groups_exist_tx(
    tx: &mut Transaction<'static, Postgres>,
    org_id: Uuid,
    ids: &[Uuid],
) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let mut unique = ids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let count = sqlx::query_scalar!(
        r#"
        SELECT count(*) AS "count!"
        FROM host_groups
        WHERE org_id = $1 AND id = ANY($2)
        "#,
        org_id,
        &unique,
    )
    .fetch_one(&mut **tx)
    .await?;

    if count as usize != unique.len() {
        return Err(DatabaseError::Validation(
            "one or more host_group_ids do not exist in organization".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct OrganizationRow {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub require_two_person_remediation: bool,
    pub oidc_config: Option<JsonValue>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct OrgMemberRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub allowed_host_group_ids: Vec<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct HostGroupRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    pub description: String,
    pub tags: JsonValue,
    pub created_at: DateTime<Utc>,
}

pub async fn get_current_org(
    pool: &PgPool,
    ctx: &TenantContext,
) -> Result<Option<OrganizationRow>> {
    let row = sqlx::query!(
        r#"
        SELECT id, slug, name, require_two_person_remediation, oidc_config, created_at, updated_at
        FROM organizations
        WHERE id = $1
        LIMIT 1
        "#,
        ctx.org_id,
    )
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| OrganizationRow {
        id: r.id,
        slug: r.slug,
        name: r.name,
        require_two_person_remediation: r.require_two_person_remediation,
        oidc_config: r.oidc_config,
        created_at: r.created_at,
        updated_at: r.updated_at,
    }))
}

pub async fn update_current_org(
    pool: &PgPool,
    ctx: &TenantContext,
    name: Option<&str>,
    require_two_person_remediation: Option<bool>,
    oidc_config: Option<JsonValue>,
) -> Result<OrganizationRow> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;
    let name_opt = name.map(ToString::to_string);

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let row = sqlx::query!(
                r#"
                UPDATE organizations
                SET
                    name = COALESCE($2, name),
                    require_two_person_remediation = COALESCE($3, require_two_person_remediation),
                    oidc_config = COALESCE($4, oidc_config),
                    updated_at = now()
                WHERE id = $1
                RETURNING id, slug, name, require_two_person_remediation, oidc_config, created_at, updated_at
                "#,
                org_id,
                name_opt,
                require_two_person_remediation,
                oidc_config,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "org.updated",
                    resource_type: "organization",
                    resource_id: &org_id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([(
                        "require_two_person_remediation",
                        JsonValue::from(row.require_two_person_remediation),
                    )]),
                },
            )
            .await?;

            Ok(OrganizationRow {
                id: row.id,
                slug: row.slug,
                name: row.name,
                require_two_person_remediation: row.require_two_person_remediation,
                oidc_config: row.oidc_config,
                created_at: row.created_at,
                updated_at: row.updated_at,
            })
        })
    })
    .await
}

pub async fn list_org_members(pool: &PgPool, ctx: &TenantContext) -> Result<Vec<OrgMemberRow>> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let rows = sqlx::query!(
                r#"
                SELECT
                    m.id,
                    m.org_id,
                    m.user_id,
                    u.email,
                    u.display_name,
                    m.role,
                    m.allowed_host_group_ids,
                    m.created_at
                FROM org_memberships AS m
                INNER JOIN users AS u ON u.id = m.user_id
                WHERE m.org_id = $1
                ORDER BY m.created_at ASC
                "#,
                org_id,
            )
            .fetch_all(&mut **tx)
            .await?;

            Ok(rows
                .into_iter()
                .map(|r| OrgMemberRow {
                    id: r.id,
                    org_id: r.org_id,
                    user_id: r.user_id,
                    email: r.email,
                    display_name: r.display_name,
                    role: r.role,
                    allowed_host_group_ids: r.allowed_host_group_ids,
                    created_at: r.created_at,
                })
                .collect())
        })
    })
    .await
}

pub async fn get_org_member(
    pool: &PgPool,
    ctx: &TenantContext,
    membership_id: Uuid,
) -> Result<Option<OrgMemberRow>> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let row = sqlx::query!(
                r#"
                SELECT
                    m.id,
                    m.org_id,
                    m.user_id,
                    u.email,
                    u.display_name,
                    m.role,
                    m.allowed_host_group_ids,
                    m.created_at
                FROM org_memberships AS m
                INNER JOIN users AS u ON u.id = m.user_id
                WHERE m.org_id = $1 AND m.id = $2
                LIMIT 1
                "#,
                org_id,
                membership_id,
            )
            .fetch_optional(&mut **tx)
            .await?;

            Ok(row.map(|r| OrgMemberRow {
                id: r.id,
                org_id: r.org_id,
                user_id: r.user_id,
                email: r.email,
                display_name: r.display_name,
                role: r.role,
                allowed_host_group_ids: r.allowed_host_group_ids,
                created_at: r.created_at,
            }))
        })
    })
    .await
}

pub async fn invite_org_member(
    pool: &PgPool,
    ctx: &TenantContext,
    email: &str,
    display_name: &str,
    password_hash: Option<&str>,
    role: OrgRole,
    allowed_host_group_ids: &[Uuid],
) -> Result<OrgMemberRow> {
    let canonical_email = email.trim().to_ascii_lowercase();
    let display_name = display_name.to_string();
    let pw_hash = password_hash.map(ToString::to_string);
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;
    let host_groups = allowed_host_group_ids.to_vec();

    if !host_groups.is_empty() {
        let hg_check = host_groups.clone();
        with_tenant_tx(pool, ctx, move |tx| {
            Box::pin(async move { ensure_host_groups_exist_tx(tx, org_id, &hg_check).await })
        })
        .await?;
    }

    // Upsert/lookup global user identity first.
    let user_row = sqlx::query!(
        r#"
        INSERT INTO users (email, display_name, password_hash, auth_provider, is_active)
        VALUES ($1, $2, $3, 'local', true)
        ON CONFLICT (email) DO UPDATE
        SET display_name = COALESCE(NULLIF(users.display_name, ''), EXCLUDED.display_name),
            updated_at = now()
        RETURNING id, email, display_name
        "#,
        canonical_email,
        display_name,
        pw_hash,
    )
    .fetch_one(pool)
    .await?;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let inserted = sqlx::query!(
                r#"
                INSERT INTO org_memberships (org_id, user_id, role, allowed_host_group_ids)
                VALUES ($1, $2, $3, $4)
                RETURNING id, org_id, user_id, role, allowed_host_group_ids, created_at
                "#,
                org_id,
                user_row.id,
                role.as_str(),
                &host_groups,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "org.member_added",
                    resource_type: "org_membership",
                    resource_id: &inserted.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([
                        ("user_id", JsonValue::from(user_row.id.to_string())),
                        ("role", JsonValue::from(inserted.role.as_str())),
                    ]),
                },
            )
            .await?;

            Ok(OrgMemberRow {
                id: inserted.id,
                org_id: inserted.org_id,
                user_id: inserted.user_id,
                email: user_row.email,
                display_name: user_row.display_name,
                role: inserted.role,
                allowed_host_group_ids: inserted.allowed_host_group_ids,
                created_at: inserted.created_at,
            })
        })
    })
    .await
}

pub async fn update_org_member(
    pool: &PgPool,
    ctx: &TenantContext,
    membership_id: Uuid,
    role: Option<OrgRole>,
    allowed_host_group_ids: Option<Vec<Uuid>>,
) -> Result<Option<OrgMemberRow>> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;
    let role_str = role.map(|r| r.as_str().to_string());

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            if let Some(ref ids) = allowed_host_group_ids {
                ensure_host_groups_exist_tx(tx, org_id, ids).await?;
            }
            let updated = sqlx::query!(
                r#"
                UPDATE org_memberships
                SET
                    role = COALESCE($3, role),
                    allowed_host_group_ids = COALESCE($4, allowed_host_group_ids)
                WHERE org_id = $1 AND id = $2
                RETURNING id, org_id, user_id, role, allowed_host_group_ids, created_at
                "#,
                org_id,
                membership_id,
                role_str,
                allowed_host_group_ids.as_deref(),
            )
            .fetch_optional(&mut **tx)
            .await?;

            let Some(m) = updated else {
                return Ok(None);
            };

            let user = sqlx::query!(
                r#"SELECT email, display_name FROM users WHERE id = $1"#,
                m.user_id
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "org.member_updated",
                    resource_type: "org_membership",
                    resource_id: &m.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([
                        ("role", JsonValue::from(m.role.as_str())),
                        (
                            "allowed_host_group_ids",
                            JsonValue::Array(
                                m.allowed_host_group_ids
                                    .iter()
                                    .map(|id| JsonValue::from(id.to_string()))
                                    .collect(),
                            ),
                        ),
                    ]),
                },
            )
            .await?;

            Ok(Some(OrgMemberRow {
                id: m.id,
                org_id: m.org_id,
                user_id: m.user_id,
                email: user.email,
                display_name: user.display_name,
                role: m.role,
                allowed_host_group_ids: m.allowed_host_group_ids,
                created_at: m.created_at,
            }))
        })
    })
    .await
}

pub async fn list_host_groups(pool: &PgPool, ctx: &TenantContext) -> Result<Vec<HostGroupRow>> {
    let org_id = ctx.org_id;
    let allowed = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let rows = sqlx::query!(
                r#"
                SELECT id, org_id, name, description, tags, created_at
                FROM host_groups
                WHERE org_id = $1
                  AND (cardinality($2::uuid[]) = 0 OR id = ANY($2::uuid[]))
                ORDER BY name ASC
                "#,
                org_id,
                &allowed,
            )
            .fetch_all(&mut **tx)
            .await?;

            Ok(rows
                .into_iter()
                .map(|r| HostGroupRow {
                    id: r.id,
                    org_id: r.org_id,
                    name: r.name,
                    description: r.description,
                    tags: r.tags,
                    created_at: r.created_at,
                })
                .collect())
        })
    })
    .await
}

pub async fn create_host_group(
    pool: &PgPool,
    ctx: &TenantContext,
    name: &str,
    description: &str,
    tags: JsonValue,
) -> Result<HostGroupRow> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;
    let name = name.to_string();
    let description = description.to_string();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let row = sqlx::query!(
                r#"
                INSERT INTO host_groups (org_id, name, description, tags)
                VALUES ($1, $2, $3, $4)
                RETURNING id, org_id, name, description, tags, created_at
                "#,
                org_id,
                name,
                description,
                tags,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "host_group.created",
                    resource_type: "host_group",
                    resource_id: &row.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([("name", JsonValue::from(row.name.as_str()))]),
                },
            )
            .await?;

            Ok(HostGroupRow {
                id: row.id,
                org_id: row.org_id,
                name: row.name,
                description: row.description,
                tags: row.tags,
                created_at: row.created_at,
            })
        })
    })
    .await
}

pub async fn delete_host_group(
    pool: &PgPool,
    ctx: &TenantContext,
    host_group_id: Uuid,
) -> Result<bool> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let assigned_agents = sqlx::query_scalar!(
                r#"
                SELECT count(*) AS "count!"
                FROM agents
                WHERE org_id = $1 AND host_group_id = $2
                "#,
                org_id,
                host_group_id,
            )
            .fetch_one(&mut **tx)
            .await?;

            if assigned_agents > 0 {
                return Err(DatabaseError::Forbidden(
                    "cannot delete non-empty host group with assigned agents".to_string(),
                ));
            }

            let res = sqlx::query!(
                r#"DELETE FROM host_groups WHERE org_id = $1 AND id = $2"#,
                org_id,
                host_group_id,
            )
            .execute(&mut **tx)
            .await?;

            if res.rows_affected() == 0 {
                return Ok(false);
            }

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "host_group.deleted",
                    resource_type: "host_group",
                    resource_id: &host_group_id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_empty(),
                },
            )
            .await?;

            Ok(true)
        })
    })
    .await
}
