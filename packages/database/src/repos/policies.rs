use chrono::{DateTime, Utc};
use sqlx::types::JsonValue;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::Result;
use crate::repos::fleet::{insert_audit_log_tx, json_empty, json_obj, NewAuditLog};
use crate::repos::orgs::ensure_host_groups_exist_tx;
use crate::tenant::{with_tenant_tx, ActorType, TenantContext};

#[derive(Debug, Clone)]
pub struct PolicyRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    pub engine: String,
    pub target_type: String,
    pub profile_id: String,
    pub content_ref: String,
    pub content_sha256: Option<String>,
    pub schedule_cron: Option<String>,
    pub host_group_ids: Vec<Uuid>,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub struct NewPolicy<'a> {
    pub name: &'a str,
    pub engine: &'a str,
    pub target_type: &'a str,
    pub profile_id: &'a str,
    pub content_ref: &'a str,
    pub content_sha256: Option<&'a str>,
    pub schedule_cron: Option<&'a str>,
    pub host_group_ids: &'a [Uuid],
    pub is_enabled: bool,
}

pub struct UpdatePolicy<'a> {
    pub name: Option<&'a str>,
    pub profile_id: Option<&'a str>,
    pub content_ref: Option<&'a str>,
    pub content_sha256: Option<&'a str>,
    pub schedule_cron: Option<&'a str>,
    pub host_group_ids: Option<&'a [Uuid]>,
    pub is_enabled: Option<bool>,
}

pub async fn list_policies(pool: &PgPool, ctx: &TenantContext) -> Result<Vec<PolicyRow>> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let rows = sqlx::query!(
                r#"
                SELECT
                    id, org_id, name, engine, target_type, profile_id,
                    content_ref, content_sha256, schedule_cron, host_group_ids,
                    is_enabled, created_at, updated_at
                FROM policies
                WHERE org_id = $1
                ORDER BY created_at DESC
                "#,
                org_id,
            )
            .fetch_all(&mut **tx)
            .await?;

            Ok(rows
                .into_iter()
                .map(|r| PolicyRow {
                    id: r.id,
                    org_id: r.org_id,
                    name: r.name,
                    engine: r.engine,
                    target_type: r.target_type,
                    profile_id: r.profile_id,
                    content_ref: r.content_ref,
                    content_sha256: r.content_sha256,
                    schedule_cron: r.schedule_cron,
                    host_group_ids: r.host_group_ids,
                    is_enabled: r.is_enabled,
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                })
                .collect())
        })
    })
    .await
}

pub async fn get_policy(
    pool: &PgPool,
    ctx: &TenantContext,
    policy_id: Uuid,
) -> Result<Option<PolicyRow>> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let row = sqlx::query!(
                r#"
                SELECT
                    id, org_id, name, engine, target_type, profile_id,
                    content_ref, content_sha256, schedule_cron, host_group_ids,
                    is_enabled, created_at, updated_at
                FROM policies
                WHERE org_id = $1 AND id = $2
                LIMIT 1
                "#,
                org_id,
                policy_id,
            )
            .fetch_optional(&mut **tx)
            .await?;

            Ok(row.map(|r| PolicyRow {
                id: r.id,
                org_id: r.org_id,
                name: r.name,
                engine: r.engine,
                target_type: r.target_type,
                profile_id: r.profile_id,
                content_ref: r.content_ref,
                content_sha256: r.content_sha256,
                schedule_cron: r.schedule_cron,
                host_group_ids: r.host_group_ids,
                is_enabled: r.is_enabled,
                created_at: r.created_at,
                updated_at: r.updated_at,
            }))
        })
    })
    .await
}

pub async fn create_policy(
    pool: &PgPool,
    ctx: &TenantContext,
    policy: &NewPolicy<'_>,
) -> Result<PolicyRow> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;
    let name = policy.name.to_string();
    let engine = policy.engine.to_string();
    let target_type = policy.target_type.to_string();
    let profile_id = policy.profile_id.to_string();
    let content_ref = policy.content_ref.to_string();
    let content_sha256 = policy.content_sha256.map(ToString::to_string);
    let schedule_cron = policy.schedule_cron.map(ToString::to_string);
    let host_group_ids = policy.host_group_ids.to_vec();
    let is_enabled = policy.is_enabled;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            ensure_host_groups_exist_tx(tx, org_id, &host_group_ids).await?;
            let row = sqlx::query!(
                r#"
                INSERT INTO policies (
                    org_id, name, engine, target_type, profile_id,
                    content_ref, content_sha256, schedule_cron, host_group_ids, is_enabled
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                RETURNING
                    id, org_id, name, engine, target_type, profile_id,
                    content_ref, content_sha256, schedule_cron, host_group_ids,
                    is_enabled, created_at, updated_at
                "#,
                org_id,
                name,
                engine,
                target_type,
                profile_id,
                content_ref,
                content_sha256,
                schedule_cron,
                &host_group_ids,
                is_enabled,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "policy.created",
                    resource_type: "policy",
                    resource_id: &row.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([
                        ("name", JsonValue::from(row.name.as_str())),
                        ("engine", JsonValue::from(row.engine.as_str())),
                    ]),
                },
            )
            .await?;

            Ok(PolicyRow {
                id: row.id,
                org_id: row.org_id,
                name: row.name,
                engine: row.engine,
                target_type: row.target_type,
                profile_id: row.profile_id,
                content_ref: row.content_ref,
                content_sha256: row.content_sha256,
                schedule_cron: row.schedule_cron,
                host_group_ids: row.host_group_ids,
                is_enabled: row.is_enabled,
                created_at: row.created_at,
                updated_at: row.updated_at,
            })
        })
    })
    .await
}

pub async fn update_policy(
    pool: &PgPool,
    ctx: &TenantContext,
    policy_id: Uuid,
    update: &UpdatePolicy<'_>,
) -> Result<Option<PolicyRow>> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;
    let name = update.name.map(ToString::to_string);
    let profile_id = update.profile_id.map(ToString::to_string);
    let content_ref = update.content_ref.map(ToString::to_string);
    let content_sha256 = update.content_sha256.map(ToString::to_string);
    let schedule_cron = update.schedule_cron.map(ToString::to_string);
    let host_group_ids = update.host_group_ids.map(|s| s.to_vec());
    let is_enabled = update.is_enabled;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            if let Some(ref ids) = host_group_ids {
                ensure_host_groups_exist_tx(tx, org_id, ids).await?;
            }
            let row = sqlx::query!(
                r#"
                UPDATE policies
                SET
                    name = COALESCE($3, name),
                    profile_id = COALESCE($4, profile_id),
                    content_ref = COALESCE($5, content_ref),
                    content_sha256 = COALESCE($6, content_sha256),
                    schedule_cron = COALESCE($7, schedule_cron),
                    host_group_ids = COALESCE($8, host_group_ids),
                    is_enabled = COALESCE($9, is_enabled),
                    updated_at = now()
                WHERE org_id = $1 AND id = $2
                RETURNING
                    id, org_id, name, engine, target_type, profile_id,
                    content_ref, content_sha256, schedule_cron, host_group_ids,
                    is_enabled, created_at, updated_at
                "#,
                org_id,
                policy_id,
                name,
                profile_id,
                content_ref,
                content_sha256,
                schedule_cron,
                host_group_ids.as_deref(),
                is_enabled,
            )
            .fetch_optional(&mut **tx)
            .await?;

            let Some(r) = row else {
                return Ok(None);
            };

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "policy.updated",
                    resource_type: "policy",
                    resource_id: &r.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([("is_enabled", JsonValue::from(r.is_enabled))]),
                },
            )
            .await?;

            Ok(Some(PolicyRow {
                id: r.id,
                org_id: r.org_id,
                name: r.name,
                engine: r.engine,
                target_type: r.target_type,
                profile_id: r.profile_id,
                content_ref: r.content_ref,
                content_sha256: r.content_sha256,
                schedule_cron: r.schedule_cron,
                host_group_ids: r.host_group_ids,
                is_enabled: r.is_enabled,
                created_at: r.created_at,
                updated_at: r.updated_at,
            }))
        })
    })
    .await
}

pub async fn delete_policy(pool: &PgPool, ctx: &TenantContext, policy_id: Uuid) -> Result<bool> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let res = sqlx::query!(
                r#"DELETE FROM policies WHERE org_id = $1 AND id = $2"#,
                org_id,
                policy_id,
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
                    action: "policy.deleted",
                    resource_type: "policy",
                    resource_id: &policy_id.to_string(),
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
