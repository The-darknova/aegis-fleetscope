use chrono::{DateTime, Utc};
use sqlx::types::JsonValue;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::Result;
use crate::tenant::{with_tenant_tx, TenantContext};

#[derive(Debug, Clone)]
pub struct AuditLogRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub actor_type: String,
    pub actor_id: Option<Uuid>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub outcome: String,
    pub ip_address: Option<String>,
    pub metadata: JsonValue,
}

pub async fn list_audit_logs(
    pool: &PgPool,
    ctx: &TenantContext,
    action_filter: Option<&str>,
    outcome_filter: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<AuditLogRow>, i64)> {
    let org_id = ctx.org_id;
    let action_filter = action_filter.map(ToString::to_string);
    let outcome_filter = outcome_filter.map(ToString::to_string);

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let total = sqlx::query_scalar!(
                r#"
                SELECT count(*) AS "count!"
                FROM audit_logs
                WHERE org_id = $1
                  AND ($2::text IS NULL OR action = $2)
                  AND ($3::text IS NULL OR outcome = $3)
                "#,
                org_id,
                action_filter,
                outcome_filter,
            )
            .fetch_one(&mut **tx)
            .await?;

            let rows = sqlx::query!(
                r#"
                SELECT
                    id, org_id, occurred_at, actor_type, actor_id,
                    action, resource_type, resource_id, outcome,
                    ip_address::text AS ip_address_text, metadata
                FROM audit_logs
                WHERE org_id = $1
                  AND ($2::text IS NULL OR action = $2)
                  AND ($3::text IS NULL OR outcome = $3)
                ORDER BY occurred_at DESC
                LIMIT $4 OFFSET $5
                "#,
                org_id,
                action_filter,
                outcome_filter,
                limit,
                offset,
            )
            .fetch_all(&mut **tx)
            .await?;

            let items = rows
                .into_iter()
                .map(|r| AuditLogRow {
                    id: r.id,
                    org_id: r.org_id,
                    occurred_at: r.occurred_at,
                    actor_type: r.actor_type,
                    actor_id: r.actor_id,
                    action: r.action,
                    resource_type: r.resource_type,
                    resource_id: r.resource_id,
                    outcome: r.outcome,
                    ip_address: r.ip_address_text,
                    metadata: r.metadata,
                })
                .collect();

            Ok((items, total))
        })
    })
    .await
}
