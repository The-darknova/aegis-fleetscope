use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::types::ipnetwork::IpNetwork;
use sqlx::types::{Json, JsonValue};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::error::{DatabaseError, Result};
use crate::tenant::{with_tenant_tx, ActorType, TenantContext};

pub(crate) fn json_empty() -> JsonValue {
    JsonValue::Object(Default::default())
}

pub(crate) fn json_obj<I, K>(entries: I) -> JsonValue
where
    I: IntoIterator<Item = (K, JsonValue)>,
    K: Into<String>,
{
    let mut map = match JsonValue::Object(Default::default()) {
        JsonValue::Object(m) => m,
        _ => unreachable!(),
    };
    for (k, v) in entries {
        map.insert(k.into(), v);
    }
    JsonValue::Object(map)
}

#[derive(Debug, Clone)]
pub struct ConsumedEnrollmentToken {
    pub token_id: Uuid,
    pub org_id: Uuid,
    pub host_group_id: Option<Uuid>,
}

#[derive(Debug, Clone)]
pub struct NewEnrolledAgent<'a> {
    pub agent_id: Uuid,
    pub org_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub hostname: &'a str,
    pub kind: &'a str,
    pub os_name: &'a str,
    pub os_version: &'a str,
    pub kernel_version: &'a str,
    pub arch: &'a str,
    pub agent_version: &'a str,
    pub capabilities: &'a [String],
    pub cert_serial_hex: &'a str,
    pub cert_fingerprint_sha256: &'a [u8],
    pub issuer_kind: &'a str,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub token_id: Uuid,
}

#[derive(Debug, Clone)]
pub struct RenewedAgentCert<'a> {
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub presenting_serial_hex: &'a str,
    pub cert_serial_hex: &'a str,
    pub cert_fingerprint_sha256: &'a [u8],
    pub issuer_kind: &'a str,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewAuditLog<'a> {
    pub org_id: Uuid,
    pub actor_type: ActorType,
    pub actor_id: Option<Uuid>,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: &'a str,
    pub outcome: &'a str,
    pub ip_address: Option<IpNetwork>,
    pub metadata: JsonValue,
}

#[derive(Serialize)]
struct EnrolledMetadata<'a> {
    token_id: Uuid,
    serial_hex: &'a str,
    hostname: &'a str,
}

#[derive(Serialize)]
struct RenewedMetadata {
    agent_id: Uuid,
    not_after: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertStatusCheck {
    pub is_valid: bool,
    pub agent_status: String,
    pub revoked_at: Option<DateTime<Utc>>,
    pub not_after: DateTime<Utc>,
}

/// Pre-tenant SECURITY DEFINER lookup: atomically consumes an enrollment token by SHA-256 hash.
pub async fn consume_enrollment_token(
    pool: &PgPool,
    token_hash: &[u8],
) -> Result<Option<ConsumedEnrollmentToken>> {
    let row = sqlx::query!(
        r#"
        SELECT
            token_id AS "token_id!",
            org_id AS "org_id!",
            host_group_id
        FROM aegis_consume_enrollment_token($1)
        "#,
        token_hash
    )
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| ConsumedEnrollmentToken {
        token_id: r.token_id,
        org_id: r.org_id,
        host_group_id: r.host_group_id,
    }))
}

/// Registers a newly enrolled agent, its initial leaf certificate, and an audit log inside `with_tenant_tx`.
pub async fn register_enrolled_agent(
    pool: &PgPool,
    ctx: &TenantContext,
    agent: &NewEnrolledAgent<'_>,
) -> Result<()> {
    let agent_id = agent.agent_id;
    let org_id = agent.org_id;
    let host_group_id = agent.host_group_id;
    let hostname = agent.hostname.to_string();
    let kind = agent.kind.to_string();
    let os_name = agent.os_name.to_string();
    let os_version = agent.os_version.to_string();
    let kernel_version = agent.kernel_version.to_string();
    let arch = agent.arch.to_string();
    let agent_version = agent.agent_version.to_string();
    let capabilities = agent.capabilities.to_vec();
    let cert_serial_hex = agent.cert_serial_hex.to_string();
    let cert_fingerprint = agent.cert_fingerprint_sha256.to_vec();
    let issuer_kind = agent.issuer_kind.to_string();
    let not_before = agent.not_before;
    let not_after = agent.not_after;
    let token_id = agent.token_id;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            sqlx::query!(
                r#"
                INSERT INTO agents (
                    id, org_id, host_group_id, hostname, kind,
                    os_name, os_version, kernel_version, arch, agent_version,
                    capabilities, status, last_seen_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'online', now())
                "#,
                agent_id,
                org_id,
                host_group_id,
                hostname,
                kind,
                os_name,
                os_version,
                kernel_version,
                arch,
                agent_version,
                &capabilities,
            )
            .execute(&mut **tx)
            .await?;

            sqlx::query!(
                r#"
                INSERT INTO agent_certificates (
                    org_id, agent_id, serial_hex, fingerprint_sha256,
                    issuer_kind, not_before, not_after
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                "#,
                org_id,
                agent_id,
                cert_serial_hex,
                cert_fingerprint,
                issuer_kind,
                not_before,
                not_after,
            )
            .execute(&mut **tx)
            .await?;

            let meta = sqlx::types::Json(EnrolledMetadata {
                token_id,
                serial_hex: &cert_serial_hex,
                hostname: &hostname,
            });
            sqlx::query!(
                r#"
                INSERT INTO audit_logs (
                    org_id, actor_type, actor_id, action,
                    resource_type, resource_id, outcome, ip_address, metadata
                )
                VALUES ($1, $2, $3, 'agent.enrolled', 'agent', $4, 'success', NULL, $5)
                "#,
                org_id,
                ActorType::Agent.as_str(),
                Some(agent_id),
                agent_id.to_string(),
                meta as Json<EnrolledMetadata<'_>>,
            )
            .execute(&mut **tx)
            .await?;
            Ok(())
        })
    })
    .await
}

/// Records a renewed leaf certificate for an already-enrolled agent inside `with_tenant_tx`,
/// rejecting superseded presenting certificates and shortening the presenting certificate's expiry.
pub async fn record_renewed_certificate(
    pool: &PgPool,
    ctx: &TenantContext,
    cert: &RenewedAgentCert<'_>,
) -> Result<()> {
    let org_id = cert.org_id;
    let agent_id = cert.agent_id;
    let presenting_serial_hex = cert.presenting_serial_hex.to_string();
    let serial_hex = cert.cert_serial_hex.to_string();
    let fingerprint = cert.cert_fingerprint_sha256.to_vec();
    let issuer_kind = cert.issuer_kind.to_string();
    let not_before = cert.not_before;
    let not_after = cert.not_after;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let current = sqlx::query!(
                r#"
                SELECT
                    c.created_at,
                    EXISTS (
                        SELECT 1
                        FROM agent_certificates AS newer
                        WHERE newer.org_id = $1
                          AND newer.agent_id = $2
                          AND newer.serial_hex <> $3
                          AND newer.revoked_at IS NULL
                          AND newer.created_at > c.created_at
                    ) AS "has_newer!"
                FROM agent_certificates AS c
                WHERE c.org_id = $1
                  AND c.agent_id = $2
                  AND c.serial_hex = $3
                  AND c.revoked_at IS NULL
                LIMIT 1
                FOR UPDATE OF c
                "#,
                org_id,
                agent_id,
                presenting_serial_hex,
            )
            .fetch_optional(&mut **tx)
            .await?;

            match current {
                Some(row) if !row.has_newer => {}
                _ => {
                    return Err(DatabaseError::Forbidden(
                        "superseded certificate cannot renew".to_string(),
                    ));
                }
            }

            sqlx::query!(
                r#"
                INSERT INTO agent_certificates (
                    org_id, agent_id, serial_hex, fingerprint_sha256,
                    issuer_kind, not_before, not_after
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                "#,
                org_id,
                agent_id,
                serial_hex,
                fingerprint,
                issuer_kind,
                not_before,
                not_after,
            )
            .execute(&mut **tx)
            .await?;

            sqlx::query!(
                r#"
                UPDATE agent_certificates
                SET not_after = LEAST(not_after, now() + interval '60 seconds')
                WHERE org_id = $1
                  AND agent_id = $2
                  AND serial_hex = $3
                "#,
                org_id,
                agent_id,
                presenting_serial_hex,
            )
            .execute(&mut **tx)
            .await?;

            let meta = sqlx::types::Json(RenewedMetadata {
                agent_id,
                not_after,
            });
            sqlx::query!(
                r#"
                INSERT INTO audit_logs (
                    org_id, actor_type, actor_id, action,
                    resource_type, resource_id, outcome, ip_address, metadata
                )
                VALUES ($1, $2, $3, 'agent.cert_renewed', 'agent_certificate', $4, 'success', NULL, $5)
                "#,
                org_id,
                ActorType::Agent.as_str(),
                Some(agent_id),
                serial_hex,
                meta as Json<RenewedMetadata>,
            )
            .execute(&mut **tx)
            .await?;
            Ok(())
        })
    })
    .await
}

/// Verifies an agent's mTLS certificate is recorded, unrevoked, unexpired, and the agent is not revoked.
pub async fn verify_agent_cert_status(
    pool: &PgPool,
    ctx: &TenantContext,
    agent_id: Uuid,
    fingerprint_sha256: &[u8],
) -> Result<Option<CertStatusCheck>> {
    let fingerprint = fingerprint_sha256.to_vec();
    let org_id = ctx.org_id;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let row = sqlx::query!(
                r#"
                SELECT
                    a.status AS agent_status,
                    c.revoked_at,
                    c.not_after
                FROM agent_certificates AS c
                INNER JOIN agents AS a ON a.id = c.agent_id AND a.org_id = c.org_id
                WHERE c.org_id = $1
                  AND c.agent_id = $2
                  AND c.fingerprint_sha256 = $3
                LIMIT 1
                "#,
                org_id,
                agent_id,
                fingerprint,
            )
            .fetch_optional(&mut **tx)
            .await?;

            Ok(row.map(|r| {
                let is_valid = r.agent_status != "revoked"
                    && r.revoked_at.is_none()
                    && r.not_after > Utc::now();
                CertStatusCheck {
                    is_valid,
                    agent_status: r.agent_status,
                    revoked_at: r.revoked_at,
                    not_after: r.not_after,
                }
            }))
        })
    })
    .await
}

#[derive(Debug, Clone)]
pub struct AgentInventoryUpdate<'a> {
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub hostname: &'a str,
    pub kind: &'a str,
    pub os_name: &'a str,
    pub os_version: &'a str,
    pub kernel_version: &'a str,
    pub arch: &'a str,
    pub agent_version: &'a str,
    pub capabilities: &'a [String],
    pub inventory: JsonValue,
    pub occurred_at: DateTime<Utc>,
}

/// Updates `last_seen_at` and sets non-revoked status to `online` inside `with_tenant_tx`.
pub async fn upsert_agent_heartbeat(
    pool: &PgPool,
    ctx: &TenantContext,
    agent_id: Uuid,
    occurred_at: DateTime<Utc>,
) -> Result<()> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            sqlx::query!(
                r#"
                UPDATE agents
                SET
                    last_seen_at = GREATEST(COALESCE(last_seen_at, $3), $3),
                    status = CASE WHEN status = 'revoked' THEN 'revoked' ELSE 'online' END,
                    updated_at = now()
                WHERE org_id = $1
                  AND id = $2
                "#,
                org_id,
                agent_id,
                occurred_at,
            )
            .execute(&mut **tx)
            .await?;
            Ok(())
        })
    })
    .await
}

/// Updates agent OS/hardware/runtime inventory snapshot inside `with_tenant_tx`.
pub async fn upsert_agent_inventory(
    pool: &PgPool,
    ctx: &TenantContext,
    update: &AgentInventoryUpdate<'_>,
) -> Result<()> {
    let org_id = update.org_id;
    let agent_id = update.agent_id;
    let hostname = update.hostname.to_string();
    let kind = update.kind.to_string();
    let os_name = update.os_name.to_string();
    let os_version = update.os_version.to_string();
    let kernel_version = update.kernel_version.to_string();
    let arch = update.arch.to_string();
    let agent_version = update.agent_version.to_string();
    let capabilities = update.capabilities.to_vec();
    let inventory = update.inventory.clone();
    let occurred_at = update.occurred_at;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            sqlx::query!(
                r#"
                UPDATE agents
                SET
                    hostname = COALESCE(NULLIF($3, ''), hostname),
                    kind = CASE WHEN $4 IN ('linux_host', 'container_host', 'k8s_node') THEN $4 ELSE kind END,
                    os_name = $5,
                    os_version = $6,
                    kernel_version = $7,
                    arch = $8,
                    agent_version = $9,
                    capabilities = $10,
                    inventory = $11,
                    last_seen_at = GREATEST(COALESCE(last_seen_at, $12), $12),
                    status = CASE WHEN status = 'revoked' THEN 'revoked' ELSE 'online' END,
                    updated_at = now()
                WHERE org_id = $1
                  AND id = $2
                "#,
                org_id,
                agent_id,
                hostname,
                kind,
                os_name,
                os_version,
                kernel_version,
                arch,
                agent_version,
                &capabilities,
                inventory,
                occurred_at,
            )
            .execute(&mut **tx)
            .await?;
            Ok(())
        })
    })
    .await
}

/// Marks online agents whose `last_seen_at` is older than `stale_before` as `offline` per organization.
pub async fn reap_stale_agents(pool: &PgPool, stale_before: DateTime<Utc>) -> Result<u64> {
    let org_ids = sqlx::query_scalar!(r#"SELECT id FROM organizations"#)
        .fetch_all(pool)
        .await?;

    let mut total_reaped: u64 = 0;
    for org_id in org_ids {
        let ctx = TenantContext::for_system(org_id);
        let count = with_tenant_tx(pool, &ctx, move |tx| {
            Box::pin(async move {
                let res = sqlx::query!(
                    r#"
                    UPDATE agents
                    SET status = 'offline', updated_at = now()
                    WHERE org_id = $1
                      AND status = 'online'
                      AND last_seen_at IS NOT NULL
                      AND last_seen_at < $2
                    "#,
                    org_id,
                    stale_before,
                )
                .execute(&mut **tx)
                .await?;
                Ok::<u64, DatabaseError>(res.rows_affected())
            })
        })
        .await?;
        total_reaped = total_reaped.saturating_add(count);
    }

    Ok(total_reaped)
}

/// Inserts an append-only audit log entry inside an existing tenant transaction.
pub async fn insert_audit_log_tx(
    tx: &mut Transaction<'static, Postgres>,
    entry: &NewAuditLog<'_>,
) -> Result<()> {
    sqlx::query!(
        r#"
        INSERT INTO audit_logs (
            org_id, actor_type, actor_id, action,
            resource_type, resource_id, outcome, ip_address, metadata
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        "#,
        entry.org_id,
        entry.actor_type.as_str(),
        entry.actor_id,
        entry.action,
        entry.resource_type,
        entry.resource_id,
        entry.outcome,
        entry.ip_address,
        entry.metadata,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Inserts an append-only audit log entry inside a new `with_tenant_tx`.
pub async fn insert_audit_log(
    pool: &PgPool,
    ctx: &TenantContext,
    entry: &NewAuditLog<'_>,
) -> Result<()> {
    let org_id = entry.org_id;
    let actor_type = entry.actor_type;
    let actor_id = entry.actor_id;
    let action = entry.action.to_string();
    let resource_type = entry.resource_type.to_string();
    let resource_id = entry.resource_id.to_string();
    let outcome = entry.outcome.to_string();
    let ip_address = entry.ip_address;
    let metadata = entry.metadata.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let owned = NewAuditLog {
                org_id,
                actor_type,
                actor_id,
                action: &action,
                resource_type: &resource_type,
                resource_id: &resource_id,
                outcome: &outcome,
                ip_address,
                metadata,
            };
            insert_audit_log_tx(tx, &owned).await
        })
    })
    .await
}

#[derive(Debug, Clone)]
pub struct EnrollmentTokenRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub label: String,
    pub max_uses: i32,
    pub used_count: i32,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AgentSummaryRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub hostname: String,
    pub kind: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub arch: String,
    pub agent_version: String,
    pub capabilities: Vec<String>,
    pub status: String,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub compliance_score: Option<f32>,
    pub vuln_critical_count: i32,
    pub vuln_high_count: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AgentCertificateRow {
    pub id: Uuid,
    pub serial_hex: String,
    pub issuer_kind: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revocation_reason: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AgentDetailRow {
    pub agent: AgentSummaryRow,
    pub inventory: JsonValue,
    pub certificates: Vec<AgentCertificateRow>,
}

pub async fn list_enrollment_tokens(
    pool: &PgPool,
    ctx: &TenantContext,
) -> Result<Vec<EnrollmentTokenRow>> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let rows = sqlx::query!(
                r#"
                SELECT
                    id, org_id, host_group_id, label,
                    max_uses, used_count, expires_at, revoked_at,
                    created_by, created_at
                FROM enrollment_tokens
                WHERE org_id = $1
                ORDER BY created_at DESC
                "#,
                org_id,
            )
            .fetch_all(&mut **tx)
            .await?;

            Ok(rows
                .into_iter()
                .map(|r| EnrollmentTokenRow {
                    id: r.id,
                    org_id: r.org_id,
                    host_group_id: r.host_group_id,
                    label: r.label,
                    max_uses: r.max_uses,
                    used_count: r.used_count,
                    expires_at: r.expires_at,
                    revoked_at: r.revoked_at,
                    created_by: r.created_by,
                    created_at: r.created_at,
                })
                .collect())
        })
    })
    .await
}

pub async fn create_enrollment_token(
    pool: &PgPool,
    ctx: &TenantContext,
    host_group_id: Option<Uuid>,
    label: &str,
    token_hash: &[u8],
    max_uses: i32,
    expires_at: DateTime<Utc>,
) -> Result<EnrollmentTokenRow> {
    let org_id = ctx.org_id;
    let actor_id = ctx
        .actor_id
        .ok_or_else(|| DatabaseError::Forbidden("user actor_id required".to_string()))?;
    let label = label.to_string();
    let token_hash = token_hash.to_vec();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            if let Some(hg_id) = host_group_id {
                let exists = sqlx::query_scalar!(
                    r#"SELECT id FROM host_groups WHERE org_id = $1 AND id = $2 LIMIT 1"#,
                    org_id,
                    hg_id,
                )
                .fetch_optional(&mut **tx)
                .await?;
                if exists.is_none() {
                    return Err(DatabaseError::NotFound(format!(
                        "host_group {hg_id} not found"
                    )));
                }
            }

            let row = sqlx::query!(
                r#"
                INSERT INTO enrollment_tokens (
                    org_id, host_group_id, label, token_hash,
                    max_uses, expires_at, created_by
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                RETURNING
                    id, org_id, host_group_id, label,
                    max_uses, used_count, expires_at, revoked_at,
                    created_by, created_at
                "#,
                org_id,
                host_group_id,
                label,
                token_hash,
                max_uses,
                expires_at,
                actor_id,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id: Some(actor_id),
                    action: "enrollment_token.created",
                    resource_type: "enrollment_token",
                    resource_id: &row.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([
                        ("label", JsonValue::from(row.label.as_str())),
                        ("max_uses", JsonValue::from(row.max_uses)),
                    ]),
                },
            )
            .await?;

            Ok(EnrollmentTokenRow {
                id: row.id,
                org_id: row.org_id,
                host_group_id: row.host_group_id,
                label: row.label,
                max_uses: row.max_uses,
                used_count: row.used_count,
                expires_at: row.expires_at,
                revoked_at: row.revoked_at,
                created_by: row.created_by,
                created_at: row.created_at,
            })
        })
    })
    .await
}

pub async fn revoke_enrollment_token(
    pool: &PgPool,
    ctx: &TenantContext,
    token_id: Uuid,
) -> Result<bool> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let res = sqlx::query!(
                r#"
                UPDATE enrollment_tokens
                SET revoked_at = COALESCE(revoked_at, now())
                WHERE org_id = $1 AND id = $2
                "#,
                org_id,
                token_id,
            )
            .execute(&mut **tx)
            .await?;

            if res.rows_affected() > 0 {
                insert_audit_log_tx(
                    tx,
                    &NewAuditLog {
                        org_id,
                        actor_type: ActorType::User,
                        actor_id,
                        action: "enrollment_token.revoked",
                        resource_type: "enrollment_token",
                        resource_id: &token_id.to_string(),
                        outcome: "success",
                        ip_address: None,
                        metadata: json_empty(),
                    },
                )
                .await?;
            }

            Ok(res.rows_affected() > 0)
        })
    })
    .await
}

pub async fn list_agents(
    pool: &PgPool,
    ctx: &TenantContext,
    status_filter: Option<&str>,
    host_group_filter: Option<Uuid>,
    search: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<AgentSummaryRow>, i64)> {
    let org_id = ctx.org_id;
    let status_filter = status_filter.map(ToString::to_string);
    let search_pattern = search
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{s}%"));
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let total = sqlx::query_scalar!(
                r#"
                SELECT count(*) AS "count!"
                FROM agents
                WHERE org_id = $1
                  AND ($2::text IS NULL OR status = $2)
                  AND ($3::uuid IS NULL OR host_group_id = $3)
                  AND ($4::text IS NULL OR hostname ILIKE $4)
                  AND (NOT $5::bool OR host_group_id = ANY($6))
                "#,
                org_id,
                status_filter,
                host_group_filter,
                search_pattern,
                has_group_scope,
                &allowed_groups,
            )
            .fetch_one(&mut **tx)
            .await?;

            let rows = sqlx::query!(
                r#"
                SELECT
                    id, org_id, host_group_id, hostname, kind,
                    os_name, os_version, kernel_version, arch, agent_version,
                    capabilities, status, last_seen_at, compliance_score,
                    vuln_critical_count, vuln_high_count, created_at, updated_at
                FROM agents
                WHERE org_id = $1
                  AND ($2::text IS NULL OR status = $2)
                  AND ($3::uuid IS NULL OR host_group_id = $3)
                  AND ($4::text IS NULL OR hostname ILIKE $4)
                  AND (NOT $5::bool OR host_group_id = ANY($6))
                ORDER BY created_at DESC
                LIMIT $7 OFFSET $8
                "#,
                org_id,
                status_filter,
                host_group_filter,
                search_pattern,
                has_group_scope,
                &allowed_groups,
                limit,
                offset,
            )
            .fetch_all(&mut **tx)
            .await?;

            let items = rows
                .into_iter()
                .map(|r| AgentSummaryRow {
                    id: r.id,
                    org_id: r.org_id,
                    host_group_id: r.host_group_id,
                    hostname: r.hostname,
                    kind: r.kind,
                    os_name: r.os_name,
                    os_version: r.os_version,
                    kernel_version: r.kernel_version,
                    arch: r.arch,
                    agent_version: r.agent_version,
                    capabilities: r.capabilities,
                    status: r.status,
                    last_seen_at: r.last_seen_at,
                    compliance_score: r.compliance_score,
                    vuln_critical_count: r.vuln_critical_count,
                    vuln_high_count: r.vuln_high_count,
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                })
                .collect();

            Ok((items, total))
        })
    })
    .await
}

pub async fn get_agent_detail(
    pool: &PgPool,
    ctx: &TenantContext,
    agent_id: Uuid,
) -> Result<Option<AgentDetailRow>> {
    let org_id = ctx.org_id;
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let row = sqlx::query!(
                r#"
                SELECT
                    id, org_id, host_group_id, hostname, kind,
                    os_name, os_version, kernel_version, arch, agent_version,
                    capabilities, status, last_seen_at, compliance_score,
                    vuln_critical_count, vuln_high_count, inventory,
                    created_at, updated_at
                FROM agents
                WHERE org_id = $1 AND id = $2
                LIMIT 1
                "#,
                org_id,
                agent_id,
            )
            .fetch_optional(&mut **tx)
            .await?;

            let Some(r) = row else {
                return Ok(None);
            };

            if has_group_scope
                && !r
                    .host_group_id
                    .is_some_and(|hg| allowed_groups.contains(&hg))
            {
                return Err(DatabaseError::Forbidden(
                    "agent is outside allowed host group scope".to_string(),
                ));
            }

            let cert_rows = sqlx::query!(
                r#"
                SELECT
                    id, serial_hex, issuer_kind, not_before, not_after,
                    revoked_at, revocation_reason, created_at
                FROM agent_certificates
                WHERE org_id = $1 AND agent_id = $2
                ORDER BY created_at DESC
                "#,
                org_id,
                agent_id,
            )
            .fetch_all(&mut **tx)
            .await?;

            let certificates = cert_rows
                .into_iter()
                .map(|c| AgentCertificateRow {
                    id: c.id,
                    serial_hex: c.serial_hex,
                    issuer_kind: c.issuer_kind,
                    not_before: c.not_before,
                    not_after: c.not_after,
                    revoked_at: c.revoked_at,
                    revocation_reason: c.revocation_reason,
                    created_at: c.created_at,
                })
                .collect();

            Ok(Some(AgentDetailRow {
                agent: AgentSummaryRow {
                    id: r.id,
                    org_id: r.org_id,
                    host_group_id: r.host_group_id,
                    hostname: r.hostname,
                    kind: r.kind,
                    os_name: r.os_name,
                    os_version: r.os_version,
                    kernel_version: r.kernel_version,
                    arch: r.arch,
                    agent_version: r.agent_version,
                    capabilities: r.capabilities,
                    status: r.status,
                    last_seen_at: r.last_seen_at,
                    compliance_score: r.compliance_score,
                    vuln_critical_count: r.vuln_critical_count,
                    vuln_high_count: r.vuln_high_count,
                    created_at: r.created_at,
                    updated_at: r.updated_at,
                },
                inventory: r.inventory,
                certificates,
            }))
        })
    })
    .await
}

pub async fn reassign_agent_host_group(
    pool: &PgPool,
    ctx: &TenantContext,
    agent_id: Uuid,
    host_group_id: Option<Uuid>,
) -> Result<Option<AgentSummaryRow>> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let existing = sqlx::query!(
                r#"SELECT id, host_group_id FROM agents WHERE org_id = $1 AND id = $2 LIMIT 1"#,
                org_id,
                agent_id,
            )
            .fetch_optional(&mut **tx)
            .await?;

            let Some(existing) = existing else {
                return Ok(None);
            };

            if has_group_scope
                && !existing
                    .host_group_id
                    .is_some_and(|hg| allowed_groups.contains(&hg))
            {
                return Err(DatabaseError::Forbidden(
                    "agent is outside allowed host group scope".to_string(),
                ));
            }

            if let Some(target_hg) = host_group_id {
                if has_group_scope && !allowed_groups.contains(&target_hg) {
                    return Err(DatabaseError::Forbidden(
                        "target host group is outside allowed scope".to_string(),
                    ));
                }
                let hg_exists = sqlx::query_scalar!(
                    r#"SELECT id FROM host_groups WHERE org_id = $1 AND id = $2 LIMIT 1"#,
                    org_id,
                    target_hg,
                )
                .fetch_optional(&mut **tx)
                .await?;
                if hg_exists.is_none() {
                    return Err(DatabaseError::NotFound(format!(
                        "host_group {target_hg} not found"
                    )));
                }
            } else if has_group_scope {
                return Err(DatabaseError::Forbidden(
                    "scoped operators cannot unassign agent host group".to_string(),
                ));
            }

            let r = sqlx::query!(
                r#"
                UPDATE agents
                SET host_group_id = $3, updated_at = now()
                WHERE org_id = $1 AND id = $2
                RETURNING
                    id, org_id, host_group_id, hostname, kind,
                    os_name, os_version, kernel_version, arch, agent_version,
                    capabilities, status, last_seen_at, compliance_score,
                    vuln_critical_count, vuln_high_count, created_at, updated_at
                "#,
                org_id,
                agent_id,
                host_group_id,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "agent.host_group_updated",
                    resource_type: "agent",
                    resource_id: &agent_id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([
                        (
                            "previous_host_group_id",
                            existing
                                .host_group_id
                                .map(|id| JsonValue::from(id.to_string()))
                                .unwrap_or(JsonValue::Null),
                        ),
                        (
                            "host_group_id",
                            host_group_id
                                .map(|id| JsonValue::from(id.to_string()))
                                .unwrap_or(JsonValue::Null),
                        ),
                    ]),
                },
            )
            .await?;

            Ok(Some(AgentSummaryRow {
                id: r.id,
                org_id: r.org_id,
                host_group_id: r.host_group_id,
                hostname: r.hostname,
                kind: r.kind,
                os_name: r.os_name,
                os_version: r.os_version,
                kernel_version: r.kernel_version,
                arch: r.arch,
                agent_version: r.agent_version,
                capabilities: r.capabilities,
                status: r.status,
                last_seen_at: r.last_seen_at,
                compliance_score: r.compliance_score,
                vuln_critical_count: r.vuln_critical_count,
                vuln_high_count: r.vuln_high_count,
                created_at: r.created_at,
                updated_at: r.updated_at,
            }))
        })
    })
    .await
}

pub async fn revoke_agent(
    pool: &PgPool,
    ctx: &TenantContext,
    agent_id: Uuid,
    reason: &str,
) -> Result<Option<Option<Uuid>>> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;
    let reason = reason.to_string();
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let existing = sqlx::query!(
                r#"SELECT id, host_group_id FROM agents WHERE org_id = $1 AND id = $2 LIMIT 1"#,
                org_id,
                agent_id,
            )
            .fetch_optional(&mut **tx)
            .await?;

            let Some(existing) = existing else {
                return Ok(None);
            };

            if has_group_scope
                && !existing
                    .host_group_id
                    .is_some_and(|hg| allowed_groups.contains(&hg))
            {
                return Err(DatabaseError::Forbidden(
                    "agent is outside allowed host group scope".to_string(),
                ));
            }

            sqlx::query!(
                r#"
                UPDATE agents
                SET status = 'revoked', updated_at = now()
                WHERE org_id = $1 AND id = $2
                "#,
                org_id,
                agent_id,
            )
            .execute(&mut **tx)
            .await?;

            sqlx::query!(
                r#"
                UPDATE agent_certificates
                SET revoked_at = now(), revocation_reason = $3
                WHERE org_id = $1 AND agent_id = $2 AND revoked_at IS NULL
                "#,
                org_id,
                agent_id,
                reason,
            )
            .execute(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "agent.revoked",
                    resource_type: "agent",
                    resource_id: &agent_id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([("reason", JsonValue::from(reason.as_str()))]),
                },
            )
            .await?;

            Ok(Some(existing.host_group_id))
        })
    })
    .await
}
