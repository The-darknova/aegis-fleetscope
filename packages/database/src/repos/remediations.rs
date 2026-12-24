use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use sqlx::types::JsonValue;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{DatabaseError, Result};
use crate::repos::fleet::{insert_audit_log, insert_audit_log_tx, json_obj, NewAuditLog};
use crate::tenant::{with_tenant_tx, ActorType, TenantContext};

#[derive(Debug, Clone)]
pub struct RemediationRequestRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub kind: String,
    pub target_ref: String,
    pub dry_run: bool,
    pub status: String,
    pub requested_by: Uuid,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    pub rejection_reason: Option<String>,
    pub payload_digest: Vec<u8>,
    pub signature: Option<Vec<u8>>,
    pub signing_key_id: Option<String>,
    pub nonce: Uuid,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct RemediationExecutionRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub remediation_request_id: Uuid,
    pub agent_id: Uuid,
    pub dry_run: bool,
    pub exit_code: i32,
    pub changed: bool,
    pub output_summary: String,
    pub output_sha256: String,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct RemediationRequestWithExecutionsRow {
    pub request: RemediationRequestRow,
    pub executions: Vec<RemediationExecutionRow>,
}

#[derive(Debug, Clone)]
pub struct SignedApprovalMaterials {
    pub payload_digest: Vec<u8>,
    pub signature: Vec<u8>,
    pub signing_key_id: String,
    pub canonical_payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ApprovedRemediation {
    pub request: RemediationRequestRow,
    pub canonical_payload: Vec<u8>,
    pub payload_digest: Vec<u8>,
    pub signature: Vec<u8>,
    pub signing_key_id: String,
}

#[derive(Debug, Clone, Default)]
pub struct RemediationsFilter<'a> {
    pub status: Option<&'a str>,
    pub agent_id: Option<Uuid>,
    pub limit: i64,
    pub offset: i64,
}

pub async fn list_remediations(
    pool: &PgPool,
    ctx: &TenantContext,
    filter: &RemediationsFilter<'_>,
) -> Result<(Vec<RemediationRequestWithExecutionsRow>, i64)> {
    let org_id = ctx.org_id;
    let status_filter = filter.status.map(ToString::to_string);
    let agent_id_filter = filter.agent_id;
    let limit = filter.limit;
    let offset = filter.offset;
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let total = sqlx::query_scalar!(
                r#"
                SELECT count(*) AS "count!"
                FROM remediation_requests rr
                JOIN agents a ON a.org_id = rr.org_id AND a.id = rr.agent_id
                WHERE rr.org_id = $1
                  AND ($2::text IS NULL OR rr.status = $2)
                  AND ($3::uuid IS NULL OR rr.agent_id = $3)
                  AND (NOT $4::bool OR a.host_group_id = ANY($5))
                "#,
                org_id,
                status_filter,
                agent_id_filter,
                has_group_scope,
                &allowed_groups,
            )
            .fetch_one(&mut **tx)
            .await?;

            let rows = sqlx::query!(
                r#"
                SELECT
                    rr.id, rr.org_id, rr.agent_id, a.host_group_id,
                    rr.kind, rr.target_ref, rr.dry_run, rr.status,
                    rr.requested_by, rr.approved_by, rr.approved_at,
                    rr.rejection_reason, rr.payload_digest, rr.signature,
                    rr.signing_key_id, rr.nonce,
                    rr.expires_at, rr.created_at
                FROM remediation_requests rr
                JOIN agents a ON a.org_id = rr.org_id AND a.id = rr.agent_id
                WHERE rr.org_id = $1
                  AND ($2::text IS NULL OR rr.status = $2)
                  AND ($3::uuid IS NULL OR rr.agent_id = $3)
                  AND (NOT $4::bool OR a.host_group_id = ANY($5))
                ORDER BY rr.created_at DESC
                LIMIT $6 OFFSET $7
                "#,
                org_id,
                status_filter,
                agent_id_filter,
                has_group_scope,
                &allowed_groups,
                limit,
                offset,
            )
            .fetch_all(&mut **tx)
            .await?;

            let request_ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
            let mut execs_by_req: HashMap<Uuid, Vec<RemediationExecutionRow>> = HashMap::new();
            if !request_ids.is_empty() {
                let exec_rows = sqlx::query!(
                    r#"
                    SELECT
                        id, org_id, remediation_request_id, agent_id,
                        dry_run, exit_code, changed, output_summary,
                        output_sha256, started_at, completed_at
                    FROM remediation_executions
                    WHERE org_id = $1 AND remediation_request_id = ANY($2)
                    ORDER BY completed_at DESC
                    "#,
                    org_id,
                    &request_ids,
                )
                .fetch_all(&mut **tx)
                .await?;

                for e in exec_rows {
                    execs_by_req
                        .entry(e.remediation_request_id)
                        .or_default()
                        .push(RemediationExecutionRow {
                            id: e.id,
                            org_id: e.org_id,
                            remediation_request_id: e.remediation_request_id,
                            agent_id: e.agent_id,
                            dry_run: e.dry_run,
                            exit_code: e.exit_code,
                            changed: e.changed,
                            output_summary: e.output_summary,
                            output_sha256: e.output_sha256,
                            started_at: e.started_at,
                            completed_at: e.completed_at,
                        });
                }
            }

            let items = rows
                .into_iter()
                .map(|r| {
                    let executions = execs_by_req.remove(&r.id).unwrap_or_default();
                    RemediationRequestWithExecutionsRow {
                        request: RemediationRequestRow {
                            id: r.id,
                            org_id: r.org_id,
                            agent_id: r.agent_id,
                            host_group_id: r.host_group_id,
                            kind: r.kind,
                            target_ref: r.target_ref,
                            dry_run: r.dry_run,
                            status: r.status,
                            requested_by: r.requested_by,
                            approved_by: r.approved_by,
                            approved_at: r.approved_at,
                            rejection_reason: r.rejection_reason,
                            payload_digest: r.payload_digest,
                            signature: r.signature,
                            signing_key_id: r.signing_key_id,
                            nonce: r.nonce,
                            expires_at: r.expires_at,
                            created_at: r.created_at,
                        },
                        executions,
                    }
                })
                .collect();

            Ok((items, total))
        })
    })
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn create_remediation_request(
    pool: &PgPool,
    ctx: &TenantContext,
    request_id: Uuid,
    agent_id: Uuid,
    kind: &str,
    target_ref: &str,
    dry_run: bool,
    nonce: Uuid,
    expires_at: DateTime<Utc>,
    payload_digest: &[u8],
) -> Result<RemediationRequestRow> {
    let org_id = ctx.org_id;
    let actor_id = ctx
        .actor_id
        .ok_or_else(|| DatabaseError::Forbidden("user actor_id is required".to_string()))?;
    let kind = kind.to_string();
    let target_ref = target_ref.to_string();
    let payload_digest = payload_digest.to_vec();
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let agent = sqlx::query!(
                r#"SELECT id, host_group_id, status FROM agents WHERE org_id = $1 AND id = $2 LIMIT 1"#,
                org_id,
                agent_id,
            )
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| DatabaseError::NotFound(format!("agent {agent_id} not found")))?;

            if has_group_scope
                && !agent
                    .host_group_id
                    .is_some_and(|hg| allowed_groups.contains(&hg))
            {
                return Err(DatabaseError::Forbidden(
                    "agent is outside allowed host group scope".to_string(),
                ));
            }

            if agent.status == "revoked" {
                return Err(DatabaseError::Forbidden(
                    "cannot create remediation for revoked agent".to_string(),
                ));
            }

            let row = sqlx::query!(
                r#"
                INSERT INTO remediation_requests (
                    id, org_id, agent_id, kind, target_ref, dry_run,
                    status, requested_by, payload_digest, nonce, expires_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, 'pending_approval', $7, $8, $9, $10)
                RETURNING
                    id, org_id, agent_id, kind, target_ref, dry_run,
                    status, requested_by, approved_by, approved_at,
                    rejection_reason, payload_digest, signature,
                    signing_key_id, nonce, expires_at, created_at
                "#,
                request_id,
                org_id,
                agent_id,
                kind,
                target_ref,
                dry_run,
                actor_id,
                payload_digest,
                nonce,
                expires_at,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id: Some(actor_id),
                    action: "remediation.requested",
                    resource_type: "remediation_request",
                    resource_id: &row.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([
                        ("agent_id", JsonValue::from(agent_id.to_string())),
                        ("kind", JsonValue::from(row.kind.as_str())),
                        ("target_ref", JsonValue::from(row.target_ref.as_str())),
                        ("dry_run", JsonValue::from(row.dry_run)),
                    ]),
                },
            )
            .await?;

            Ok(RemediationRequestRow {
                id: row.id,
                org_id: row.org_id,
                agent_id: row.agent_id,
                host_group_id: agent.host_group_id,
                kind: row.kind,
                target_ref: row.target_ref,
                dry_run: row.dry_run,
                status: row.status,
                requested_by: row.requested_by,
                approved_by: row.approved_by,
                approved_at: row.approved_at,
                rejection_reason: row.rejection_reason,
                payload_digest: row.payload_digest,
                signature: row.signature,
                signing_key_id: row.signing_key_id,
                nonce: row.nonce,
                expires_at: row.expires_at,
                created_at: row.created_at,
            })
        })
    })
    .await
}

pub async fn reject_remediation_request(
    pool: &PgPool,
    ctx: &TenantContext,
    request_id: Uuid,
    reason: &str,
) -> Result<Option<RemediationRequestRow>> {
    let org_id = ctx.org_id;
    let actor_id = ctx
        .actor_id
        .ok_or_else(|| DatabaseError::Forbidden("user actor_id is required".to_string()))?;
    let reason = reason.to_string();
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let existing = sqlx::query!(
                r#"
                SELECT rr.id, rr.status, a.host_group_id
                FROM remediation_requests rr
                JOIN agents a ON a.org_id = rr.org_id AND a.id = rr.agent_id
                WHERE rr.org_id = $1 AND rr.id = $2
                LIMIT 1
                FOR UPDATE OF rr
                "#,
                org_id,
                request_id,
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
                    "remediation agent is outside allowed host group scope".to_string(),
                ));
            }

            if existing.status != "pending_approval" {
                return Err(DatabaseError::Conflict(format!(
                    "remediation request cannot be rejected in state '{}'",
                    existing.status
                )));
            }

            let row = sqlx::query!(
                r#"
                UPDATE remediation_requests
                SET status = 'rejected',
                    approved_by = $3,
                    approved_at = now(),
                    rejection_reason = $4
                WHERE org_id = $1 AND id = $2
                RETURNING
                    id, org_id, agent_id, kind, target_ref, dry_run,
                    status, requested_by, approved_by, approved_at,
                    rejection_reason, payload_digest, signature,
                    signing_key_id, nonce, expires_at, created_at
                "#,
                org_id,
                request_id,
                actor_id,
                reason,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id: Some(actor_id),
                    action: "remediation.rejected",
                    resource_type: "remediation_request",
                    resource_id: &row.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([
                        ("agent_id", JsonValue::from(row.agent_id.to_string())),
                        ("reason", JsonValue::from(reason.as_str())),
                    ]),
                },
            )
            .await?;

            Ok(Some(RemediationRequestRow {
                id: row.id,
                org_id: row.org_id,
                agent_id: row.agent_id,
                host_group_id: existing.host_group_id,
                kind: row.kind,
                target_ref: row.target_ref,
                dry_run: row.dry_run,
                status: row.status,
                requested_by: row.requested_by,
                approved_by: row.approved_by,
                approved_at: row.approved_at,
                rejection_reason: row.rejection_reason,
                payload_digest: row.payload_digest,
                signature: row.signature,
                signing_key_id: row.signing_key_id,
                nonce: row.nonce,
                expires_at: row.expires_at,
                created_at: row.created_at,
            }))
        })
    })
    .await
}

enum ApproveTxOutcome {
    Missing,
    TwoPersonDenied { requested_by: Uuid, agent_id: Uuid },
    Approved(Box<ApprovedRemediation>),
}

pub async fn approve_remediation_request<F>(
    pool: &PgPool,
    ctx: &TenantContext,
    request_id: Uuid,
    ttl_minutes: i64,
    sign_fn: F,
) -> Result<Option<ApprovedRemediation>>
where
    F: FnOnce(Uuid, Uuid, Uuid, &str, &str, bool, Uuid, DateTime<Utc>) -> SignedApprovalMaterials
        + Send
        + 'static,
{
    let org_id = ctx.org_id;
    let actor_id = ctx
        .actor_id
        .ok_or_else(|| DatabaseError::Forbidden("user actor_id is required".to_string()))?;
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    let outcome = with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let existing = sqlx::query!(
                r#"
                SELECT
                    rr.id, rr.agent_id, rr.kind, rr.target_ref, rr.dry_run,
                    rr.status, rr.requested_by, rr.nonce,
                    a.host_group_id,
                    a.status AS agent_status,
                    o.require_two_person_remediation
                FROM remediation_requests rr
                JOIN agents a ON a.org_id = rr.org_id AND a.id = rr.agent_id
                JOIN organizations o ON o.id = rr.org_id
                WHERE rr.org_id = $1 AND rr.id = $2
                LIMIT 1
                FOR UPDATE OF rr
                "#,
                org_id,
                request_id,
            )
            .fetch_optional(&mut **tx)
            .await?;

            let Some(existing) = existing else {
                return Ok(ApproveTxOutcome::Missing);
            };

            if has_group_scope
                && !existing
                    .host_group_id
                    .is_some_and(|hg| allowed_groups.contains(&hg))
            {
                return Err(DatabaseError::Forbidden(
                    "remediation agent is outside allowed host group scope".to_string(),
                ));
            }

            if existing.status != "pending_approval" {
                return Err(DatabaseError::Conflict(format!(
                    "remediation request cannot be approved in state '{}'",
                    existing.status
                )));
            }

            if existing.agent_status == "revoked" {
                return Err(DatabaseError::Forbidden(
                    "cannot approve remediation for revoked agent".to_string(),
                ));
            }

            if existing.require_two_person_remediation && existing.requested_by == actor_id {
                return Ok(ApproveTxOutcome::TwoPersonDenied {
                    requested_by: existing.requested_by,
                    agent_id: existing.agent_id,
                });
            }

            let raw_expires_at = Utc::now() + Duration::minutes(ttl_minutes);
            let new_expires_at = DateTime::from_timestamp_millis(raw_expires_at.timestamp_millis())
                .unwrap_or(raw_expires_at);
            let signed = sign_fn(
                org_id,
                existing.agent_id,
                existing.id,
                &existing.kind,
                &existing.target_ref,
                existing.dry_run,
                existing.nonce,
                new_expires_at,
            );

            let row = sqlx::query!(
                r#"
                UPDATE remediation_requests
                SET status = 'approved',
                    approved_by = $3,
                    approved_at = now(),
                    payload_digest = $4,
                    signature = $5,
                    signing_key_id = $6,
                    expires_at = $7
                WHERE org_id = $1 AND id = $2
                RETURNING
                    id, org_id, agent_id, kind, target_ref, dry_run,
                    status, requested_by, approved_by, approved_at,
                    rejection_reason, payload_digest, signature,
                    signing_key_id, nonce, expires_at, created_at
                "#,
                org_id,
                request_id,
                actor_id,
                signed.payload_digest,
                signed.signature,
                signed.signing_key_id,
                new_expires_at,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id: Some(actor_id),
                    action: "remediation.approved",
                    resource_type: "remediation_request",
                    resource_id: &row.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([
                        ("agent_id", JsonValue::from(row.agent_id.to_string())),
                        (
                            "signing_key_id",
                            JsonValue::from(signed.signing_key_id.as_str()),
                        ),
                        ("dry_run", JsonValue::from(row.dry_run)),
                    ]),
                },
            )
            .await?;

            Ok(ApproveTxOutcome::Approved(Box::new(ApprovedRemediation {
                request: RemediationRequestRow {
                    id: row.id,
                    org_id: row.org_id,
                    agent_id: row.agent_id,
                    host_group_id: existing.host_group_id,
                    kind: row.kind,
                    target_ref: row.target_ref,
                    dry_run: row.dry_run,
                    status: row.status,
                    requested_by: row.requested_by,
                    approved_by: row.approved_by,
                    approved_at: row.approved_at,
                    rejection_reason: row.rejection_reason,
                    payload_digest: row.payload_digest,
                    signature: row.signature,
                    signing_key_id: row.signing_key_id,
                    nonce: row.nonce,
                    expires_at: row.expires_at,
                    created_at: row.created_at,
                },
                canonical_payload: signed.canonical_payload,
                payload_digest: signed.payload_digest,
                signature: signed.signature,
                signing_key_id: signed.signing_key_id,
            })))
        })
    })
    .await?;

    match outcome {
        ApproveTxOutcome::Missing => Ok(None),
        ApproveTxOutcome::TwoPersonDenied {
            requested_by,
            agent_id,
        } => {
            let _ = insert_audit_log(
                pool,
                ctx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id: Some(actor_id),
                    action: "remediation.approval_denied",
                    resource_type: "remediation_request",
                    resource_id: &request_id.to_string(),
                    outcome: "denied",
                    ip_address: None,
                    metadata: json_obj([
                        ("agent_id", JsonValue::from(agent_id.to_string())),
                        ("requested_by", JsonValue::from(requested_by.to_string())),
                        (
                            "reason",
                            JsonValue::from("two-person remediation policy forbids self-approval"),
                        ),
                    ]),
                },
            )
            .await;
            Err(DatabaseError::Forbidden(
                "two-person remediation policy forbids self-approval".to_string(),
            ))
        }
        ApproveTxOutcome::Approved(approved) => Ok(Some(*approved)),
    }
}

pub async fn mark_remediation_dispatched(
    pool: &PgPool,
    ctx: &TenantContext,
    request_id: Uuid,
) -> Result<()> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            sqlx::query!(
                r#"
                UPDATE remediation_requests
                SET status = 'dispatched'
                WHERE org_id = $1 AND id = $2 AND status = 'approved'
                "#,
                org_id,
                request_id,
            )
            .execute(&mut **tx)
            .await?;
            Ok(())
        })
    })
    .await
}

#[derive(Debug, Clone)]
pub struct PendingDispatchRemediationRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub kind: String,
    pub target_ref: String,
    pub dry_run: bool,
    pub nonce: Uuid,
    pub expires_at: DateTime<Utc>,
    pub signing_key_id: String,
    pub signature: Vec<u8>,
}

pub async fn list_approved_undispatched_remediations(
    pool: &PgPool,
    limit_per_org: i64,
) -> Result<Vec<PendingDispatchRemediationRow>> {
    let org_ids = sqlx::query_scalar!(r#"SELECT id FROM organizations"#)
        .fetch_all(pool)
        .await?;

    let mut out = Vec::new();
    for org_id in org_ids {
        let ctx = TenantContext::for_system(org_id);
        let mut org_rows = with_tenant_tx(pool, &ctx, move |tx| {
            Box::pin(async move {
                let rows = sqlx::query!(
                    r#"
                    SELECT
                        rr.id, rr.org_id, rr.agent_id, a.host_group_id,
                        rr.kind, rr.target_ref, rr.dry_run, rr.nonce,
                        rr.expires_at,
                        rr.signing_key_id AS "signing_key_id!",
                        rr.signature AS "signature!"
                    FROM remediation_requests rr
                    JOIN agents a ON a.org_id = rr.org_id AND a.id = rr.agent_id
                    WHERE rr.org_id = $1
                      AND rr.status = 'approved'
                      AND rr.signature IS NOT NULL
                      AND rr.signing_key_id IS NOT NULL
                      AND rr.expires_at > now()
                      AND a.status != 'revoked'
                    ORDER BY rr.approved_at ASC NULLS LAST, rr.created_at ASC
                    LIMIT $2
                    "#,
                    org_id,
                    limit_per_org,
                )
                .fetch_all(&mut **tx)
                .await?;

                Ok::<Vec<PendingDispatchRemediationRow>, DatabaseError>(
                    rows.into_iter()
                        .map(|r| PendingDispatchRemediationRow {
                            id: r.id,
                            org_id: r.org_id,
                            agent_id: r.agent_id,
                            host_group_id: r.host_group_id,
                            kind: r.kind,
                            target_ref: r.target_ref,
                            dry_run: r.dry_run,
                            nonce: r.nonce,
                            expires_at: r.expires_at,
                            signing_key_id: r.signing_key_id,
                            signature: r.signature,
                        })
                        .collect(),
                )
            })
        })
        .await?;
        out.append(&mut org_rows);
    }

    Ok(out)
}

pub async fn expire_stale_remediations(pool: &PgPool) -> Result<u64> {
    let org_ids = sqlx::query_scalar!(r#"SELECT id FROM organizations"#)
        .fetch_all(pool)
        .await?;

    let mut total_expired: u64 = 0;
    for org_id in org_ids {
        let ctx = TenantContext::for_system(org_id);
        let count = with_tenant_tx(pool, &ctx, move |tx| {
            Box::pin(async move {
                let res = sqlx::query!(
                    r#"
                    UPDATE remediation_requests
                    SET status = 'expired'
                    WHERE org_id = $1
                      AND status IN ('approved', 'dispatched')
                      AND expires_at <= now()
                    "#,
                    org_id,
                )
                .execute(&mut **tx)
                .await?;
                Ok::<u64, DatabaseError>(res.rows_affected())
            })
        })
        .await?;
        total_expired = total_expired.saturating_add(count);
    }

    Ok(total_expired)
}

#[derive(Debug, Clone)]
pub struct NewRemediationExecution<'a> {
    pub remediation_request_id: Uuid,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub nonce: Uuid,
    pub dry_run: bool,
    pub exit_code: i32,
    pub changed: bool,
    pub output_summary: &'a str,
    pub output_sha256: &'a str,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub enum RecordRemediationExecutionOutcome {
    NotFound,
    AlreadyRecorded,
    Mismatch {
        reason: String,
    },
    Recorded {
        execution: RemediationExecutionRow,
        host_group_id: Option<Uuid>,
        new_status: String,
    },
}

pub async fn record_remediation_execution(
    pool: &PgPool,
    ctx: &TenantContext,
    input: &NewRemediationExecution<'_>,
) -> Result<RecordRemediationExecutionOutcome> {
    let org_id = ctx.org_id;
    let request_id = input.remediation_request_id;
    let agent_id = input.agent_id;
    let nonce = input.nonce;
    let dry_run = input.dry_run;
    let exit_code = input.exit_code;
    let changed = input.changed;
    let output_summary = input.output_summary.to_string();
    let output_sha256 = input.output_sha256.to_string();
    let started_at = input.started_at;
    let completed_at = input.completed_at;

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let existing = sqlx::query!(
                r#"
                SELECT rr.id, rr.agent_id, rr.nonce, rr.status, a.host_group_id
                FROM remediation_requests rr
                JOIN agents a ON a.org_id = rr.org_id AND a.id = rr.agent_id
                WHERE rr.org_id = $1 AND rr.id = $2
                LIMIT 1
                FOR UPDATE OF rr
                "#,
                org_id,
                request_id,
            )
            .fetch_optional(&mut **tx)
            .await?;

            let Some(existing) = existing else {
                insert_audit_log_tx(
                    tx,
                    &NewAuditLog {
                        org_id,
                        actor_type: ActorType::Agent,
                        actor_id: Some(agent_id),
                        action: "agent.remediation_mismatch",
                        resource_type: "remediation_request",
                        resource_id: &request_id.to_string(),
                        outcome: "denied",
                        ip_address: None,
                        metadata: json_obj([
                            ("reason", JsonValue::from("unknown remediation_request_id")),
                            ("reported_agent_id", JsonValue::from(agent_id.to_string())),
                            ("reported_nonce", JsonValue::from(nonce.to_string())),
                        ]),
                    },
                )
                .await?;
                return Ok(RecordRemediationExecutionOutcome::NotFound);
            };

            if existing.agent_id != agent_id || existing.nonce != nonce {
                let reason = if existing.agent_id != agent_id {
                    "agent_id mismatch"
                } else {
                    "nonce mismatch"
                };

                insert_audit_log_tx(
                    tx,
                    &NewAuditLog {
                        org_id,
                        actor_type: ActorType::Agent,
                        actor_id: Some(agent_id),
                        action: "agent.remediation_mismatch",
                        resource_type: "remediation_request",
                        resource_id: &request_id.to_string(),
                        outcome: "denied",
                        ip_address: None,
                        metadata: json_obj([
                            ("reason", JsonValue::from(reason)),
                            (
                                "expected_agent_id",
                                JsonValue::from(existing.agent_id.to_string()),
                            ),
                            ("reported_agent_id", JsonValue::from(agent_id.to_string())),
                            (
                                "expected_nonce",
                                JsonValue::from(existing.nonce.to_string()),
                            ),
                            ("reported_nonce", JsonValue::from(nonce.to_string())),
                            ("current_status", JsonValue::from(existing.status.as_str())),
                        ]),
                    },
                )
                .await?;

                return Ok(RecordRemediationExecutionOutcome::Mismatch {
                    reason: reason.to_string(),
                });
            }

            if matches!(existing.status.as_str(), "succeeded" | "failed") {
                return Ok(RecordRemediationExecutionOutcome::AlreadyRecorded);
            }

            if !matches!(existing.status.as_str(), "approved" | "dispatched") {
                let reason = "invalid remediation_request status for execution result";

                insert_audit_log_tx(
                    tx,
                    &NewAuditLog {
                        org_id,
                        actor_type: ActorType::Agent,
                        actor_id: Some(agent_id),
                        action: "agent.remediation_mismatch",
                        resource_type: "remediation_request",
                        resource_id: &request_id.to_string(),
                        outcome: "denied",
                        ip_address: None,
                        metadata: json_obj([
                            ("reason", JsonValue::from(reason)),
                            (
                                "expected_agent_id",
                                JsonValue::from(existing.agent_id.to_string()),
                            ),
                            ("reported_agent_id", JsonValue::from(agent_id.to_string())),
                            (
                                "expected_nonce",
                                JsonValue::from(existing.nonce.to_string()),
                            ),
                            ("reported_nonce", JsonValue::from(nonce.to_string())),
                            ("current_status", JsonValue::from(existing.status.as_str())),
                        ]),
                    },
                )
                .await?;

                return Ok(RecordRemediationExecutionOutcome::Mismatch {
                    reason: reason.to_string(),
                });
            }

            let new_status = if exit_code == 0 {
                "succeeded"
            } else {
                "failed"
            };

            let exec_row = sqlx::query!(
                r#"
                INSERT INTO remediation_executions (
                    org_id, remediation_request_id, agent_id, dry_run,
                    exit_code, changed, output_summary, output_sha256,
                    started_at, completed_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                RETURNING
                    id, org_id, remediation_request_id, agent_id,
                    dry_run, exit_code, changed, output_summary,
                    output_sha256, started_at, completed_at
                "#,
                org_id,
                request_id,
                agent_id,
                dry_run,
                exit_code,
                changed,
                output_summary,
                output_sha256,
                started_at,
                completed_at,
            )
            .fetch_one(&mut **tx)
            .await?;

            sqlx::query!(
                r#"
                UPDATE remediation_requests
                SET status = $3
                WHERE org_id = $1 AND id = $2
                "#,
                org_id,
                request_id,
                new_status,
            )
            .execute(&mut **tx)
            .await?;

            let audit_outcome = if exit_code == 0 { "success" } else { "failure" };
            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::Agent,
                    actor_id: Some(agent_id),
                    action: "remediation.executed",
                    resource_type: "remediation_request",
                    resource_id: &request_id.to_string(),
                    outcome: audit_outcome,
                    ip_address: None,
                    metadata: json_obj([
                        ("execution_id", JsonValue::from(exec_row.id.to_string())),
                        ("dry_run", JsonValue::from(dry_run)),
                        ("exit_code", JsonValue::from(exit_code)),
                        ("changed", JsonValue::from(changed)),
                        ("output_sha256", JsonValue::from(output_sha256.as_str())),
                    ]),
                },
            )
            .await?;

            Ok(RecordRemediationExecutionOutcome::Recorded {
                execution: RemediationExecutionRow {
                    id: exec_row.id,
                    org_id: exec_row.org_id,
                    remediation_request_id: exec_row.remediation_request_id,
                    agent_id: exec_row.agent_id,
                    dry_run: exec_row.dry_run,
                    exit_code: exec_row.exit_code,
                    changed: exec_row.changed,
                    output_summary: exec_row.output_summary,
                    output_sha256: exec_row.output_sha256,
                    started_at: exec_row.started_at,
                    completed_at: exec_row.completed_at,
                },
                host_group_id: existing.host_group_id,
                new_status: new_status.to_string(),
            })
        })
    })
    .await
}
