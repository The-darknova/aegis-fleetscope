use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::types::{Json, JsonValue};
use sqlx::{PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use crate::error::{DatabaseError, Result};
use crate::repos::fleet::{insert_audit_log_tx, json_obj, NewAuditLog};
use crate::tenant::{with_tenant_tx, ActorType, TenantContext};

#[derive(Debug, Clone)]
pub struct ScanJobMeta {
    pub id: Uuid,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub policy_id: Uuid,
    pub engine: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorComplianceFinding {
    pub rule_id: String,
    pub result: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorVulnerabilityFinding {
    pub vuln_id: String,
    pub target: String,
    pub package_name: String,
}

#[derive(Debug, Clone)]
pub struct PriorScanSnapshot {
    pub scan_result_id: Uuid,
    pub score: Option<f32>,
    pub compliance_findings: Vec<PriorComplianceFinding>,
    pub vulnerability_findings: Vec<PriorVulnerabilityFinding>,
}

#[derive(Debug, Clone)]
pub struct NewComplianceFinding {
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub result: String,
    pub drift_state: String,
    pub remediation_available: bool,
    pub fixer_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewVulnerabilityFinding {
    pub vuln_id: String,
    pub finding_kind: String,
    pub target: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub severity: String,
    pub title: String,
    pub drift_state: String,
}

#[derive(Debug, Clone)]
pub struct CompletedScanInsert {
    pub scan_result_id: Uuid,
    pub scanned_at: DateTime<Utc>,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub scan_job_id: Uuid,
    pub policy_id: Uuid,
    pub engine: String,
    pub score: Option<f32>,
    pub previous_score: Option<f32>,
    pub score_delta: Option<f32>,
    pub passed_count: i32,
    pub failed_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub drift_new_failures: i32,
    pub drift_resolved: i32,
    pub payload_sha256: String,
    pub summary: JsonValue,
    pub compliance_findings: Vec<NewComplianceFinding>,
    pub vulnerability_findings: Vec<NewVulnerabilityFinding>,
}

#[derive(Serialize)]
struct ScanCompletedAuditMeta<'a> {
    scan_job_id: Uuid,
    scan_result_id: Uuid,
    engine: &'a str,
    score: Option<f32>,
    drift_new_failures: i32,
    drift_resolved: i32,
}

pub async fn get_scan_job(
    pool: &PgPool,
    ctx: &TenantContext,
    scan_job_id: Uuid,
) -> Result<Option<ScanJobMeta>> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let row = sqlx::query!(
                r#"
                SELECT
                    sj.id,
                    sj.org_id,
                    sj.agent_id,
                    a.host_group_id,
                    sj.policy_id,
                    sj.engine,
                    sj.status
                FROM scan_jobs AS sj
                INNER JOIN agents AS a ON a.id = sj.agent_id AND a.org_id = sj.org_id
                WHERE sj.org_id = $1 AND sj.id = $2
                LIMIT 1
                "#,
                org_id,
                scan_job_id,
            )
            .fetch_optional(&mut **tx)
            .await?;

            Ok(row.map(|r| ScanJobMeta {
                id: r.id,
                org_id: r.org_id,
                agent_id: r.agent_id,
                host_group_id: r.host_group_id,
                policy_id: r.policy_id,
                engine: r.engine,
                status: r.status,
            }))
        })
    })
    .await
}

pub async fn mark_scan_job_running(
    pool: &PgPool,
    ctx: &TenantContext,
    scan_job_id: Uuid,
) -> Result<()> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            sqlx::query!(
                r#"
                UPDATE scan_jobs
                SET status = 'running', started_at = COALESCE(started_at, now())
                WHERE org_id = $1 AND id = $2
                "#,
                org_id,
                scan_job_id,
            )
            .execute(&mut **tx)
            .await?;
            Ok(())
        })
    })
    .await
}

pub async fn mark_scan_job_ingesting(
    pool: &PgPool,
    ctx: &TenantContext,
    scan_job_id: Uuid,
) -> Result<()> {
    let org_id = ctx.org_id;
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            sqlx::query!(
                r#"
                UPDATE scan_jobs
                SET status = 'ingesting', started_at = COALESCE(started_at, now())
                WHERE org_id = $1 AND id = $2
                "#,
                org_id,
                scan_job_id,
            )
            .execute(&mut **tx)
            .await?;
            Ok(())
        })
    })
    .await
}

pub async fn mark_scan_job_failed(
    pool: &PgPool,
    ctx: &TenantContext,
    scan_job_id: Uuid,
    error_message: &str,
) -> Result<()> {
    let org_id = ctx.org_id;
    let err_msg = error_message.to_string();
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            sqlx::query!(
                r#"
                UPDATE scan_jobs
                SET status = 'failed', error_message = $3, completed_at = now()
                WHERE org_id = $1 AND id = $2
                "#,
                org_id,
                scan_job_id,
                err_msg,
            )
            .execute(&mut **tx)
            .await?;
            Ok(())
        })
    })
    .await
}

pub async fn lookup_latest_prior_scan(
    pool: &PgPool,
    ctx: &TenantContext,
    agent_id: Uuid,
    policy_id: Uuid,
    engine: &str,
) -> Result<Option<PriorScanSnapshot>> {
    let org_id = ctx.org_id;
    let engine_owned = engine.to_string();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let prior = sqlx::query!(
                r#"
                SELECT id, score
                FROM scan_results
                WHERE org_id = $1
                  AND agent_id = $2
                  AND policy_id = $3
                  AND engine = $4
                ORDER BY scanned_at DESC
                LIMIT 1
                "#,
                org_id,
                agent_id,
                policy_id,
                engine_owned,
            )
            .fetch_optional(&mut **tx)
            .await?;

            let Some(prior_row) = prior else {
                return Ok(None);
            };

            let compliance_findings = if engine_owned == "openscap" {
                sqlx::query!(
                    r#"
                    SELECT rule_id, result
                    FROM compliance_findings
                    WHERE org_id = $1 AND scan_result_id = $2
                    "#,
                    org_id,
                    prior_row.id,
                )
                .fetch_all(&mut **tx)
                .await?
                .into_iter()
                .map(|r| PriorComplianceFinding {
                    rule_id: r.rule_id,
                    result: r.result,
                })
                .collect()
            } else {
                Vec::new()
            };

            let vulnerability_findings = if engine_owned == "trivy" {
                sqlx::query!(
                    r#"
                    SELECT vuln_id, target, package_name
                    FROM vulnerability_findings
                    WHERE org_id = $1 AND scan_result_id = $2 AND drift_state <> 'resolved'
                    "#,
                    org_id,
                    prior_row.id,
                )
                .fetch_all(&mut **tx)
                .await?
                .into_iter()
                .map(|r| PriorVulnerabilityFinding {
                    vuln_id: r.vuln_id,
                    target: r.target,
                    package_name: r.package_name,
                })
                .collect()
            } else {
                Vec::new()
            };

            Ok(Some(PriorScanSnapshot {
                scan_result_id: prior_row.id,
                score: prior_row.score,
                compliance_findings,
                vulnerability_findings,
            }))
        })
    })
    .await
}

pub async fn persist_completed_scan(
    pool: &PgPool,
    ctx: &TenantContext,
    scan: &CompletedScanInsert,
) -> Result<()> {
    let scan = scan.clone();
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            sqlx::query!(
                r#"
                INSERT INTO scan_results (
                    id, scanned_at, org_id, agent_id, scan_job_id, policy_id, engine,
                    score, previous_score, score_delta,
                    passed_count, failed_count,
                    critical_count, high_count, medium_count, low_count,
                    drift_new_failures, drift_resolved,
                    payload_sha256, summary
                )
                VALUES (
                    $1, $2, $3, $4, $5, $6, $7,
                    $8, $9, $10,
                    $11, $12,
                    $13, $14, $15, $16,
                    $17, $18,
                    $19, $20
                )
                "#,
                scan.scan_result_id,
                scan.scanned_at,
                scan.org_id,
                scan.agent_id,
                scan.scan_job_id,
                scan.policy_id,
                scan.engine,
                scan.score,
                scan.previous_score,
                scan.score_delta,
                scan.passed_count,
                scan.failed_count,
                scan.critical_count,
                scan.high_count,
                scan.medium_count,
                scan.low_count,
                scan.drift_new_failures,
                scan.drift_resolved,
                scan.payload_sha256,
                scan.summary,
            )
            .execute(&mut **tx)
            .await?;

            for chunk in scan.compliance_findings.chunks(500) {
                let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
                    "INSERT INTO compliance_findings (
                        id, org_id, scan_result_id, scanned_at, agent_id, policy_id,
                        rule_id, title, severity, result, drift_state, remediation_available, fixer_id
                    ) ",
                );
                qb.push_values(chunk, |mut b, item| {
                    b.push_bind(Uuid::new_v4())
                        .push_bind(scan.org_id)
                        .push_bind(scan.scan_result_id)
                        .push_bind(scan.scanned_at)
                        .push_bind(scan.agent_id)
                        .push_bind(scan.policy_id)
                        .push_bind(&item.rule_id)
                        .push_bind(&item.title)
                        .push_bind(&item.severity)
                        .push_bind(&item.result)
                        .push_bind(&item.drift_state)
                        .push_bind(item.remediation_available)
                        .push_bind(&item.fixer_id);
                });
                qb.build().execute(&mut **tx).await?;
            }

            for chunk in scan.vulnerability_findings.chunks(500) {
                let mut qb: QueryBuilder<'_, Postgres> = QueryBuilder::new(
                    "INSERT INTO vulnerability_findings (
                        id, org_id, scan_result_id, scanned_at, agent_id,
                        vuln_id, finding_kind, target, package_name,
                        installed_version, fixed_version, severity, title, drift_state
                    ) ",
                );
                qb.push_values(chunk, |mut b, item| {
                    b.push_bind(Uuid::new_v4())
                        .push_bind(scan.org_id)
                        .push_bind(scan.scan_result_id)
                        .push_bind(scan.scanned_at)
                        .push_bind(scan.agent_id)
                        .push_bind(&item.vuln_id)
                        .push_bind(&item.finding_kind)
                        .push_bind(&item.target)
                        .push_bind(&item.package_name)
                        .push_bind(&item.installed_version)
                        .push_bind(&item.fixed_version)
                        .push_bind(&item.severity)
                        .push_bind(&item.title)
                        .push_bind(&item.drift_state);
                });
                qb.build().execute(&mut **tx).await?;
            }

            sqlx::query!(
                r#"
                UPDATE scan_jobs
                SET status = 'completed', error_message = NULL, completed_at = $3
                WHERE org_id = $1 AND id = $2
                "#,
                scan.org_id,
                scan.scan_job_id,
                scan.scanned_at,
            )
            .execute(&mut **tx)
            .await?;

            if scan.engine == "openscap" {
                sqlx::query!(
                    r#"
                    UPDATE agents
                    SET compliance_score = COALESCE($3, compliance_score), updated_at = now()
                    WHERE org_id = $1 AND id = $2
                    "#,
                    scan.org_id,
                    scan.agent_id,
                    scan.score,
                )
                .execute(&mut **tx)
                .await?;
            } else if scan.engine == "trivy" {
                sqlx::query!(
                    r#"
                    UPDATE agents
                    SET vuln_critical_count = $3, vuln_high_count = $4, updated_at = now()
                    WHERE org_id = $1 AND id = $2
                    "#,
                    scan.org_id,
                    scan.agent_id,
                    scan.critical_count,
                    scan.high_count,
                )
                .execute(&mut **tx)
                .await?;
            }

            let meta = Json(ScanCompletedAuditMeta {
                scan_job_id: scan.scan_job_id,
                scan_result_id: scan.scan_result_id,
                engine: &scan.engine,
                score: scan.score,
                drift_new_failures: scan.drift_new_failures,
                drift_resolved: scan.drift_resolved,
            });
            sqlx::query!(
                r#"
                INSERT INTO audit_logs (
                    org_id, actor_type, actor_id, action,
                    resource_type, resource_id, outcome, ip_address, metadata
                )
                VALUES ($1, $2, $3, 'scan.completed', 'scan_job', $4, 'success', NULL, $5)
                "#,
                scan.org_id,
                ActorType::System.as_str(),
                Some(scan.agent_id),
                scan.scan_job_id.to_string(),
                meta as Json<ScanCompletedAuditMeta<'_>>,
            )
            .execute(&mut **tx)
            .await?;

            Ok(())
        })
    })
    .await
}

#[derive(Debug, Clone)]
pub struct CreatedScanJob {
    pub id: Uuid,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub policy_id: Uuid,
    pub engine: String,
    pub target_type: String,
    pub profile_id: String,
    pub content_ref: String,
    pub content_sha256: Option<String>,
    pub status: String,
    pub triggered_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ScanJobListRow {
    pub id: Uuid,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub policy_id: Uuid,
    pub engine: String,
    pub status: String,
    pub triggered_by: Option<Uuid>,
    pub error_message: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ScanResultSummaryRow {
    pub id: Uuid,
    pub scanned_at: DateTime<Utc>,
    pub scan_job_id: Uuid,
    pub agent_id: Uuid,
    pub policy_id: Uuid,
    pub engine: String,
    pub score: Option<f32>,
    pub previous_score: Option<f32>,
    pub score_delta: Option<f32>,
    pub passed_count: i32,
    pub failed_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub drift_new_failures: i32,
    pub drift_resolved: i32,
    pub payload_sha256: String,
    pub summary: JsonValue,
}

#[derive(Debug, Clone)]
pub struct ScanDetailRow {
    pub job: ScanJobListRow,
    pub result: Option<ScanResultSummaryRow>,
}

#[derive(Debug, Clone)]
pub struct ComplianceHistoryPoint {
    pub scan_result_id: Uuid,
    pub scanned_at: DateTime<Utc>,
    pub agent_id: Uuid,
    pub policy_id: Uuid,
    pub score: Option<f32>,
    pub score_delta: Option<f32>,
    pub passed_count: i32,
    pub failed_count: i32,
    pub drift_new_failures: i32,
    pub drift_resolved: i32,
}

#[derive(Debug, Clone)]
pub struct ComplianceFindingRow {
    pub id: Uuid,
    pub scan_result_id: Uuid,
    pub scanned_at: DateTime<Utc>,
    pub agent_id: Uuid,
    pub policy_id: Uuid,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub result: String,
    pub drift_state: String,
    pub remediation_available: bool,
    pub fixer_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VulnerabilityFindingRow {
    pub id: Uuid,
    pub scan_result_id: Uuid,
    pub scanned_at: DateTime<Utc>,
    pub agent_id: Uuid,
    pub vuln_id: String,
    pub finding_kind: String,
    pub target: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub severity: String,
    pub title: String,
    pub drift_state: String,
}

pub async fn create_scan_job(
    pool: &PgPool,
    ctx: &TenantContext,
    agent_id: Uuid,
    policy_id: Uuid,
) -> Result<CreatedScanJob> {
    let org_id = ctx.org_id;
    let actor_id = ctx.actor_id;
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
                    "cannot schedule scan for revoked agent".to_string(),
                ));
            }

            let policy = sqlx::query!(
                r#"
                SELECT id, engine, target_type, profile_id, content_ref, content_sha256, host_group_ids, is_enabled
                FROM policies
                WHERE org_id = $1 AND id = $2
                LIMIT 1
                "#,
                org_id,
                policy_id,
            )
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| DatabaseError::NotFound(format!("policy {policy_id} not found")))?;

            if !policy.is_enabled {
                return Err(DatabaseError::Forbidden(
                    "cannot schedule scan for disabled policy".to_string(),
                ));
            }

            if !policy.host_group_ids.is_empty()
                && !agent
                    .host_group_id
                    .is_some_and(|hg| policy.host_group_ids.contains(&hg))
            {
                return Err(DatabaseError::Validation(
                    "agent host group is not targeted by the selected policy".to_string(),
                ));
            }

            let row = sqlx::query!(
                r#"
                INSERT INTO scan_jobs (org_id, agent_id, policy_id, engine, status, triggered_by)
                VALUES ($1, $2, $3, $4, 'queued', $5)
                RETURNING id, org_id, agent_id, policy_id, engine, status, triggered_by, created_at
                "#,
                org_id,
                agent_id,
                policy_id,
                policy.engine,
                actor_id,
            )
            .fetch_one(&mut **tx)
            .await?;

            insert_audit_log_tx(
                tx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id,
                    action: "scan.triggered",
                    resource_type: "scan_job",
                    resource_id: &row.id.to_string(),
                    outcome: "success",
                    ip_address: None,
                    metadata: json_obj([
                        ("agent_id", JsonValue::from(agent_id.to_string())),
                        ("policy_id", JsonValue::from(policy_id.to_string())),
                        ("engine", JsonValue::from(row.engine.as_str())),
                    ]),
                },
            )
            .await?;

            Ok(CreatedScanJob {
                id: row.id,
                org_id: row.org_id,
                agent_id: row.agent_id,
                host_group_id: agent.host_group_id,
                policy_id: row.policy_id,
                engine: row.engine,
                target_type: policy.target_type,
                profile_id: policy.profile_id,
                content_ref: policy.content_ref,
                content_sha256: policy.content_sha256,
                status: row.status,
                triggered_by: row.triggered_by,
                created_at: row.created_at,
            })
        })
    })
    .await
}

pub async fn list_scan_jobs(
    pool: &PgPool,
    ctx: &TenantContext,
    agent_id_filter: Option<Uuid>,
    status_filter: Option<&str>,
    engine_filter: Option<&str>,
    limit: i64,
    offset: i64,
) -> Result<(Vec<ScanJobListRow>, i64)> {
    let org_id = ctx.org_id;
    let status_filter = status_filter.map(ToString::to_string);
    let engine_filter = engine_filter.map(ToString::to_string);
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let total = sqlx::query_scalar!(
                r#"
                SELECT count(*) AS "count!"
                FROM scan_jobs sj
                JOIN agents a ON a.org_id = sj.org_id AND a.id = sj.agent_id
                WHERE sj.org_id = $1
                  AND ($2::uuid IS NULL OR sj.agent_id = $2)
                  AND ($3::text IS NULL OR sj.status = $3)
                  AND ($4::text IS NULL OR sj.engine = $4)
                  AND (NOT $5::bool OR a.host_group_id = ANY($6))
                "#,
                org_id,
                agent_id_filter,
                status_filter,
                engine_filter,
                has_group_scope,
                &allowed_groups,
            )
            .fetch_one(&mut **tx)
            .await?;

            let rows = sqlx::query!(
                r#"
                SELECT
                    sj.id, sj.org_id, sj.agent_id, sj.policy_id, sj.engine,
                    sj.status, sj.triggered_by, sj.error_message,
                    sj.started_at, sj.completed_at, sj.created_at
                FROM scan_jobs sj
                JOIN agents a ON a.org_id = sj.org_id AND a.id = sj.agent_id
                WHERE sj.org_id = $1
                  AND ($2::uuid IS NULL OR sj.agent_id = $2)
                  AND ($3::text IS NULL OR sj.status = $3)
                  AND ($4::text IS NULL OR sj.engine = $4)
                  AND (NOT $5::bool OR a.host_group_id = ANY($6))
                ORDER BY sj.created_at DESC
                LIMIT $7 OFFSET $8
                "#,
                org_id,
                agent_id_filter,
                status_filter,
                engine_filter,
                has_group_scope,
                &allowed_groups,
                limit,
                offset,
            )
            .fetch_all(&mut **tx)
            .await?;

            let items = rows
                .into_iter()
                .map(|r| ScanJobListRow {
                    id: r.id,
                    org_id: r.org_id,
                    agent_id: r.agent_id,
                    policy_id: r.policy_id,
                    engine: r.engine,
                    status: r.status,
                    triggered_by: r.triggered_by,
                    error_message: r.error_message,
                    started_at: r.started_at,
                    completed_at: r.completed_at,
                    created_at: r.created_at,
                })
                .collect();

            Ok((items, total))
        })
    })
    .await
}

pub async fn get_scan_detail(
    pool: &PgPool,
    ctx: &TenantContext,
    scan_job_id: Uuid,
) -> Result<Option<ScanDetailRow>> {
    let org_id = ctx.org_id;
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let row = sqlx::query!(
                r#"
                SELECT
                    sj.id, sj.org_id, sj.agent_id, sj.policy_id, sj.engine,
                    sj.status, sj.triggered_by, sj.error_message,
                    sj.started_at, sj.completed_at, sj.created_at,
                    a.host_group_id
                FROM scan_jobs sj
                JOIN agents a ON a.org_id = sj.org_id AND a.id = sj.agent_id
                WHERE sj.org_id = $1 AND sj.id = $2
                LIMIT 1
                "#,
                org_id,
                scan_job_id,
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
                    "scan job agent is outside allowed host group scope".to_string(),
                ));
            }

            let result_row = sqlx::query!(
                r#"
                SELECT
                    id, scanned_at, scan_job_id, agent_id, policy_id, engine,
                    score, previous_score, score_delta, passed_count, failed_count,
                    critical_count, high_count, medium_count, low_count,
                    drift_new_failures, drift_resolved, payload_sha256, summary
                FROM scan_results
                WHERE org_id = $1 AND scan_job_id = $2
                ORDER BY scanned_at DESC
                LIMIT 1
                "#,
                org_id,
                scan_job_id,
            )
            .fetch_optional(&mut **tx)
            .await?;

            Ok(Some(ScanDetailRow {
                job: ScanJobListRow {
                    id: r.id,
                    org_id: r.org_id,
                    agent_id: r.agent_id,
                    policy_id: r.policy_id,
                    engine: r.engine,
                    status: r.status,
                    triggered_by: r.triggered_by,
                    error_message: r.error_message,
                    started_at: r.started_at,
                    completed_at: r.completed_at,
                    created_at: r.created_at,
                },
                result: result_row.map(|res| ScanResultSummaryRow {
                    id: res.id,
                    scanned_at: res.scanned_at,
                    scan_job_id: res.scan_job_id,
                    agent_id: res.agent_id,
                    policy_id: res.policy_id,
                    engine: res.engine,
                    score: res.score,
                    previous_score: res.previous_score,
                    score_delta: res.score_delta,
                    passed_count: res.passed_count,
                    failed_count: res.failed_count,
                    critical_count: res.critical_count,
                    high_count: res.high_count,
                    medium_count: res.medium_count,
                    low_count: res.low_count,
                    drift_new_failures: res.drift_new_failures,
                    drift_resolved: res.drift_resolved,
                    payload_sha256: res.payload_sha256,
                    summary: res.summary,
                }),
            }))
        })
    })
    .await
}

pub async fn list_compliance_history(
    pool: &PgPool,
    ctx: &TenantContext,
    agent_id_filter: Option<Uuid>,
    policy_id_filter: Option<Uuid>,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    limit: i64,
) -> Result<Vec<ComplianceHistoryPoint>> {
    let org_id = ctx.org_id;
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let rows = sqlx::query!(
                r#"
                SELECT
                    sr.id, sr.scanned_at, sr.agent_id, sr.policy_id,
                    sr.score, sr.score_delta, sr.passed_count, sr.failed_count,
                    sr.drift_new_failures, sr.drift_resolved
                FROM scan_results sr
                JOIN agents a ON a.org_id = sr.org_id AND a.id = sr.agent_id
                WHERE sr.org_id = $1
                  AND sr.engine = 'openscap'
                  AND ($2::uuid IS NULL OR sr.agent_id = $2)
                  AND ($3::uuid IS NULL OR sr.policy_id = $3)
                  AND ($4::timestamptz IS NULL OR sr.scanned_at >= $4)
                  AND ($5::timestamptz IS NULL OR sr.scanned_at <= $5)
                  AND (NOT $6::bool OR a.host_group_id = ANY($7))
                ORDER BY sr.scanned_at DESC
                LIMIT $8
                "#,
                org_id,
                agent_id_filter,
                policy_id_filter,
                from,
                to,
                has_group_scope,
                &allowed_groups,
                limit,
            )
            .fetch_all(&mut **tx)
            .await?;

            Ok(rows
                .into_iter()
                .map(|r| ComplianceHistoryPoint {
                    scan_result_id: r.id,
                    scanned_at: r.scanned_at,
                    agent_id: r.agent_id,
                    policy_id: r.policy_id,
                    score: r.score,
                    score_delta: r.score_delta,
                    passed_count: r.passed_count,
                    failed_count: r.failed_count,
                    drift_new_failures: r.drift_new_failures,
                    drift_resolved: r.drift_resolved,
                })
                .collect())
        })
    })
    .await
}

#[derive(Debug, Clone, Default)]
pub struct ComplianceFindingsFilter<'a> {
    pub agent_id: Option<Uuid>,
    pub scan_result_id: Option<Uuid>,
    pub result: Option<&'a str>,
    pub severity: Option<&'a str>,
    pub drift_state: Option<&'a str>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Default)]
pub struct VulnerabilityFindingsFilter<'a> {
    pub agent_id: Option<Uuid>,
    pub scan_result_id: Option<Uuid>,
    pub severity: Option<&'a str>,
    pub finding_kind: Option<&'a str>,
    pub drift_state: Option<&'a str>,
    pub limit: i64,
    pub offset: i64,
}

pub async fn list_compliance_findings(
    pool: &PgPool,
    ctx: &TenantContext,
    filter: &ComplianceFindingsFilter<'_>,
) -> Result<(Vec<ComplianceFindingRow>, i64)> {
    let org_id = ctx.org_id;
    let agent_id_filter = filter.agent_id;
    let scan_result_id_filter = filter.scan_result_id;
    let result_filter = filter.result.map(ToString::to_string);
    let severity_filter = filter.severity.map(ToString::to_string);
    let drift_filter = filter.drift_state.map(ToString::to_string);
    let limit = filter.limit;
    let offset = filter.offset;
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let total = sqlx::query_scalar!(
                r#"
                SELECT count(*) AS "count!"
                FROM compliance_findings cf
                JOIN agents a ON a.org_id = cf.org_id AND a.id = cf.agent_id
                WHERE cf.org_id = $1
                  AND ($2::uuid IS NULL OR cf.agent_id = $2)
                  AND ($3::uuid IS NULL OR cf.scan_result_id = $3)
                  AND ($4::text IS NULL OR cf.result = $4)
                  AND ($5::text IS NULL OR cf.severity = $5)
                  AND ($6::text IS NULL OR cf.drift_state = $6)
                  AND (NOT $7::bool OR a.host_group_id = ANY($8))
                "#,
                org_id,
                agent_id_filter,
                scan_result_id_filter,
                result_filter,
                severity_filter,
                drift_filter,
                has_group_scope,
                &allowed_groups,
            )
            .fetch_one(&mut **tx)
            .await?;

            let rows = sqlx::query!(
                r#"
                SELECT
                    cf.id, cf.scan_result_id, cf.scanned_at, cf.agent_id, cf.policy_id,
                    cf.rule_id, cf.title, cf.severity, cf.result, cf.drift_state,
                    cf.remediation_available, cf.fixer_id
                FROM compliance_findings cf
                JOIN agents a ON a.org_id = cf.org_id AND a.id = cf.agent_id
                WHERE cf.org_id = $1
                  AND ($2::uuid IS NULL OR cf.agent_id = $2)
                  AND ($3::uuid IS NULL OR cf.scan_result_id = $3)
                  AND ($4::text IS NULL OR cf.result = $4)
                  AND ($5::text IS NULL OR cf.severity = $5)
                  AND ($6::text IS NULL OR cf.drift_state = $6)
                  AND (NOT $7::bool OR a.host_group_id = ANY($8))
                ORDER BY cf.scanned_at DESC, cf.rule_id ASC
                LIMIT $9 OFFSET $10
                "#,
                org_id,
                agent_id_filter,
                scan_result_id_filter,
                result_filter,
                severity_filter,
                drift_filter,
                has_group_scope,
                &allowed_groups,
                limit,
                offset,
            )
            .fetch_all(&mut **tx)
            .await?;

            let items = rows
                .into_iter()
                .map(|r| ComplianceFindingRow {
                    id: r.id,
                    scan_result_id: r.scan_result_id,
                    scanned_at: r.scanned_at,
                    agent_id: r.agent_id,
                    policy_id: r.policy_id,
                    rule_id: r.rule_id,
                    title: r.title,
                    severity: r.severity,
                    result: r.result,
                    drift_state: r.drift_state,
                    remediation_available: r.remediation_available,
                    fixer_id: r.fixer_id,
                })
                .collect();

            Ok((items, total))
        })
    })
    .await
}

pub async fn list_vulnerability_findings(
    pool: &PgPool,
    ctx: &TenantContext,
    filter: &VulnerabilityFindingsFilter<'_>,
) -> Result<(Vec<VulnerabilityFindingRow>, i64)> {
    let org_id = ctx.org_id;
    let agent_id_filter = filter.agent_id;
    let scan_result_id_filter = filter.scan_result_id;
    let severity_filter = filter.severity.map(ToString::to_string);
    let kind_filter = filter.finding_kind.map(ToString::to_string);
    let drift_filter = filter.drift_state.map(ToString::to_string);
    let limit = filter.limit;
    let offset = filter.offset;
    let has_group_scope = !ctx.allowed_host_group_ids.is_empty();
    let allowed_groups = ctx.allowed_host_group_ids.clone();

    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            let total = sqlx::query_scalar!(
                r#"
                SELECT count(*) AS "count!"
                FROM vulnerability_findings vf
                JOIN agents a ON a.org_id = vf.org_id AND a.id = vf.agent_id
                WHERE vf.org_id = $1
                  AND ($2::uuid IS NULL OR vf.agent_id = $2)
                  AND ($3::uuid IS NULL OR vf.scan_result_id = $3)
                  AND ($4::text IS NULL OR vf.severity = $4)
                  AND ($5::text IS NULL OR vf.finding_kind = $5)
                  AND ($6::text IS NULL OR vf.drift_state = $6)
                  AND (NOT $7::bool OR a.host_group_id = ANY($8))
                "#,
                org_id,
                agent_id_filter,
                scan_result_id_filter,
                severity_filter,
                kind_filter,
                drift_filter,
                has_group_scope,
                &allowed_groups,
            )
            .fetch_one(&mut **tx)
            .await?;

            let rows = sqlx::query!(
                r#"
                SELECT
                    vf.id, vf.scan_result_id, vf.scanned_at, vf.agent_id,
                    vf.vuln_id, vf.finding_kind, vf.target, vf.package_name,
                    vf.installed_version, vf.fixed_version, vf.severity, vf.title,
                    vf.drift_state
                FROM vulnerability_findings vf
                JOIN agents a ON a.org_id = vf.org_id AND a.id = vf.agent_id
                WHERE vf.org_id = $1
                  AND ($2::uuid IS NULL OR vf.agent_id = $2)
                  AND ($3::uuid IS NULL OR vf.scan_result_id = $3)
                  AND ($4::text IS NULL OR vf.severity = $4)
                  AND ($5::text IS NULL OR vf.finding_kind = $5)
                  AND ($6::text IS NULL OR vf.drift_state = $6)
                  AND (NOT $7::bool OR a.host_group_id = ANY($8))
                ORDER BY vf.scanned_at DESC, vf.vuln_id ASC
                LIMIT $9 OFFSET $10
                "#,
                org_id,
                agent_id_filter,
                scan_result_id_filter,
                severity_filter,
                kind_filter,
                drift_filter,
                has_group_scope,
                &allowed_groups,
                limit,
                offset,
            )
            .fetch_all(&mut **tx)
            .await?;

            let items = rows
                .into_iter()
                .map(|r| VulnerabilityFindingRow {
                    id: r.id,
                    scan_result_id: r.scan_result_id,
                    scanned_at: r.scanned_at,
                    agent_id: r.agent_id,
                    vuln_id: r.vuln_id,
                    finding_kind: r.finding_kind,
                    target: r.target,
                    package_name: r.package_name,
                    installed_version: r.installed_version,
                    fixed_version: r.fixed_version,
                    severity: r.severity,
                    title: r.title,
                    drift_state: r.drift_state,
                })
                .collect();

            Ok((items, total))
        })
    })
    .await
}
