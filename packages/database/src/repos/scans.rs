use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::types::{Json, JsonValue};
use sqlx::{PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use crate::error::Result;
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
