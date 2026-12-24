use aegis_database::repos::scans::{
    get_scan_job, lookup_latest_prior_scan, mark_scan_job_failed, mark_scan_job_ingesting,
    persist_completed_scan, CompletedScanInsert, NewComplianceFinding, NewVulnerabilityFinding,
};
use aegis_database::{PgPool, TenantContext};
use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use crate::error::BackendError;
use crate::worker::chunk_assembler::AssembledScan;
use crate::worker::parsers::openscap::parse_openscap_arf_async;
use crate::worker::parsers::trivy::parse_trivy_report_async;
use crate::worker::ScanIngestHandler;

pub struct DbScanIngestHandler {
    pool: PgPool,
}

impl DbScanIngestHandler {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl ScanIngestHandler for DbScanIngestHandler {
    async fn on_scan_assembled(&self, scan: AssembledScan) -> Result<(), BackendError> {
        let ctx = TenantContext::for_agent(scan.org_id, scan.agent_id);
        let Some(job) = get_scan_job(&self.pool, &ctx, scan.scan_job_id).await? else {
            tracing::warn!(
                org_id = %scan.org_id,
                scan_job_id = %scan.scan_job_id,
                "ignoring assembled scan for unknown scan_job_id"
            );
            return Ok(());
        };

        mark_scan_job_ingesting(&self.pool, &ctx, scan.scan_job_id).await?;

        let scanned_at = Utc::now();
        let scan_result_id = Uuid::new_v4();
        let prior =
            lookup_latest_prior_scan(&self.pool, &ctx, scan.agent_id, job.policy_id, &scan.engine)
                .await?;

        let completed = match scan.engine.as_str() {
            "openscap" => {
                let parsed = match parse_openscap_arf_async(scan.payload).await {
                    Ok(p) => p,
                    Err(err) => {
                        let _ = mark_scan_job_failed(
                            &self.pool,
                            &ctx,
                            scan.scan_job_id,
                            &err.to_string(),
                        )
                        .await;
                        return Ok(());
                    }
                };
                let previous_score = prior.as_ref().and_then(|p| p.score);
                let score_delta = previous_score.map(|prev| parsed.score - prev);
                let compliance_findings = parsed
                    .findings
                    .into_iter()
                    .map(|f| NewComplianceFinding {
                        rule_id: f.rule_id,
                        title: f.title,
                        severity: f.severity,
                        result: f.result,
                        drift_state: "new".to_string(),
                        remediation_available: f.remediation_available,
                        fixer_id: f.fixer_id,
                    })
                    .collect();

                CompletedScanInsert {
                    scan_result_id,
                    scanned_at,
                    org_id: scan.org_id,
                    agent_id: scan.agent_id,
                    scan_job_id: scan.scan_job_id,
                    policy_id: job.policy_id,
                    engine: scan.engine,
                    score: Some(parsed.score),
                    previous_score,
                    score_delta,
                    passed_count: parsed.passed_count,
                    failed_count: parsed.failed_count,
                    critical_count: parsed.critical_count,
                    high_count: parsed.high_count,
                    medium_count: parsed.medium_count,
                    low_count: parsed.low_count,
                    drift_new_failures: 0,
                    drift_resolved: 0,
                    payload_sha256: scan.sha256_hex,
                    summary: serde_json::json!({ "engine": "openscap" }),
                    compliance_findings,
                    vulnerability_findings: Vec::new(),
                }
            }
            "trivy" => {
                let parsed = match parse_trivy_report_async(scan.payload).await {
                    Ok(p) => p,
                    Err(err) => {
                        let _ = mark_scan_job_failed(
                            &self.pool,
                            &ctx,
                            scan.scan_job_id,
                            &err.to_string(),
                        )
                        .await;
                        return Ok(());
                    }
                };
                let vuln_findings = parsed
                    .findings
                    .into_iter()
                    .map(|f| NewVulnerabilityFinding {
                        vuln_id: f.vuln_id,
                        finding_kind: f.finding_kind,
                        target: f.target,
                        package_name: f.package_name,
                        installed_version: f.installed_version,
                        fixed_version: f.fixed_version,
                        severity: f.severity,
                        title: f.title,
                        drift_state: "new".to_string(),
                    })
                    .collect();

                CompletedScanInsert {
                    scan_result_id,
                    scanned_at,
                    org_id: scan.org_id,
                    agent_id: scan.agent_id,
                    scan_job_id: scan.scan_job_id,
                    policy_id: job.policy_id,
                    engine: scan.engine,
                    score: None,
                    previous_score: None,
                    score_delta: None,
                    passed_count: 0,
                    failed_count: 0,
                    critical_count: parsed.critical_count,
                    high_count: parsed.high_count,
                    medium_count: parsed.medium_count,
                    low_count: parsed.low_count,
                    drift_new_failures: 0,
                    drift_resolved: 0,
                    payload_sha256: scan.sha256_hex,
                    summary: serde_json::json!({ "engine": "trivy" }),
                    compliance_findings: Vec::new(),
                    vulnerability_findings: vuln_findings,
                }
            }
            other => {
                let msg = format!("unsupported scan engine '{other}'");
                let _ = mark_scan_job_failed(&self.pool, &ctx, scan.scan_job_id, &msg).await;
                return Ok(());
            }
        };

        persist_completed_scan(&self.pool, &ctx, &completed).await?;
        Ok(())
    }

    async fn on_scan_failed(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
        scan_job_id: Uuid,
        _engine: &str,
        reason: &str,
    ) -> Result<(), BackendError> {
        let ctx = TenantContext::for_agent(org_id, agent_id);
        mark_scan_job_failed(&self.pool, &ctx, scan_job_id, reason).await?;
        Ok(())
    }
}
