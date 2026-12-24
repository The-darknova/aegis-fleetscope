use aegis_database::repos::fleet::{insert_audit_log, NewAuditLog};
use aegis_database::repos::scans::{
    get_scan_job, lookup_latest_prior_scan, mark_scan_job_failed, mark_scan_job_ingesting,
    persist_completed_scan, CompletedScanInsert,
};
use aegis_database::{ActorType, PgPool, TenantContext};
use async_trait::async_trait;
use chrono::Utc;
use uuid::Uuid;

use crate::error::BackendError;
use crate::nats::{NatsPublisher, ScanEventPayload};
use crate::worker::chunk_assembler::AssembledScan;
use crate::worker::drift::{compute_compliance_drift, compute_vulnerability_drift};
use crate::worker::parsers::openscap::parse_openscap_arf_async;
use crate::worker::parsers::trivy::parse_trivy_report_async;
use crate::worker::ScanIngestHandler;

pub struct DbScanIngestHandler {
    pool: PgPool,
    publisher: Option<NatsPublisher>,
}

impl DbScanIngestHandler {
    pub fn new(pool: PgPool, publisher: Option<NatsPublisher>) -> Self {
        Self { pool, publisher }
    }

    async fn emit_scan_event(
        &self,
        event_type: &str,
        org_id: Uuid,
        agent_id: Uuid,
        host_group_id: Option<Uuid>,
        scan_job_id: Uuid,
        status: &str,
    ) {
        let Some(ref publisher) = self.publisher else {
            return;
        };
        let ev = ScanEventPayload {
            event_id: Uuid::new_v4(),
            event_type: event_type.to_string(),
            org_id,
            agent_id,
            host_group_id,
            resource_id: scan_job_id,
            status: status.to_string(),
            occurred_at: Utc::now(),
        };
        if let Err(err) = publisher.publish_scan_event(org_id, &ev).await {
            tracing::warn!(%org_id, %scan_job_id, error = %err, "failed to emit scan event to AEGIS_EVENTS");
        }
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

        if job.agent_id != scan.agent_id || job.engine != scan.engine {
            tracing::warn!(
                org_id = %scan.org_id,
                scan_job_id = %scan.scan_job_id,
                job_agent_id = %job.agent_id,
                scan_agent_id = %scan.agent_id,
                job_engine = %job.engine,
                scan_engine = %scan.engine,
                "rejecting assembled scan with mismatched agent_id or engine"
            );
            let _ = insert_audit_log(
                &self.pool,
                &ctx,
                &NewAuditLog {
                    org_id: scan.org_id,
                    actor_type: ActorType::Agent,
                    actor_id: Some(scan.agent_id),
                    action: "agent.scan_job_mismatch",
                    resource_type: "scan_job",
                    resource_id: &scan.scan_job_id.to_string(),
                    outcome: "denied",
                    ip_address: None,
                    metadata: serde_json::json!({
                        "job_agent_id": job.agent_id,
                        "scan_agent_id": scan.agent_id,
                        "job_engine": job.engine,
                        "scan_engine": scan.engine,
                    }),
                },
            )
            .await;
            return Ok(());
        }

        mark_scan_job_ingesting(&self.pool, &ctx, scan.scan_job_id).await?;
        self.emit_scan_event(
            "scan.status_changed",
            scan.org_id,
            scan.agent_id,
            job.host_group_id,
            scan.scan_job_id,
            "ingesting",
        )
        .await;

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
                        self.emit_scan_event(
                            "scan.status_changed",
                            scan.org_id,
                            scan.agent_id,
                            job.host_group_id,
                            scan.scan_job_id,
                            "failed",
                        )
                        .await;
                        return Ok(());
                    }
                };
                let score = parsed.score;
                let passed_count = parsed.passed_count;
                let failed_count = parsed.failed_count;
                let critical_count = parsed.critical_count;
                let high_count = parsed.high_count;
                let medium_count = parsed.medium_count;
                let low_count = parsed.low_count;

                let drift = compute_compliance_drift(parsed, prior.as_ref());

                CompletedScanInsert {
                    scan_result_id,
                    scanned_at,
                    org_id: scan.org_id,
                    agent_id: scan.agent_id,
                    scan_job_id: scan.scan_job_id,
                    policy_id: job.policy_id,
                    engine: scan.engine,
                    score: Some(score),
                    previous_score: drift.previous_score,
                    score_delta: drift.score_delta,
                    passed_count,
                    failed_count,
                    critical_count,
                    high_count,
                    medium_count,
                    low_count,
                    drift_new_failures: drift.drift_new_failures,
                    drift_resolved: drift.drift_resolved,
                    payload_sha256: scan.sha256_hex,
                    summary: serde_json::json!({ "engine": "openscap" }),
                    compliance_findings: drift.findings,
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
                        self.emit_scan_event(
                            "scan.status_changed",
                            scan.org_id,
                            scan.agent_id,
                            job.host_group_id,
                            scan.scan_job_id,
                            "failed",
                        )
                        .await;
                        return Ok(());
                    }
                };
                let critical_count = parsed.critical_count;
                let high_count = parsed.high_count;
                let medium_count = parsed.medium_count;
                let low_count = parsed.low_count;

                let drift = compute_vulnerability_drift(parsed, prior.as_ref());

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
                    critical_count,
                    high_count,
                    medium_count,
                    low_count,
                    drift_new_failures: drift.drift_new_failures,
                    drift_resolved: drift.drift_resolved,
                    payload_sha256: scan.sha256_hex,
                    summary: serde_json::json!({ "engine": "trivy" }),
                    compliance_findings: Vec::new(),
                    vulnerability_findings: drift.findings,
                }
            }
            other => {
                let msg = format!("unsupported scan engine '{other}'");
                let _ = mark_scan_job_failed(&self.pool, &ctx, scan.scan_job_id, &msg).await;
                self.emit_scan_event(
                    "scan.status_changed",
                    scan.org_id,
                    scan.agent_id,
                    job.host_group_id,
                    scan.scan_job_id,
                    "failed",
                )
                .await;
                return Ok(());
            }
        };

        persist_completed_scan(&self.pool, &ctx, &completed).await?;

        self.emit_scan_event(
            "scan.status_changed",
            scan.org_id,
            scan.agent_id,
            job.host_group_id,
            scan.scan_job_id,
            "completed",
        )
        .await;
        self.emit_scan_event(
            "scan.completed",
            scan.org_id,
            scan.agent_id,
            job.host_group_id,
            scan.scan_job_id,
            "completed",
        )
        .await;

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
        let Some(job) = get_scan_job(&self.pool, &ctx, scan_job_id).await? else {
            tracing::warn!(
                %org_id,
                %scan_job_id,
                "ignoring scan failure for unknown scan_job_id"
            );
            return Ok(());
        };
        if job.agent_id != agent_id {
            tracing::warn!(
                %org_id,
                %scan_job_id,
                job_agent_id = %job.agent_id,
                %agent_id,
                "rejecting scan failure for mismatched agent_id"
            );
            let _ = insert_audit_log(
                &self.pool,
                &ctx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::Agent,
                    actor_id: Some(agent_id),
                    action: "agent.scan_job_mismatch",
                    resource_type: "scan_job",
                    resource_id: &scan_job_id.to_string(),
                    outcome: "denied",
                    ip_address: None,
                    metadata: serde_json::json!({
                        "job_agent_id": job.agent_id,
                        "scan_agent_id": agent_id,
                        "reason": reason,
                    }),
                },
            )
            .await;
            return Ok(());
        }

        mark_scan_job_failed(&self.pool, &ctx, scan_job_id, reason).await?;
        self.emit_scan_event(
            "scan.status_changed",
            org_id,
            agent_id,
            job.host_group_id,
            scan_job_id,
            "failed",
        )
        .await;
        Ok(())
    }
}
