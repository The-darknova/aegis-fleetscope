pub mod chunk_assembler;
pub mod drift;
pub mod heartbeat;
pub mod parsers;
pub mod remediation_ingestor;
pub mod scan_ingestor;

use std::sync::Arc;

use async_nats::jetstream;
use async_nats::jetstream::consumer::pull::Config as PullConfig;
use async_nats::jetstream::consumer::AckPolicy;
use async_nats::jetstream::AckKind;
use async_trait::async_trait;
use chrono::Duration;
use futures::StreamExt;
use tokio::sync::watch;

use crate::error::BackendError;
use crate::nats::subjects::{CONSUMER_SCANS_INGESTOR, STREAM_SCANS, SUBJECT_SCANS_PATTERN};
use crate::nats::ScanChunkEnvelope;
use chunk_assembler::{AssembledScan, AssemblerOutcome, ChunkAssembler};

#[async_trait]
pub trait ScanIngestHandler: Send + Sync {
    async fn on_scan_assembled(&self, scan: AssembledScan) -> Result<(), BackendError>;

    async fn on_scan_failed(
        &self,
        org_id: uuid::Uuid,
        agent_id: uuid::Uuid,
        scan_job_id: uuid::Uuid,
        engine: &str,
        reason: &str,
    ) -> Result<(), BackendError>;
}

/// Default Phase 2 handler recording verified assembled scan outcomes; Phase 4 extends this to TimescaleDB persistence + drift scoring.
#[derive(Default)]
pub struct LoggingScanHandler;

#[async_trait]
impl ScanIngestHandler for LoggingScanHandler {
    async fn on_scan_assembled(&self, scan: AssembledScan) -> Result<(), BackendError> {
        tracing::info!(
            org_id = %scan.org_id,
            agent_id = %scan.agent_id,
            scan_job_id = %scan.scan_job_id,
            engine = %scan.engine,
            bytes = scan.payload.len(),
            sha256 = %scan.sha256_hex,
            "verified assembled scan payload from AEGIS_SCANS"
        );
        Ok(())
    }

    async fn on_scan_failed(
        &self,
        org_id: uuid::Uuid,
        agent_id: uuid::Uuid,
        scan_job_id: uuid::Uuid,
        engine: &str,
        reason: &str,
    ) -> Result<(), BackendError> {
        tracing::warn!(
            %org_id,
            %agent_id,
            %scan_job_id,
            engine,
            reason,
            "scan chunk assembly failed"
        );
        Ok(())
    }
}

pub async fn run_scans_worker(
    js: jetstream::Context,
    handler: Arc<dyn ScanIngestHandler>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), BackendError> {
    let stream = js
        .get_stream(STREAM_SCANS)
        .await
        .map_err(|e| BackendError::Nats(format!("failed to open stream {STREAM_SCANS}: {e}")))?;

    let consumer = stream
        .get_or_create_consumer(
            CONSUMER_SCANS_INGESTOR,
            PullConfig {
                durable_name: Some(CONSUMER_SCANS_INGESTOR.to_string()),
                filter_subject: SUBJECT_SCANS_PATTERN.to_string(),
                ack_policy: AckPolicy::Explicit,
                ..Default::default()
            },
        )
        .await
        .map_err(|e| BackendError::Nats(format!("failed to create durable consumer: {e}")))?;

    let mut messages = consumer
        .messages()
        .await
        .map_err(|e| BackendError::Nats(format!("failed to stream JetStream messages: {e}")))?;

    let mut assembler = ChunkAssembler::default();
    let mut cleanup_interval = tokio::time::interval(std::time::Duration::from_secs(60));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("shutting down AEGIS_SCANS worker");
                    break;
                }
            }
            _ = cleanup_interval.tick() => {
                let evicted = assembler.evict_expired(Duration::minutes(15));
                if evicted > 0 {
                    tracing::warn!(evicted, "evicted stale incomplete scan chunk buffers");
                }
            }
            maybe_msg = messages.next() => {
                let Some(msg_res) = maybe_msg else {
                    break;
                };
                let msg = match msg_res {
                    Ok(m) => m,
                    Err(err) => {
                        tracing::error!(error = %err, "error receiving JetStream message");
                        continue;
                    }
                };

                let envelope = match serde_json::from_slice::<ScanChunkEnvelope>(&msg.payload) {
                    Ok(env) => env,
                    Err(err) => {
                        tracing::error!(error = %err, "terminating malformed ScanChunkEnvelope message");
                        let _ = msg.ack_with(AckKind::Term).await;
                        continue;
                    }
                };

                match assembler.push_chunk(&envelope) {
                    AssemblerOutcome::Pending => {
                        if let Err(err) = msg.ack().await {
                            tracing::error!(error = %err, "failed to ack pending scan chunk");
                        }
                    }
                    AssemblerOutcome::Completed(scan) => {
                        match handler.on_scan_assembled(scan).await {
                            Ok(()) => {
                                let _ = msg.ack().await;
                            }
                            Err(err) => {
                                tracing::error!(error = %err, "scan handler failed; naking final chunk");
                                let _ = msg.ack_with(AckKind::Nak(None)).await;
                            }
                        }
                    }
                    AssemblerOutcome::Failed {
                        org_id,
                        agent_id,
                        scan_job_id,
                        engine,
                        reason,
                    } => {
                        match handler
                            .on_scan_failed(org_id, agent_id, scan_job_id, &engine, &reason)
                            .await
                        {
                            Ok(()) => {
                                let _ = msg.ack().await;
                            }
                            Err(err) => {
                                tracing::error!(error = %err, "scan failure handler failed; naking");
                                let _ = msg.ack_with(AckKind::Nak(None)).await;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}
