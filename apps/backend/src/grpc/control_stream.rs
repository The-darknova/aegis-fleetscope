use std::pin::Pin;

use aegis_database::repos::fleet::{insert_audit_log, NewAuditLog};
use aegis_database::{ActorType, TenantContext};
use aegis_proto::aegis::v1::{agent_message, AgentMessage, ServerMessage};
use chrono::Utc;
use futures::Stream;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;

use crate::grpc::{extract_verified_agent, AgentGrpcService};
use crate::nats::{AgentEventPayload, RemediationResultEnvelope, ScanChunkEnvelope};

pub async fn handle_control_stream(
    svc: &AgentGrpcService,
    request: Request<Streaming<AgentMessage>>,
) -> Result<
    Response<Pin<Box<dyn Stream<Item = Result<ServerMessage, Status>> + Send + 'static>>>,
    Status,
> {
    let peer = extract_verified_agent(&request)?;
    let mut inbound = request.into_inner();
    let (connection_id, rx) = svc.streams.register(peer.org_id, peer.agent_id).await;

    let pool = svc.pool.clone();
    let streams = svc.streams.clone();
    let publisher = svc.nats_publisher.clone();
    let peer_agent_str = peer.agent_id.to_string();

    tokio::spawn(async move {
        while let Some(item) = inbound.next().await {
            match item {
                Ok(msg) => {
                    let Some(payload) = msg.payload else {
                        continue;
                    };

                    match payload {
                        agent_message::Payload::Heartbeat(hb) => {
                            if !hb.agent_id.is_empty() && hb.agent_id != peer_agent_str {
                                let ctx = TenantContext::for_agent(peer.org_id, peer.agent_id);
                                let _ = insert_audit_log(
                                    &pool,
                                    &ctx,
                                    &NewAuditLog {
                                        org_id: peer.org_id,
                                        actor_type: ActorType::Agent,
                                        actor_id: Some(peer.agent_id),
                                        action: "agent.identity_mismatch",
                                        resource_type: "agent",
                                        resource_id: &peer_agent_str,
                                        outcome: "denied",
                                        ip_address: None,
                                        metadata: serde_json::json!({
                                            "claimed_agent_id": hb.agent_id,
                                            "cert_agent_id": peer_agent_str,
                                        }),
                                    },
                                )
                                .await;
                                streams
                                    .disconnect_agent(
                                        peer.org_id,
                                        peer.agent_id,
                                        "heartbeat agent_id does not match client mTLS SPIFFE identity",
                                    )
                                    .await;
                                break;
                            }

                            let event = AgentEventPayload::Heartbeat {
                                org_id: peer.org_id,
                                agent_id: peer.agent_id,
                                uptime_secs: hb.uptime_secs,
                                ram_bytes: hb.ram_bytes,
                                cpu_pct: hb.cpu_pct,
                                active_jobs: hb.active_jobs,
                                occurred_at: Utc::now(),
                            };
                            if let Err(err) =
                                publisher.publish_agent_event(peer.org_id, &event).await
                            {
                                tracing::error!(
                                    org_id = %peer.org_id,
                                    agent_id = %peer.agent_id,
                                    error = %err,
                                    "failed to publish heartbeat to NATS"
                                );
                            }
                        }
                        agent_message::Payload::Inventory(inv) => {
                            let host = inv.host.unwrap_or_default();
                            let event = AgentEventPayload::Inventory {
                                org_id: peer.org_id,
                                agent_id: peer.agent_id,
                                hostname: host.hostname,
                                kind: host.kind,
                                os_name: host.os_name,
                                os_version: host.os_version,
                                kernel_version: host.kernel_version,
                                arch: host.arch,
                                agent_version: host.agent_version,
                                capabilities: host.capabilities,
                                packages_count: inv.packages_count,
                                containers_count: inv.containers_count,
                                k8s_summary_json: inv.k8s_summary_json,
                                occurred_at: Utc::now(),
                            };
                            if let Err(err) =
                                publisher.publish_agent_event(peer.org_id, &event).await
                            {
                                tracing::error!(
                                    org_id = %peer.org_id,
                                    agent_id = %peer.agent_id,
                                    error = %err,
                                    "failed to publish host inventory to NATS"
                                );
                            }
                        }
                        agent_message::Payload::ScanChunk(chunk) => {
                            if chunk.data.len() > crate::worker::chunk_assembler::MAX_CHUNK_BYTES {
                                tracing::warn!(
                                    org_id = %peer.org_id,
                                    agent_id = %peer.agent_id,
                                    bytes = chunk.data.len(),
                                    "rejecting scan chunk exceeding 64 KiB limit"
                                );
                                streams
                                    .disconnect_agent_with_status(
                                        peer.org_id,
                                        peer.agent_id,
                                        Status::invalid_argument("scan chunk exceeds 64 KiB limit"),
                                    )
                                    .await;
                                break;
                            }

                            let Ok(scan_job_id) = Uuid::parse_str(&chunk.scan_job_id) else {
                                tracing::warn!(
                                    org_id = %peer.org_id,
                                    agent_id = %peer.agent_id,
                                    scan_job_id = %chunk.scan_job_id,
                                    "dropping scan chunk with invalid scan_job_id UUID"
                                );
                                continue;
                            };

                            let envelope = ScanChunkEnvelope {
                                org_id: peer.org_id,
                                agent_id: peer.agent_id,
                                scan_job_id,
                                engine: chunk.engine,
                                seq: chunk.seq,
                                data_b64: ScanChunkEnvelope::encode_bytes(&chunk.data),
                                is_final: chunk.is_final,
                                sha256_total: chunk.sha256_total,
                                error: chunk.error,
                                received_at: Utc::now(),
                            };
                            if let Err(err) = publisher.publish_scan_chunk(&envelope).await {
                                tracing::error!(
                                    org_id = %peer.org_id,
                                    agent_id = %peer.agent_id,
                                    scan_job_id = %scan_job_id,
                                    error = %err,
                                    "failed to publish ScanResultChunk to NATS AEGIS_SCANS"
                                );
                                streams
                                    .disconnect_agent(
                                        peer.org_id,
                                        peer.agent_id,
                                        "scan ingestion queue unavailable",
                                    )
                                    .await;
                                break;
                            }
                        }
                        agent_message::Payload::RemediationResult(res) => {
                            let Ok(remediation_request_id) =
                                Uuid::parse_str(&res.remediation_request_id)
                            else {
                                tracing::warn!(
                                    org_id = %peer.org_id,
                                    agent_id = %peer.agent_id,
                                    request_id = %res.remediation_request_id,
                                    "dropping remediation result with invalid request UUID"
                                );
                                continue;
                            };

                            let envelope = RemediationResultEnvelope {
                                org_id: peer.org_id,
                                agent_id: peer.agent_id,
                                remediation_request_id,
                                nonce: res.nonce,
                                dry_run: res.dry_run,
                                exit_code: res.exit_code,
                                changed: res.changed,
                                output_summary: res.output_summary,
                                output_sha256: res.output_sha256,
                                started_at: res.started_at,
                                completed_at: res.completed_at,
                                received_at: Utc::now(),
                            };
                            if let Err(err) = publisher.publish_remediation_result(&envelope).await
                            {
                                tracing::error!(
                                    org_id = %peer.org_id,
                                    agent_id = %peer.agent_id,
                                    remediation_request_id = %remediation_request_id,
                                    error = %err,
                                    "failed to publish RemediationResult to NATS AEGIS_REMEDIATIONS"
                                );
                                streams
                                    .disconnect_agent(
                                        peer.org_id,
                                        peer.agent_id,
                                        "remediation ingestion queue unavailable",
                                    )
                                    .await;
                                break;
                            }
                        }
                        agent_message::Payload::Ack(ack) => {
                            tracing::debug!(
                                org_id = %peer.org_id,
                                agent_id = %peer.agent_id,
                                command_id = %ack.command_id,
                                accepted = ack.accepted,
                                "received CommandAck from agent"
                            );
                        }
                    }
                }
                Err(status) => {
                    tracing::debug!(
                        org_id = %peer.org_id,
                        agent_id = %peer.agent_id,
                        error = %status,
                        "ControlStream inbound closed with error"
                    );
                    break;
                }
            }
        }
        streams
            .unregister_if_match(peer.org_id, peer.agent_id, connection_id)
            .await;
    });

    Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
}
