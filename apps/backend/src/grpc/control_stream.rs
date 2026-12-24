use aegis_database::repos::fleet::{insert_audit_log, NewAuditLog};
use aegis_database::{ActorType, TenantContext};
use aegis_proto::aegis::v1::{agent_message, AgentMessage, ServerMessage};
use futures::Stream;
use std::pin::Pin;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::{Request, Response, Status, Streaming};

use crate::grpc::{extract_verified_agent, AgentGrpcService};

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
    let peer_agent_str = peer.agent_id.to_string();

    tokio::spawn(async move {
        while let Some(item) = inbound.next().await {
            match item {
                Ok(msg) => {
                    if let Some(agent_message::Payload::Heartbeat(hb)) = &msg.payload {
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
