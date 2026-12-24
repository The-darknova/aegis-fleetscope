use aegis_proto::aegis::v1::{server_message, CancelCommand, ScanCommand, ServerMessage};
use async_nats::jetstream;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::error::BackendError;
use crate::grpc::ActiveControlStreams;
use crate::nats::subjects::{agent_commands, SUBJECT_CONTROL_PATTERN};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ControlCommand {
    Scan {
        scan_job_id: Uuid,
        policy_id: Uuid,
        engine: String,
        target_type: String,
        profile_id: String,
        content_ref: String,
        content_sha256: Option<String>,
    },
    Cancel {
        command_id: Uuid,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlCommandEnvelope {
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub command: ControlCommand,
}

impl ControlCommandEnvelope {
    pub fn into_server_message(self) -> ServerMessage {
        let payload = match self.command {
            ControlCommand::Scan {
                scan_job_id,
                policy_id,
                engine,
                target_type,
                profile_id,
                content_ref,
                content_sha256,
            } => server_message::Payload::Scan(ScanCommand {
                scan_job_id: scan_job_id.to_string(),
                policy_id: policy_id.to_string(),
                engine,
                target_type,
                profile_id,
                content_ref,
                content_sha256: content_sha256.unwrap_or_default(),
            }),
            ControlCommand::Cancel { command_id } => {
                server_message::Payload::Cancel(CancelCommand {
                    command_id: command_id.to_string(),
                })
            }
        };
        ServerMessage {
            payload: Some(payload),
        }
    }
}

#[derive(Clone)]
pub struct NatsControlDispatcher {
    js: jetstream::Context,
}

impl NatsControlDispatcher {
    pub fn new(js: jetstream::Context) -> Self {
        Self { js }
    }

    pub async fn dispatch(&self, env: &ControlCommandEnvelope) -> Result<(), BackendError> {
        let subject = agent_commands(env.org_id, env.agent_id);
        let payload = serde_json::to_vec(env)
            .map_err(|e| BackendError::Internal(format!("serialize control command: {e}")))?;
        let ack = self
            .js
            .publish(subject, payload.into())
            .await
            .map_err(|e| BackendError::Nats(format!("NATS publish control command failed: {e}")))?;
        ack.await
            .map_err(|e| BackendError::Nats(format!("NATS ack control command failed: {e}")))?;
        Ok(())
    }
}

/// Subscribes to `aegis.org.*.agents.*.commands` and forwards control commands
/// onto any connected Tonic `ControlStream` held by this backend instance.
pub async fn spawn_control_dispatcher(
    nats_client: async_nats::Client,
    streams: ActiveControlStreams,
    mut shutdown: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, BackendError> {
    let mut sub = nats_client
        .subscribe(SUBJECT_CONTROL_PATTERN)
        .await
        .map_err(|e| {
            BackendError::Nats(format!(
                "failed to subscribe to control commands subject: {e}"
            ))
        })?;

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_msg = sub.next() => {
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    match serde_json::from_slice::<ControlCommandEnvelope>(&msg.payload) {
                        Ok(env) => {
                            let org_id = env.org_id;
                            let agent_id = env.agent_id;
                            let server_msg = env.into_server_message();
                            if let Err(err) = streams.send_to_agent(org_id, agent_id, server_msg).await {
                                tracing::debug!(
                                    org_id = %org_id,
                                    agent_id = %agent_id,
                                    error = %err,
                                    "agent not connected on this backend instance for control command"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "ignoring malformed control command envelope");
                        }
                    }
                }
            }
        }
    });

    Ok(handle)
}
