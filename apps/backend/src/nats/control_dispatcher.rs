use aegis_proto::aegis::v1::{
    server_message, CancelCommand, RemediationCommand, ScanCommand, ServerMessage,
};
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
    Remediation {
        remediation_request_id: Uuid,
        remediation_kind: String,
        target_ref: String,
        dry_run: bool,
        nonce: Uuid,
        expires_at_rfc3339: String,
        signing_key_id: String,
        canonical_payload: Vec<u8>,
        ed25519_signature: Vec<u8>,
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
        let org_id_str = self.org_id.to_string();
        let agent_id_str = self.agent_id.to_string();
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
            ControlCommand::Remediation {
                remediation_request_id,
                remediation_kind,
                target_ref,
                dry_run,
                nonce,
                expires_at_rfc3339,
                signing_key_id,
                canonical_payload,
                ed25519_signature,
            } => server_message::Payload::Remediation(RemediationCommand {
                remediation_request_id: remediation_request_id.to_string(),
                org_id: org_id_str,
                agent_id: agent_id_str,
                kind: remediation_kind,
                target_ref,
                dry_run,
                nonce: nonce.to_string(),
                expires_at_rfc3339,
                signing_key_id,
                canonical_payload,
                ed25519_signature,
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

#[cfg(test)]
mod tests {
    use testcontainers::core::{IntoContainerPort, WaitFor};
    use testcontainers::runners::AsyncRunner;
    use testcontainers::{GenericImage, ImageExt};

    use super::*;
    use crate::nats::provision_streams;

    #[test]
    fn remediation_envelope_roundtrips_json_and_converts_to_server_message() {
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let req_id = Uuid::new_v4();
        let nonce = Uuid::new_v4();
        let canonical = b"aegis.remediation.v1\0test".to_vec();
        let sig = vec![0xAB; 64];

        let env = ControlCommandEnvelope {
            org_id,
            agent_id,
            command: ControlCommand::Remediation {
                remediation_request_id: req_id,
                remediation_kind: "builtin_fixer".to_string(),
                target_ref: "sysctl.net_ipv4_ip_forward_disable".to_string(),
                dry_run: true,
                nonce,
                expires_at_rfc3339: "2026-12-24T10:00:00.000Z".to_string(),
                signing_key_id: "kid-1".to_string(),
                canonical_payload: canonical.clone(),
                ed25519_signature: sig.clone(),
            },
        };

        let bytes = serde_json::to_vec(&env).expect("serialize remediation envelope");
        let decoded: ControlCommandEnvelope =
            serde_json::from_slice(&bytes).expect("deserialize remediation envelope");

        let server_msg = decoded.into_server_message();
        match server_msg.payload.expect("payload") {
            server_message::Payload::Remediation(cmd) => {
                assert_eq!(cmd.remediation_request_id, req_id.to_string());
                assert_eq!(cmd.org_id, org_id.to_string());
                assert_eq!(cmd.agent_id, agent_id.to_string());
                assert_eq!(cmd.kind, "builtin_fixer");
                assert_eq!(cmd.target_ref, "sysctl.net_ipv4_ip_forward_disable");
                assert!(cmd.dry_run);
                assert_eq!(cmd.nonce, nonce.to_string());
                assert_eq!(cmd.expires_at_rfc3339, "2026-12-24T10:00:00.000Z");
                assert_eq!(cmd.signing_key_id, "kid-1");
                assert_eq!(cmd.canonical_payload, canonical);
                assert_eq!(cmd.ed25519_signature, sig);
            }
            other => panic!("unexpected server message payload: {other:?}"),
        }
    }

    #[tokio::test]
    async fn dispatches_remediation_command_to_nats_aegis_control_stream() {
        let container = GenericImage::new("nats", "2.10-alpine")
            .with_exposed_port(4222.tcp())
            .with_wait_for(WaitFor::message_on_stderr("Server is ready"))
            .with_cmd(["-js"])
            .start()
            .await
            .expect("start nats container");

        let host = container.get_host().await.unwrap();
        let port = container.get_host_port_ipv4(4222).await.unwrap();
        let client = async_nats::connect(format!("nats://{host}:{port}"))
            .await
            .unwrap();
        let js = jetstream::new(client.clone());
        provision_streams(&js).await.unwrap();

        let dispatcher = NatsControlDispatcher::new(js.clone());
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let req_id = Uuid::new_v4();
        let nonce = Uuid::new_v4();

        let mut sub = client
            .subscribe(agent_commands(org_id, agent_id))
            .await
            .unwrap();

        let env = ControlCommandEnvelope {
            org_id,
            agent_id,
            command: ControlCommand::Remediation {
                remediation_request_id: req_id,
                remediation_kind: "oscap_rule".to_string(),
                target_ref: "xccdf_org.ssgproject.content_rule_accounts_tmout".to_string(),
                dry_run: false,
                nonce,
                expires_at_rfc3339: "2026-12-24T10:00:00.000Z".to_string(),
                signing_key_id: "kid-1".to_string(),
                canonical_payload: b"canonical".to_vec(),
                ed25519_signature: vec![0x42; 64],
            },
        };
        dispatcher.dispatch(&env).await.unwrap();

        let msg = tokio::time::timeout(std::time::Duration::from_secs(5), sub.next())
            .await
            .expect("timed out waiting for control message")
            .expect("stream message");
        let parsed: ControlCommandEnvelope = serde_json::from_slice(&msg.payload).unwrap();
        assert_eq!(parsed.org_id, org_id);
        assert_eq!(parsed.agent_id, agent_id);
        match parsed.into_server_message().payload.unwrap() {
            server_message::Payload::Remediation(cmd) => {
                assert_eq!(cmd.remediation_request_id, req_id.to_string());
                assert!(!cmd.dry_run);
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }
}
