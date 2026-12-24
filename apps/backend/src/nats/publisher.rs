use async_nats::jetstream;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::BackendError;
use crate::nats::subjects::{org_events_topic, remediations_results, scans_incoming, EventTopic};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanChunkEnvelope {
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub scan_job_id: Uuid,
    pub engine: String,
    pub seq: u32,
    pub data_b64: String,
    pub is_final: bool,
    pub sha256_total: String,
    pub error: String,
    pub received_at: DateTime<Utc>,
}

impl ScanChunkEnvelope {
    pub fn encode_bytes(raw: &[u8]) -> String {
        BASE64.encode(raw)
    }

    pub fn decode_bytes(&self) -> Result<Vec<u8>, BackendError> {
        BASE64
            .decode(&self.data_b64)
            .map_err(|e| BackendError::BadRequest(format!("invalid base64 scan chunk data: {e}")))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemediationResultEnvelope {
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub remediation_request_id: Uuid,
    pub nonce: String,
    pub dry_run: bool,
    pub exit_code: i32,
    pub changed: bool,
    pub output_summary: String,
    pub output_sha256: String,
    pub started_at: String,
    pub completed_at: String,
    pub received_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum AgentEventPayload {
    #[serde(rename = "agent.heartbeat")]
    Heartbeat {
        org_id: Uuid,
        agent_id: Uuid,
        uptime_secs: u64,
        ram_bytes: u64,
        cpu_pct: f32,
        active_jobs: u32,
        occurred_at: DateTime<Utc>,
    },
    #[serde(rename = "agent.inventory")]
    Inventory {
        org_id: Uuid,
        agent_id: Uuid,
        hostname: String,
        kind: String,
        os_name: String,
        os_version: String,
        kernel_version: String,
        arch: String,
        agent_version: String,
        capabilities: Vec<String>,
        packages_count: u32,
        containers_count: u32,
        k8s_summary_json: String,
        occurred_at: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanEventPayload {
    pub event_id: Uuid,
    pub event_type: String,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub resource_id: Uuid,
    pub status: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationEventPayload {
    pub event_id: Uuid,
    pub event_type: String,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub resource_id: Uuid,
    pub status: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRevokedEventPayload {
    pub event_id: Uuid,
    pub event_type: String,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub resource_id: Uuid,
    pub status: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct NatsPublisher {
    js: jetstream::Context,
}

impl NatsPublisher {
    pub fn new(js: jetstream::Context) -> Self {
        Self { js }
    }

    pub fn jetstream(&self) -> &jetstream::Context {
        &self.js
    }

    pub async fn publish_scan_chunk(&self, env: &ScanChunkEnvelope) -> Result<(), BackendError> {
        let subject = scans_incoming(env.org_id);
        let payload = serde_json::to_vec(env)
            .map_err(|e| BackendError::Internal(format!("serialize scan chunk: {e}")))?;
        let ack = self
            .js
            .publish(subject, payload.into())
            .await
            .map_err(|e| BackendError::Nats(format!("NATS publish scan chunk failed: {e}")))?;
        ack.await
            .map_err(|e| BackendError::Nats(format!("NATS ack scan chunk failed: {e}")))?;
        Ok(())
    }

    pub async fn publish_remediation_result(
        &self,
        env: &RemediationResultEnvelope,
    ) -> Result<(), BackendError> {
        let subject = remediations_results(env.org_id);
        let payload = serde_json::to_vec(env)
            .map_err(|e| BackendError::Internal(format!("serialize remediation result: {e}")))?;
        let ack = self
            .js
            .publish(subject, payload.into())
            .await
            .map_err(|e| {
                BackendError::Nats(format!("NATS publish remediation result failed: {e}"))
            })?;
        ack.await
            .map_err(|e| BackendError::Nats(format!("NATS ack remediation result failed: {e}")))?;
        Ok(())
    }

    pub async fn publish_agent_event(
        &self,
        org_id: Uuid,
        event: &AgentEventPayload,
    ) -> Result<(), BackendError> {
        let subject = org_events_topic(org_id, EventTopic::Agents);
        let payload = serde_json::to_vec(event)
            .map_err(|e| BackendError::Internal(format!("serialize agent event: {e}")))?;
        let ack = self
            .js
            .publish(subject, payload.into())
            .await
            .map_err(|e| BackendError::Nats(format!("NATS publish agent event failed: {e}")))?;
        ack.await
            .map_err(|e| BackendError::Nats(format!("NATS ack agent event failed: {e}")))?;
        Ok(())
    }

    pub async fn publish_scan_event(
        &self,
        org_id: Uuid,
        event: &ScanEventPayload,
    ) -> Result<(), BackendError> {
        let subject = org_events_topic(org_id, EventTopic::Scans);
        let payload = serde_json::to_vec(event)
            .map_err(|e| BackendError::Internal(format!("serialize scan event: {e}")))?;
        let ack = self
            .js
            .publish(subject, payload.into())
            .await
            .map_err(|e| BackendError::Nats(format!("NATS publish scan event failed: {e}")))?;
        ack.await
            .map_err(|e| BackendError::Nats(format!("NATS ack scan event failed: {e}")))?;
        Ok(())
    }

    pub async fn publish_remediation_event(
        &self,
        org_id: Uuid,
        event: &RemediationEventPayload,
    ) -> Result<(), BackendError> {
        let subject = org_events_topic(org_id, EventTopic::Remediations);
        let payload = serde_json::to_vec(event)
            .map_err(|e| BackendError::Internal(format!("serialize remediation event: {e}")))?;
        let ack = self
            .js
            .publish(subject, payload.into())
            .await
            .map_err(|e| {
                BackendError::Nats(format!("NATS publish remediation event failed: {e}"))
            })?;
        ack.await
            .map_err(|e| BackendError::Nats(format!("NATS ack remediation event failed: {e}")))?;
        Ok(())
    }

    pub async fn publish_agent_revoked(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
        host_group_id: Option<Uuid>,
    ) -> Result<(), BackendError> {
        let subject = org_events_topic(org_id, EventTopic::Agents);
        let payload_struct = AgentRevokedEventPayload {
            event_id: Uuid::new_v4(),
            event_type: "agent.revoked".to_string(),
            org_id,
            agent_id,
            host_group_id,
            resource_id: agent_id,
            status: "revoked".to_string(),
            occurred_at: Utc::now(),
        };
        let payload = serde_json::to_vec(&payload_struct)
            .map_err(|e| BackendError::Internal(format!("serialize agent revoked event: {e}")))?;
        let ack = self
            .js
            .publish(subject, payload.into())
            .await
            .map_err(|e| {
                BackendError::Nats(format!("NATS publish agent revoked event failed: {e}"))
            })?;
        ack.await
            .map_err(|e| BackendError::Nats(format!("NATS ack agent revoked event failed: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use testcontainers::core::{IntoContainerPort, WaitFor};
    use testcontainers::runners::AsyncRunner;
    use testcontainers::{GenericImage, ImageExt};

    use super::*;
    use crate::nats::provision_streams;

    #[tokio::test]
    async fn publishes_scan_chunk_and_remediation_result_to_jetstream() {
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
        let js = jetstream::new(client);
        provision_streams(&js).await.unwrap();

        let publisher = NatsPublisher::new(js.clone());
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();

        let chunk = ScanChunkEnvelope {
            org_id,
            agent_id,
            scan_job_id: Uuid::new_v4(),
            engine: "openscap".to_string(),
            seq: 0,
            data_b64: ScanChunkEnvelope::encode_bytes(b"hello-scan"),
            is_final: true,
            sha256_total: "abc".to_string(),
            error: String::new(),
            received_at: Utc::now(),
        };
        publisher.publish_scan_chunk(&chunk).await.unwrap();

        let rem = RemediationResultEnvelope {
            org_id,
            agent_id,
            remediation_request_id: Uuid::new_v4(),
            nonce: Uuid::new_v4().to_string(),
            dry_run: true,
            exit_code: 0,
            changed: false,
            output_summary: "dry run ok".to_string(),
            output_sha256: "def".to_string(),
            started_at: Utc::now().to_rfc3339(),
            completed_at: Utc::now().to_rfc3339(),
            received_at: Utc::now(),
        };
        publisher.publish_remediation_result(&rem).await.unwrap();

        let mut scan_stream = js.get_stream("AEGIS_SCANS").await.unwrap();
        assert_eq!(scan_stream.info().await.unwrap().state.messages, 1);

        let mut rem_stream = js.get_stream("AEGIS_REMEDIATIONS").await.unwrap();
        assert_eq!(rem_stream.info().await.unwrap().state.messages, 1);
    }
}
