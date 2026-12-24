use std::time::Duration;

use aegis_database::repos::fleet::{
    reap_stale_agents, upsert_agent_heartbeat, upsert_agent_inventory, AgentInventoryUpdate,
};
use aegis_database::{PgPool, TenantContext};
use async_nats::jetstream;
use async_nats::jetstream::consumer::pull::Config as PullConfig;
use async_nats::jetstream::consumer::AckPolicy;
use async_nats::jetstream::AckKind;
use chrono::{Duration as ChronoDuration, Utc};
use futures::StreamExt;
use tokio::sync::watch;

use crate::error::BackendError;
use crate::nats::subjects::{CONSUMER_AGENT_TELEMETRY, STREAM_EVENTS};
use crate::nats::AgentEventPayload;

const AGENT_TELEMETRY_FILTER: &str = "aegis.org.*.events.agents";

pub async fn process_agent_event_payload(
    pool: &PgPool,
    payload: &[u8],
) -> Result<(), BackendError> {
    if let Ok(event) = serde_json::from_slice::<AgentEventPayload>(payload) {
        match event {
            AgentEventPayload::Heartbeat {
                org_id,
                agent_id,
                occurred_at,
                ..
            } => {
                let ctx = TenantContext::for_agent(org_id, agent_id);
                upsert_agent_heartbeat(pool, &ctx, agent_id, occurred_at).await?;
            }
            AgentEventPayload::Inventory {
                org_id,
                agent_id,
                hostname,
                kind,
                os_name,
                os_version,
                kernel_version,
                arch,
                agent_version,
                capabilities,
                packages_count,
                containers_count,
                k8s_summary_json,
                occurred_at,
            } => {
                let ctx = TenantContext::for_agent(org_id, agent_id);
                let inventory = serde_json::json!({
                    "packages_count": packages_count,
                    "containers_count": containers_count,
                    "k8s_summary_json": k8s_summary_json,
                });
                let update = AgentInventoryUpdate {
                    org_id,
                    agent_id,
                    hostname: &hostname,
                    kind: &kind,
                    os_name: &os_name,
                    os_version: &os_version,
                    kernel_version: &kernel_version,
                    arch: &arch,
                    agent_version: &agent_version,
                    capabilities: &capabilities,
                    inventory,
                    occurred_at,
                };
                upsert_agent_inventory(pool, &ctx, &update).await?;
            }
        }
        return Ok(());
    }

    // Valid non-telemetry JSON events (e.g. agent.revoked / agent.enrolled) are ignored cleanly.
    if serde_json::from_slice::<serde_json::Value>(payload).is_ok() {
        return Ok(());
    }

    Err(BackendError::BadRequest(
        "malformed JSON payload on agent events stream".to_string(),
    ))
}

pub async fn run_heartbeat_worker(
    js: jetstream::Context,
    pool: PgPool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), BackendError> {
    let stream = js
        .get_stream(STREAM_EVENTS)
        .await
        .map_err(|e| BackendError::Nats(format!("failed to open stream {STREAM_EVENTS}: {e}")))?;

    let consumer = stream
        .get_or_create_consumer(
            CONSUMER_AGENT_TELEMETRY,
            PullConfig {
                durable_name: Some(CONSUMER_AGENT_TELEMETRY.to_string()),
                filter_subject: AGENT_TELEMETRY_FILTER.to_string(),
                ack_policy: AckPolicy::Explicit,
                ..Default::default()
            },
        )
        .await
        .map_err(|e| {
            BackendError::Nats(format!(
                "failed to create telemetry consumer {CONSUMER_AGENT_TELEMETRY}: {e}"
            ))
        })?;

    let mut messages = consumer
        .messages()
        .await
        .map_err(|e| BackendError::Nats(format!("failed to stream agent events: {e}")))?;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("shutting down agent telemetry worker");
                    break;
                }
            }
            maybe_msg = messages.next() => {
                let Some(msg_res) = maybe_msg else {
                    break;
                };
                let msg = match msg_res {
                    Ok(m) => m,
                    Err(err) => {
                        tracing::error!(error = %err, "error receiving agent event message");
                        continue;
                    }
                };

                match process_agent_event_payload(&pool, &msg.payload).await {
                    Ok(()) => {
                        let _ = msg.ack().await;
                    }
                    Err(BackendError::BadRequest(reason)) => {
                        tracing::warn!(reason, "terminating malformed agent event message");
                        let _ = msg.ack_with(AckKind::Term).await;
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "failed to persist agent telemetry; naking");
                        let _ = msg.ack_with(AckKind::Nak(None)).await;
                    }
                }
            }
        }
    }

    Ok(())
}

pub async fn run_stale_agent_reaper(
    pool: PgPool,
    stale_after: ChronoDuration,
    interval: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), BackendError> {
    let mut ticker = tokio::time::interval(interval);
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let cutoff = Utc::now() - stale_after;
                match reap_stale_agents(&pool, cutoff).await {
                    Ok(reaped) if reaped > 0 => {
                        tracing::info!(reaped, "marked stale agents offline");
                    }
                    Ok(_) => {}
                    Err(err) => {
                        tracing::warn!(error = %err, "stale agent reaper failed");
                    }
                }
            }
        }
    }
    Ok(())
}
