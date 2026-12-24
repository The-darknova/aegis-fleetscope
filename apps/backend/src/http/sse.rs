use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::response::sse::{Event, KeepAlive, Sse};
use chrono::{DateTime, Utc};
use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch, RwLock};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::auth::extractors::RequireRole;
use crate::auth::rbac::Auditor;
use crate::error::BackendError;
use crate::http::AppState;
use crate::nats::SUBJECT_EVENTS_PATTERN;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SseEventData {
    pub org_id: Uuid,
    pub agent_id: Option<Uuid>,
    pub host_group_id: Option<Uuid>,
    pub resource_id: Option<Uuid>,
    pub status: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SseWireEvent {
    pub event_id: Uuid,
    pub event_type: String,
    pub data: SseEventData,
}

#[derive(Debug, Deserialize)]
struct RawNatsEvent {
    #[serde(default)]
    event_id: Option<Uuid>,
    event_type: String,
    org_id: Uuid,
    #[serde(default)]
    agent_id: Option<Uuid>,
    #[serde(default)]
    host_group_id: Option<Uuid>,
    #[serde(default)]
    resource_id: Option<Uuid>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "Utc::now")]
    occurred_at: DateTime<Utc>,
}

impl SseWireEvent {
    pub fn from_nats_bytes(payload: &[u8]) -> Option<Self> {
        let raw = serde_json::from_slice::<RawNatsEvent>(payload).ok()?;
        let status = raw.status.unwrap_or_else(|| raw.event_type.clone());
        Some(Self {
            event_id: raw.event_id.unwrap_or_else(Uuid::new_v4),
            event_type: raw.event_type,
            data: SseEventData {
                org_id: raw.org_id,
                agent_id: raw.agent_id,
                host_group_id: raw.host_group_id,
                resource_id: raw.resource_id.or(raw.agent_id),
                status,
                occurred_at: raw.occurred_at,
            },
        })
    }

    pub fn is_visible_to_scope(&self, allowed_host_group_ids: &[Uuid]) -> bool {
        if allowed_host_group_ids.is_empty() {
            return true;
        }
        self.data
            .host_group_id
            .is_some_and(|hg| allowed_host_group_ids.contains(&hg))
    }

    pub fn into_axum_event(self) -> Result<Event, serde_json::Error> {
        let json = serde_json::to_string(&self.data)?;
        Ok(Event::default()
            .id(self.event_id.to_string())
            .event(self.event_type)
            .data(json))
    }
}

/// Multiplexed per-org broadcast hub decoupling NATS wildcard subscription from
/// individual HTTP SSE client lifetimes.
#[derive(Clone, Default)]
pub struct SseEventHub {
    channels: Arc<RwLock<HashMap<Uuid, broadcast::Sender<SseWireEvent>>>>,
}

impl SseEventHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn subscribe_org(&self, org_id: Uuid) -> broadcast::Receiver<SseWireEvent> {
        {
            let guard = self.channels.read().await;
            if let Some(sender) = guard.get(&org_id) {
                return sender.subscribe();
            }
        }

        let mut guard = self.channels.write().await;
        let sender = guard.entry(org_id).or_insert_with(|| {
            let (tx, _) = broadcast::channel(256);
            tx
        });
        sender.subscribe()
    }

    pub async fn publish(&self, event: SseWireEvent) {
        let sender = {
            let guard = self.channels.read().await;
            guard.get(&event.data.org_id).cloned()
        };
        if let Some(tx) = sender {
            let _ = tx.send(event);
        }
    }
}

/// Bridges `aegis.org.*.events.>` NATS messages into the per-org `SseEventHub`.
pub async fn spawn_nats_sse_bridge(
    nats_client: async_nats::Client,
    hub: SseEventHub,
    mut shutdown: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, BackendError> {
    let mut sub = nats_client
        .subscribe(SUBJECT_EVENTS_PATTERN)
        .await
        .map_err(|e| BackendError::Nats(format!("failed to subscribe to SSE event bridge: {e}")))?;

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
                    if let Some(ev) = SseWireEvent::from_nats_bytes(&msg.payload) {
                        hub.publish(ev).await;
                    }
                }
            }
        }
    });

    Ok(handle)
}

#[utoipa::path(
    get,
    path = "/api/v1/events/stream",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Org-scoped Server-Sent Events stream", content_type = "text/event-stream"),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn get_events_stream(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let org_id = auth.tenant().org_id;
    let allowed_groups = auth.tenant().allowed_host_group_ids.clone();
    let rx = state.sse_hub.subscribe_org(org_id).await;

    let stream = futures::stream::unfold(rx, move |mut rx| {
        let allowed_groups = allowed_groups.clone();
        async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if !ev.is_visible_to_scope(&allowed_groups) {
                            continue;
                        }
                        match ev.into_axum_event() {
                            Ok(axum_ev) => return Some((Ok(axum_ev), rx)),
                            Err(err) => {
                                tracing::warn!(error = %err, "failed to serialize SSE event payload");
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(org_id = %org_id, skipped, "SSE client lagged behind broadcast");
                        let resync = Event::default()
                            .event("stream.resync")
                            .data(r#"{"reason":"lagged"}"#);
                        return Some((Ok(resync), rx));
                    }
                    Err(broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    });

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(25))
            .text("keepalive"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sse_wire_event_and_enforces_host_group_scope() {
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let allowed_hg = Uuid::new_v4();
        let other_hg = Uuid::new_v4();

        let raw = serde_json::json!({
            "event_id": Uuid::new_v4(),
            "event_type": "scan.completed",
            "org_id": org_id,
            "agent_id": agent_id,
            "host_group_id": allowed_hg,
            "resource_id": Uuid::new_v4(),
            "status": "completed",
            "occurred_at": Utc::now(),
        });
        let bytes = serde_json::to_vec(&raw).unwrap();
        let ev = SseWireEvent::from_nats_bytes(&bytes).expect("parse SSE event");

        assert!(ev.is_visible_to_scope(&[]));
        assert!(ev.is_visible_to_scope(&[allowed_hg]));
        assert!(!ev.is_visible_to_scope(&[other_hg]));

        let axum_ev = ev.into_axum_event().expect("convert to axum sse event");
        let debug = format!("{axum_ev:?}");
        assert!(debug.contains("scan.completed"));
    }

    #[tokio::test]
    async fn sse_hub_multiplexes_per_org_and_isolates_tenants() {
        let hub = SseEventHub::new();
        let org_a = Uuid::new_v4();
        let org_b = Uuid::new_v4();
        let hg_1 = Uuid::new_v4();

        let mut rx_a1 = hub.subscribe_org(org_a).await;
        let mut rx_a2 = hub.subscribe_org(org_a).await;
        let mut rx_b = hub.subscribe_org(org_b).await;

        let ev = SseWireEvent {
            event_id: Uuid::new_v4(),
            event_type: "agent.revoked".to_string(),
            data: SseEventData {
                org_id: org_a,
                agent_id: Some(Uuid::new_v4()),
                host_group_id: Some(hg_1),
                resource_id: Some(Uuid::new_v4()),
                status: "revoked".to_string(),
                occurred_at: Utc::now(),
            },
        };

        hub.publish(ev.clone()).await;

        assert_eq!(rx_a1.recv().await.unwrap(), ev);
        assert_eq!(rx_a2.recv().await.unwrap(), ev);
        assert!(rx_b.try_recv().is_err());
    }
}
