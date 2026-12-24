use std::time::Duration;

use aegis_proto::aegis::v1::agent_service_client::AgentServiceClient;
use aegis_proto::aegis::v1::{
    agent_message, server_message, AgentMessage, CancelCommand, CommandAck, RemediationCommand,
    ScanCommand, ServerMessage,
};
use rand::Rng;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;

use crate::config::AgentConfig;
use crate::identity::connect_tls13_channel;
use crate::storage::PersistedAgentState;

pub const BOUNDED_CHANNEL_CAPACITY: usize = 64;

#[derive(Debug, Clone, Copy)]
pub struct BackoffPolicy {
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub jitter_ratio: f64,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(60),
            jitter_ratio: 0.25,
        }
    }
}

impl BackoffPolicy {
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let mut rng = rand::thread_rng();
        let factor = rng.gen_range((1.0 - self.jitter_ratio)..=(1.0 + self.jitter_ratio));
        self.delay_for_attempt_with_factor(attempt, factor)
    }

    pub fn delay_for_attempt_with_factor(&self, attempt: u32, jitter_factor: f64) -> Duration {
        let exp = attempt.min(10);
        let mult = 1u32 << exp;
        let capped = self.base_delay.saturating_mul(mult).min(self.max_delay);

        let clamped_factor = jitter_factor.clamp(1.0 - self.jitter_ratio, 1.0 + self.jitter_ratio);
        let jittered_ms = (capped.as_secs_f64() * 1000.0 * clamped_factor)
            .round()
            .max(1.0);
        Duration::from_millis(jittered_ms as u64).min(self.max_delay)
    }
}

#[derive(Clone)]
pub struct ControlDispatchChannels {
    pub scan_tx: mpsc::Sender<ScanCommand>,
    pub remediation_tx: mpsc::Sender<RemediationCommand>,
    pub cancel_tx: mpsc::Sender<CancelCommand>,
}

pub struct ControlDispatchReceivers {
    pub scan_rx: mpsc::Receiver<ScanCommand>,
    pub remediation_rx: mpsc::Receiver<RemediationCommand>,
    pub cancel_rx: mpsc::Receiver<CancelCommand>,
}

pub fn create_bounded_dispatch_channels() -> (ControlDispatchChannels, ControlDispatchReceivers) {
    let (scan_tx, scan_rx) = mpsc::channel(BOUNDED_CHANNEL_CAPACITY);
    let (remediation_tx, remediation_rx) = mpsc::channel(BOUNDED_CHANNEL_CAPACITY);
    let (cancel_tx, cancel_rx) = mpsc::channel(BOUNDED_CHANNEL_CAPACITY);

    (
        ControlDispatchChannels {
            scan_tx,
            remediation_tx,
            cancel_tx,
        },
        ControlDispatchReceivers {
            scan_rx,
            remediation_rx,
            cancel_rx,
        },
    )
}

pub fn dispatch_server_message(
    msg: ServerMessage,
    dispatch: &ControlDispatchChannels,
    outbound_tx: &mpsc::Sender<AgentMessage>,
) {
    let Some(payload) = msg.payload else {
        return;
    };

    match payload {
        server_message::Payload::Ping(ping) => {
            let _ = outbound_tx.try_send(AgentMessage {
                payload: Some(agent_message::Payload::Ack(CommandAck {
                    command_id: format!("ping:{}", ping.unix_ms),
                    accepted: true,
                    message: "pong".to_string(),
                })),
            });
        }
        server_message::Payload::Scan(cmd) => {
            let cmd_id = cmd.scan_job_id.clone();
            let (accepted, message) = match dispatch.scan_tx.try_send(cmd) {
                Ok(()) => (true, "scan queued".to_string()),
                Err(TrySendError::Full(_)) => (false, "agent scan queue full".to_string()),
                Err(TrySendError::Closed(_)) => (false, "agent scan worker stopped".to_string()),
            };
            let _ = outbound_tx.try_send(AgentMessage {
                payload: Some(agent_message::Payload::Ack(CommandAck {
                    command_id: cmd_id,
                    accepted,
                    message,
                })),
            });
        }
        server_message::Payload::Remediation(cmd) => {
            let cmd_id = cmd.remediation_request_id.clone();
            let (accepted, message) = match dispatch.remediation_tx.try_send(cmd) {
                Ok(()) => (true, "remediation queued".to_string()),
                Err(TrySendError::Full(_)) => (false, "agent remediation queue full".to_string()),
                Err(TrySendError::Closed(_)) => {
                    (false, "agent remediation worker stopped".to_string())
                }
            };
            let _ = outbound_tx.try_send(AgentMessage {
                payload: Some(agent_message::Payload::Ack(CommandAck {
                    command_id: cmd_id,
                    accepted,
                    message,
                })),
            });
        }
        server_message::Payload::Cancel(cmd) => {
            let cmd_id = cmd.command_id.clone();
            let (accepted, message) = match dispatch.cancel_tx.try_send(cmd) {
                Ok(()) => (true, "cancel dispatched".to_string()),
                Err(TrySendError::Full(_)) => (false, "agent cancel queue full".to_string()),
                Err(TrySendError::Closed(_)) => {
                    (false, "agent cancel listener stopped".to_string())
                }
            };
            let _ = outbound_tx.try_send(AgentMessage {
                payload: Some(agent_message::Payload::Ack(CommandAck {
                    command_id: cmd_id,
                    accepted,
                    message,
                })),
            });
        }
    }
}

/// Runs the persistent mTLS `ControlStream` actor with exponential backoff + jitter,
/// certificate hot-reload on renewal, and non-blocking bounded `mpsc` dispatch.
pub async fn run_control_stream_actor(
    cfg: AgentConfig,
    mut state_rx: watch::Receiver<PersistedAgentState>,
    dispatch: ControlDispatchChannels,
    mut outbound_rx: mpsc::Receiver<AgentMessage>,
    outbound_tx_for_acks: mpsc::Sender<AgentMessage>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let backoff = BackoffPolicy::default();
    let mut attempt: u32 = 0;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let state = state_rx.borrow().clone();
        let connect_res = connect_tls13_channel(
            &cfg.server_endpoint,
            cfg.server_domain_override.as_deref(),
            &state.ca_cert_pem,
            Some((&state.client_cert_pem, &state.client_key_pem)),
        )
        .await;

        let channel = match connect_res {
            Ok(ch) => ch,
            Err(err) => {
                let delay = backoff.delay_for_attempt(attempt);
                attempt = attempt.saturating_add(1);
                tracing::warn!(
                    error = %err,
                    retry_in_ms = delay.as_millis(),
                    "failed to establish mTLS ControlStream channel"
                );
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = state_rx.changed() => {
                        attempt = 0;
                        continue;
                    }
                    _ = tokio::time::sleep(delay) => continue,
                }
            }
        };

        let (stream_tx, stream_rx) = mpsc::channel::<AgentMessage>(BOUNDED_CHANNEL_CAPACITY);
        let mut client = AgentServiceClient::new(channel);
        let response = match client.control_stream(ReceiverStream::new(stream_rx)).await {
            Ok(resp) => resp,
            Err(status) => {
                let delay = backoff.delay_for_attempt(attempt);
                attempt = attempt.saturating_add(1);
                tracing::warn!(
                    status = %status,
                    retry_in_ms = delay.as_millis(),
                    "ControlStream RPC rejected or failed"
                );
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = state_rx.changed() => {
                        attempt = 0;
                        continue;
                    }
                    _ = tokio::time::sleep(delay) => continue,
                }
            }
        };

        attempt = 0;
        tracing::info!(
            org_id = %state.identity.org_id,
            agent_id = %state.identity.agent_id,
            "connected mTLS ControlStream"
        );

        let mut inbound = response.into_inner();
        let mut reconnect_for_renewal = false;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
                Ok(()) = state_rx.changed() => {
                    tracing::info!("certificate renewed; reconnecting ControlStream with rotated mTLS identity");
                    reconnect_for_renewal = true;
                    break;
                }
                maybe_out = outbound_rx.recv() => {
                    let Some(out_msg) = maybe_out else {
                        return;
                    };
                    if stream_tx.send(out_msg).await.is_err() {
                        tracing::debug!("outbound gRPC ControlStream sink closed");
                        break;
                    }
                }
                maybe_in = inbound.next() => {
                    match maybe_in {
                        Some(Ok(server_msg)) => {
                            dispatch_server_message(server_msg, &dispatch, &outbound_tx_for_acks);
                        }
                        Some(Err(status)) => {
                            tracing::warn!(status = %status, "ControlStream closed by server");
                            break;
                        }
                        None => {
                            tracing::info!("ControlStream ended cleanly by server");
                            break;
                        }
                    }
                }
            }
        }

        if !reconnect_for_renewal {
            let delay = backoff.delay_for_attempt(attempt);
            attempt = attempt.saturating_add(1);
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_proto::aegis::v1::Ping;

    #[test]
    fn backoff_exponential_growth_and_jitter_bounds() {
        let policy = BackoffPolicy {
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(60),
            jitter_ratio: 0.25,
        };

        assert_eq!(
            policy.delay_for_attempt_with_factor(0, 1.0),
            Duration::from_secs(1)
        );
        assert_eq!(
            policy.delay_for_attempt_with_factor(2, 1.0),
            Duration::from_secs(4)
        );
        assert_eq!(
            policy.delay_for_attempt_with_factor(2, 0.75),
            Duration::from_secs(3)
        );
        assert_eq!(
            policy.delay_for_attempt_with_factor(2, 1.25),
            Duration::from_secs(5)
        );
        // Capped at max_delay even for high attempt & positive jitter
        assert_eq!(
            policy.delay_for_attempt_with_factor(10, 1.25),
            Duration::from_secs(60)
        );

        for attempt in 0..12 {
            let d = policy.delay_for_attempt(attempt);
            assert!(d >= Duration::from_millis(750));
            assert!(d <= policy.max_delay);
        }
    }

    #[test]
    fn bounded_mpsc_dispatch_routes_and_acks_without_blocking() {
        let (txs, mut rxs) = create_bounded_dispatch_channels();
        let (out_tx, mut out_rx) = mpsc::channel(BOUNDED_CHANNEL_CAPACITY);

        // Ping -> pong CommandAck
        dispatch_server_message(
            ServerMessage {
                payload: Some(server_message::Payload::Ping(Ping { unix_ms: 12345 })),
            },
            &txs,
            &out_tx,
        );
        let ack_msg = out_rx.try_recv().expect("ping ack");
        match ack_msg.payload.unwrap() {
            agent_message::Payload::Ack(ack) => {
                assert_eq!(ack.command_id, "ping:12345");
                assert!(ack.accepted);
            }
            other => panic!("unexpected payload: {other:?}"),
        }

        // Fill scan queue to capacity (64)
        for i in 0..BOUNDED_CHANNEL_CAPACITY {
            dispatch_server_message(
                ServerMessage {
                    payload: Some(server_message::Payload::Scan(ScanCommand {
                        scan_job_id: format!("job-{i}"),
                        ..Default::default()
                    })),
                },
                &txs,
                &out_tx,
            );
            let _ = out_rx.try_recv().expect("scan ack");
        }

        // 65th ScanCommand must NOT block and must emit accepted=false CommandAck
        dispatch_server_message(
            ServerMessage {
                payload: Some(server_message::Payload::Scan(ScanCommand {
                    scan_job_id: "job-overflow".to_string(),
                    ..Default::default()
                })),
            },
            &txs,
            &out_tx,
        );
        let overflow_ack = out_rx.try_recv().expect("overflow ack");
        match overflow_ack.payload.unwrap() {
            agent_message::Payload::Ack(ack) => {
                assert_eq!(ack.command_id, "job-overflow");
                assert!(!ack.accepted);
            }
            other => panic!("unexpected payload: {other:?}"),
        }

        assert!(rxs.scan_rx.try_recv().is_ok());
    }
}
