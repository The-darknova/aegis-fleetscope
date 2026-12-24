use aegis_database::repos::fleet::{insert_audit_log, NewAuditLog};
use aegis_database::repos::remediations::{
    record_remediation_execution, NewRemediationExecution, RecordRemediationExecutionOutcome,
};
use aegis_database::{ActorType, PgPool, TenantContext};
use async_nats::jetstream;
use async_nats::jetstream::consumer::pull::Config as PullConfig;
use async_nats::jetstream::consumer::AckPolicy;
use async_nats::jetstream::AckKind;
use chrono::{DateTime, Utc};
use futures::StreamExt;
use tokio::sync::watch;
use uuid::Uuid;

use crate::error::BackendError;
use crate::nats::subjects::{
    CONSUMER_REMEDIATION_INGESTOR, STREAM_REMEDIATIONS, SUBJECT_REMEDIATIONS_PATTERN,
};
use crate::nats::{NatsPublisher, RemediationEventPayload, RemediationResultEnvelope};

pub async fn process_remediation_result(
    pool: &PgPool,
    publisher: Option<&NatsPublisher>,
    payload: &[u8],
) -> Result<(), BackendError> {
    let env = serde_json::from_slice::<RemediationResultEnvelope>(payload).map_err(|e| {
        BackendError::BadRequest(format!("malformed RemediationResultEnvelope JSON: {e}"))
    })?;

    let ctx = TenantContext::for_agent(env.org_id, env.agent_id);

    let Ok(nonce) = Uuid::parse_str(&env.nonce) else {
        let _ = insert_audit_log(
            pool,
            &ctx,
            &NewAuditLog {
                org_id: env.org_id,
                actor_type: ActorType::Agent,
                actor_id: Some(env.agent_id),
                action: "agent.remediation_mismatch",
                resource_type: "remediation_request",
                resource_id: &env.remediation_request_id.to_string(),
                outcome: "denied",
                ip_address: None,
                metadata: serde_json::json!({
                    "reason": "malformed nonce UUID",
                    "reported_nonce": env.nonce,
                }),
            },
        )
        .await;
        return Ok(());
    };

    let started_at = DateTime::parse_from_rfc3339(&env.started_at)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| BackendError::BadRequest(format!("invalid started_at timestamp: {e}")))?;
    let completed_at = DateTime::parse_from_rfc3339(&env.completed_at)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| BackendError::BadRequest(format!("invalid completed_at timestamp: {e}")))?;

    let outcome = record_remediation_execution(
        pool,
        &ctx,
        &NewRemediationExecution {
            remediation_request_id: env.remediation_request_id,
            org_id: env.org_id,
            agent_id: env.agent_id,
            nonce,
            dry_run: env.dry_run,
            exit_code: env.exit_code,
            changed: env.changed,
            output_summary: &env.output_summary,
            output_sha256: &env.output_sha256,
            started_at,
            completed_at,
        },
    )
    .await?;

    match outcome {
        RecordRemediationExecutionOutcome::Recorded {
            host_group_id,
            new_status,
            ..
        } => {
            if let Some(pub_ref) = publisher {
                let ev = RemediationEventPayload {
                    event_id: Uuid::new_v4(),
                    event_type: "remediation.updated".to_string(),
                    org_id: env.org_id,
                    agent_id: env.agent_id,
                    host_group_id,
                    resource_id: env.remediation_request_id,
                    status: new_status,
                    occurred_at: Utc::now(),
                };
                if let Err(err) = pub_ref.publish_remediation_event(env.org_id, &ev).await {
                    tracing::warn!(
                        org_id = %env.org_id,
                        request_id = %env.remediation_request_id,
                        error = %err,
                        "failed to emit remediation.updated event to AEGIS_EVENTS"
                    );
                }
            }
        }
        RecordRemediationExecutionOutcome::Mismatch { reason } => {
            tracing::warn!(
                org_id = %env.org_id,
                agent_id = %env.agent_id,
                request_id = %env.remediation_request_id,
                reason,
                "rejected spoofed or mismatched RemediationResult"
            );
        }
        RecordRemediationExecutionOutcome::NotFound => {
            tracing::warn!(
                org_id = %env.org_id,
                agent_id = %env.agent_id,
                request_id = %env.remediation_request_id,
                "ignoring RemediationResult for unknown remediation_request_id"
            );
        }
    }

    Ok(())
}

pub async fn run_remediations_worker(
    js: jetstream::Context,
    pool: PgPool,
    publisher: Option<NatsPublisher>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), BackendError> {
    let stream = js.get_stream(STREAM_REMEDIATIONS).await.map_err(|e| {
        BackendError::Nats(format!("failed to open stream {STREAM_REMEDIATIONS}: {e}"))
    })?;

    let consumer = stream
        .get_or_create_consumer(
            CONSUMER_REMEDIATION_INGESTOR,
            PullConfig {
                durable_name: Some(CONSUMER_REMEDIATION_INGESTOR.to_string()),
                filter_subject: SUBJECT_REMEDIATIONS_PATTERN.to_string(),
                ack_policy: AckPolicy::Explicit,
                ..Default::default()
            },
        )
        .await
        .map_err(|e| {
            BackendError::Nats(format!(
                "failed to create durable consumer {CONSUMER_REMEDIATION_INGESTOR}: {e}"
            ))
        })?;

    let mut messages = consumer.messages().await.map_err(|e| {
        BackendError::Nats(format!("failed to stream AEGIS_REMEDIATIONS messages: {e}"))
    })?;

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    tracing::info!("shutting down AEGIS_REMEDIATIONS worker");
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
                        tracing::error!(error = %err, "error receiving remediation result message");
                        continue;
                    }
                };

                match process_remediation_result(&pool, publisher.as_ref(), &msg.payload).await {
                    Ok(()) => {
                        if let Err(err) = msg.ack().await {
                            tracing::error!(error = %err, "failed to ack remediation result");
                        }
                    }
                    Err(BackendError::BadRequest(reason)) => {
                        tracing::warn!(reason, "terminating malformed RemediationResult message");
                        let _ = msg.ack_with(AckKind::Term).await;
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "failed to persist remediation result; naking");
                        let _ = msg.ack_with(AckKind::Nak(None)).await;
                    }
                }
            }
        }
    }

    Ok(())
}
