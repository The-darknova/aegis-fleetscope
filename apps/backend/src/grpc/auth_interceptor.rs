use std::task::{Context, Poll};

use aegis_database::repos::fleet::{insert_audit_log, verify_agent_cert_status, NewAuditLog};
use aegis_database::{ActorType, PgPool, TenantContext};
use serde::Deserialize;
use tonic::body::Body;
use tonic::Status;
use tower::{Layer, Service};
use uuid::Uuid;

use crate::grpc::tls::{BoxFuture, PeerCertConnectInfo};
use crate::grpc::{ActiveControlStreams, VerifiedAgentCert};
use crate::pki::spiffe::parse_agent_client_cert_der;

const ENROLL_PATH: &str = "/aegis.v1.AgentService/Enroll";

#[derive(Clone)]
pub struct MtlsAuthLayer {
    pool: PgPool,
}

impl MtlsAuthLayer {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl<S> Layer<S> for MtlsAuthLayer {
    type Service = MtlsAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        MtlsAuthService {
            inner,
            pool: self.pool.clone(),
        }
    }
}

#[derive(Clone)]
pub struct MtlsAuthService<S> {
    inner: S,
    pool: PgPool,
}

impl<S> Service<hyper::Request<Body>> for MtlsAuthService<S>
where
    S: Service<hyper::Request<Body>, Response = hyper::Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = hyper::Response<Body>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: hyper::Request<Body>) -> Self::Future {
        let mut inner = self.inner.clone();
        let pool = self.pool.clone();
        let path = req.uri().path().to_string();

        Box::pin(async move {
            if path == ENROLL_PATH {
                return inner.call(req).await;
            }

            let leaf_der = match req
                .extensions()
                .get::<PeerCertConnectInfo>()
                .and_then(|info| info.peer_leaf_der.clone())
            {
                Some(der) => der,
                None => {
                    return Ok(Status::unauthenticated(
                        "client mTLS certificate is required for this RPC",
                    )
                    .into_http());
                }
            };

            let parsed = match parse_agent_client_cert_der(&leaf_der) {
                Ok(p) => p,
                Err(err) => {
                    return Ok(Status::from(err).into_http());
                }
            };

            let ctx = TenantContext::for_agent(parsed.identity.org_id, parsed.identity.agent_id);
            let status_check = match verify_agent_cert_status(
                &pool,
                &ctx,
                parsed.identity.agent_id,
                &parsed.fingerprint_sha256,
            )
            .await
            {
                Ok(res) => res,
                Err(err) => {
                    tracing::error!(
                        org_id = %parsed.identity.org_id,
                        agent_id = %parsed.identity.agent_id,
                        error = %err,
                        "failed to verify agent certificate revocation status"
                    );
                    return Ok(Status::internal("certificate verification failed").into_http());
                }
            };

            match status_check {
                Some(check) if check.is_valid => {
                    req.extensions_mut().insert(VerifiedAgentCert {
                        org_id: parsed.identity.org_id,
                        agent_id: parsed.identity.agent_id,
                        serial_hex: parsed.serial_hex,
                        fingerprint_sha256: parsed.fingerprint_sha256,
                    });
                    inner.call(req).await
                }
                _ => {
                    let agent_id_str = parsed.identity.agent_id.to_string();
                    let _ = insert_audit_log(
                        &pool,
                        &ctx,
                        &NewAuditLog {
                            org_id: parsed.identity.org_id,
                            actor_type: ActorType::Agent,
                            actor_id: Some(parsed.identity.agent_id),
                            action: "agent.mtls_rejected",
                            resource_type: "agent_certificate",
                            resource_id: &parsed.serial_hex,
                            outcome: "denied",
                            ip_address: None,
                            metadata: serde_json::json!({
                                "agent_id": agent_id_str,
                                "reason": "unknown, expired, or revoked certificate",
                            }),
                        },
                    )
                    .await;

                    Ok(Status::permission_denied(
                        "agent certificate is unknown, expired, or revoked",
                    )
                    .into_http())
                }
            }
        })
    }
}

#[derive(Debug, Deserialize)]
struct AgentRevokedEvent {
    #[serde(default)]
    event_type: Option<String>,
    #[serde(default)]
    status: Option<String>,
    org_id: Uuid,
    #[serde(default)]
    agent_id: Option<Uuid>,
    #[serde(default)]
    resource_id: Option<String>,
}

/// Subscribes to `aegis.org.*.events.agents` and drops active `ControlStream`s on revocation.
pub async fn spawn_revocation_listener(
    nats_client: async_nats::Client,
    streams: ActiveControlStreams,
) -> Result<tokio::task::JoinHandle<()>, crate::error::BackendError> {
    use futures::StreamExt;

    let mut sub = nats_client
        .subscribe("aegis.org.*.events.agents")
        .await
        .map_err(|e| {
            crate::error::BackendError::Nats(format!(
                "failed to subscribe to agent revocation events: {e}"
            ))
        })?;

    let handle = tokio::spawn(async move {
        while let Some(msg) = sub.next().await {
            if let Ok(ev) = serde_json::from_slice::<AgentRevokedEvent>(&msg.payload) {
                let is_revoked = ev.event_type.as_deref() == Some("agent.revoked")
                    || ev.status.as_deref() == Some("revoked");
                if !is_revoked {
                    continue;
                }
                let agent_id = ev.agent_id.or_else(|| {
                    ev.resource_id
                        .as_deref()
                        .and_then(|s| Uuid::parse_str(s).ok())
                });
                if let Some(agent_id) = agent_id {
                    let disconnected = streams
                        .disconnect_agent(ev.org_id, agent_id, "agent certificate revoked")
                        .await;
                    tracing::info!(
                        org_id = %ev.org_id,
                        agent_id = %agent_id,
                        disconnected,
                        "processed agent.revoked signal"
                    );
                }
            }
        }
    });

    Ok(handle)
}
