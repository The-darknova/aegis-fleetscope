pub mod auth_interceptor;
pub mod control_stream;
pub mod enroll;
pub mod renew;
pub mod tls;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use aegis_database::PgPool;
use aegis_proto::aegis::v1::agent_service_server::{AgentService, AgentServiceServer};
use aegis_proto::aegis::v1::{
    EnrollRequest, EnrollResponse, RenewCertificateRequest, RenewCertificateResponse, ServerMessage,
};
use futures::Stream;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, RwLock};
use tonic::transport::Server;
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;

use crate::crypto::remediation_signer::RemediationSigner;
use crate::error::BackendError;
use crate::nats::NatsPublisher;
use crate::pki::CertificateIssuer;

/// Authenticated agent identity derived exclusively from a verified mTLS client certificate.
#[derive(Debug, Clone)]
pub struct VerifiedAgentCert {
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub serial_hex: String,
    pub fingerprint_sha256: [u8; 32],
}

#[derive(Clone)]
struct StreamEntry {
    connection_id: Uuid,
    tx: mpsc::Sender<Result<ServerMessage, Status>>,
}

/// Thread-safe registry of live ControlStream sessions keyed by `(org_id, agent_id)`.
#[derive(Clone, Default)]
pub struct ActiveControlStreams {
    inner: Arc<RwLock<HashMap<(Uuid, Uuid), StreamEntry>>>,
}

impl ActiveControlStreams {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
    ) -> (Uuid, mpsc::Receiver<Result<ServerMessage, Status>>) {
        let (tx, rx) = mpsc::channel(128);
        let connection_id = Uuid::new_v4();
        let mut guard = self.inner.write().await;
        if let Some(prev) = guard.insert((org_id, agent_id), StreamEntry { connection_id, tx }) {
            let _ = prev.tx.try_send(Err(Status::aborted(
                "superseded by newer ControlStream connection",
            )));
        }
        (connection_id, rx)
    }

    pub async fn unregister_if_match(&self, org_id: Uuid, agent_id: Uuid, connection_id: Uuid) {
        let mut guard = self.inner.write().await;
        if let Some(entry) = guard.get(&(org_id, agent_id)) {
            if entry.connection_id == connection_id {
                guard.remove(&(org_id, agent_id));
            }
        }
    }

    pub async fn send_to_agent(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
        msg: ServerMessage,
    ) -> Result<(), BackendError> {
        let entry = {
            let guard = self.inner.read().await;
            guard.get(&(org_id, agent_id)).cloned()
        };
        let entry = entry.ok_or_else(|| {
            BackendError::NotFound(format!(
                "agent {agent_id} is not connected to ControlStream"
            ))
        })?;
        entry
            .tx
            .send(Ok(msg))
            .await
            .map_err(|_| BackendError::Internal("agent ControlStream channel closed".to_string()))
    }

    pub async fn disconnect_agent(&self, org_id: Uuid, agent_id: Uuid, reason: &str) -> bool {
        self.disconnect_agent_with_status(org_id, agent_id, Status::permission_denied(reason))
            .await
    }

    pub async fn disconnect_agent_with_status(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
        status: Status,
    ) -> bool {
        let removed = {
            let mut guard = self.inner.write().await;
            guard.remove(&(org_id, agent_id))
        };
        if let Some(entry) = removed {
            let _ = entry.tx.send(Err(status)).await;
            true
        } else {
            false
        }
    }

    pub async fn active_count(&self) -> usize {
        self.inner.read().await.len()
    }
}

#[derive(Clone)]
pub struct AgentGrpcService {
    pub pool: PgPool,
    pub issuer: Arc<dyn CertificateIssuer>,
    pub remediation_signer: Arc<RemediationSigner>,
    pub agent_cert_ttl_days: u32,
    pub streams: ActiveControlStreams,
    pub nats_publisher: NatsPublisher,
}

impl AgentGrpcService {
    pub fn new(
        pool: PgPool,
        issuer: Arc<dyn CertificateIssuer>,
        remediation_signer: Arc<RemediationSigner>,
        agent_cert_ttl_days: u32,
        streams: ActiveControlStreams,
        nats_publisher: NatsPublisher,
    ) -> Self {
        Self {
            pool,
            issuer,
            remediation_signer,
            agent_cert_ttl_days,
            streams,
            nats_publisher,
        }
    }
}

pub fn extract_verified_agent<T>(req: &Request<T>) -> Result<VerifiedAgentCert, Status> {
    req.extensions()
        .get::<VerifiedAgentCert>()
        .cloned()
        .ok_or_else(|| Status::unauthenticated("valid client mTLS certificate is required"))
}

#[tonic::async_trait]
impl AgentService for AgentGrpcService {
    type ControlStreamStream =
        Pin<Box<dyn Stream<Item = Result<ServerMessage, Status>> + Send + 'static>>;

    async fn enroll(
        &self,
        request: Request<EnrollRequest>,
    ) -> Result<Response<EnrollResponse>, Status> {
        enroll::handle_enroll(self, request).await
    }

    async fn renew_certificate(
        &self,
        request: Request<RenewCertificateRequest>,
    ) -> Result<Response<RenewCertificateResponse>, Status> {
        renew::handle_renew(self, request).await
    }

    async fn control_stream(
        &self,
        request: Request<Streaming<aegis_proto::aegis::v1::AgentMessage>>,
    ) -> Result<Response<Self::ControlStreamStream>, Status> {
        control_stream::handle_control_stream(self, request).await
    }
}

/// Serves `AgentService` over a single-port TLS 1.3 mTLS listener with async revocation checks.
pub async fn serve_grpc_mtls(
    listener: TcpListener,
    tls_config: Arc<rustls::ServerConfig>,
    service: AgentGrpcService,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), BackendError> {
    let pool = service.pool.clone();
    let incoming = tls::incoming_mtls_stream(listener, tls_config, shutdown_rx.clone());
    let mut shutdown_wait = shutdown_rx;

    Server::builder()
        .layer(auth_interceptor::MtlsAuthLayer::new(pool))
        .add_service(AgentServiceServer::new(service))
        .serve_with_incoming_shutdown(incoming, async move {
            let _ = shutdown_wait.wait_for(|v| *v).await;
        })
        .await
        .map_err(|e| BackendError::Internal(format!("gRPC server exited with error: {e}")))
}
