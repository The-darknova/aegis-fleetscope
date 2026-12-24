pub mod control_stream;
pub mod enroll;
pub mod renew;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use aegis_database::PgPool;
use aegis_proto::aegis::v1::agent_service_server::AgentService;
use aegis_proto::aegis::v1::{
    EnrollRequest, EnrollResponse, RenewCertificateRequest, RenewCertificateResponse, ServerMessage,
};
use futures::Stream;
use tokio::sync::{mpsc, RwLock};
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;

use crate::crypto::remediation_signer::RemediationSigner;
use crate::error::BackendError;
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
        let removed = {
            let mut guard = self.inner.write().await;
            guard.remove(&(org_id, agent_id))
        };
        if let Some(entry) = removed {
            let _ = entry
                .tx
                .send(Err(Status::permission_denied(reason.to_string())))
                .await;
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
}

impl AgentGrpcService {
    pub fn new(
        pool: PgPool,
        issuer: Arc<dyn CertificateIssuer>,
        remediation_signer: Arc<RemediationSigner>,
        agent_cert_ttl_days: u32,
        streams: ActiveControlStreams,
    ) -> Self {
        Self {
            pool,
            issuer,
            remediation_signer,
            agent_cert_ttl_days,
            streams,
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
