pub mod external;
pub mod internal_ca;
pub mod spiffe;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::error::BackendError;

#[derive(Debug, Clone)]
pub struct CertificateRequest {
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub csr_pem: Vec<u8>,
    pub ttl: Duration,
}

#[derive(Debug, Clone)]
pub struct IssuedCertificate {
    pub cert_pem: Vec<u8>,
    pub ca_cert_pem: Vec<u8>,
    pub serial_hex: String,
    pub fingerprint_sha256: [u8; 32],
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

#[async_trait]
pub trait CertificateIssuer: Send + Sync {
    async fn issue_agent_cert(
        &self,
        req: CertificateRequest,
    ) -> Result<IssuedCertificate, BackendError>;

    fn ca_cert_pem(&self) -> &[u8];

    fn issuer_kind(&self) -> &'static str;
}
