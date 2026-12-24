use async_trait::async_trait;

use crate::error::BackendError;
use crate::pki::internal_ca::verify_csr_and_extract_spki;
use crate::pki::{CertificateIssuer, CertificateRequest, IssuedCertificate};

/// External PKI adapter for deployments using cert-manager / Vault / pre-provisioned mTLS.
#[derive(Debug, Clone)]
pub struct ExternalPkiIssuer {
    ca_cert_pem: Vec<u8>,
}

impl ExternalPkiIssuer {
    pub fn new(ca_cert_pem: Vec<u8>) -> Self {
        Self { ca_cert_pem }
    }
}

#[async_trait]
impl CertificateIssuer for ExternalPkiIssuer {
    async fn issue_agent_cert(
        &self,
        req: CertificateRequest,
    ) -> Result<IssuedCertificate, BackendError> {
        let _spki = verify_csr_and_extract_spki(&req.csr_pem)?;
        Err(BackendError::Pki(
            "external PKI mode does not sign CSRs via InternalCaIssuer; configure pre-provisioned agent certs or an external signer integration".to_string(),
        ))
    }

    fn ca_cert_pem(&self) -> &[u8] {
        &self.ca_cert_pem
    }

    fn issuer_kind(&self) -> &'static str {
        "external_pki"
    }
}
