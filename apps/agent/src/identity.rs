use std::io::Cursor;
use std::sync::Arc;

use aegis_proto::aegis::v1::agent_service_client::AgentServiceClient;
use aegis_proto::aegis::v1::{EnrollRequest, HostMetadata};
use aegis_proto::parse_spiffe_uri;
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use uuid::Uuid;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::*;

use crate::config::{AgentConfig, EnrollmentMode};
use crate::storage::{
    AgentStorage, PersistedAgentState, PersistedIdentity, StorageError, StoredSigningKey,
};

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("CSR/key generation failed: {0}")]
    Keygen(String),

    #[error("TLS configuration error: {0}")]
    Tls(String),

    #[error("gRPC transport error: {0}")]
    Transport(#[from] tonic::transport::Error),

    #[error("gRPC status error: {0}")]
    Status(#[from] tonic::Status),

    #[error("invalid identity/certificate data: {0}")]
    InvalidData(String),
}

/// Generates a local ECDSA P-256 keypair and PKCS#10 CSR PEM without exposing the private key.
pub fn generate_keypair_and_csr(common_name: &str) -> Result<(Vec<u8>, Vec<u8>), IdentityError> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| IdentityError::Keygen(format!("generate ECDSA P-256 keypair: {e}")))?;

    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);

    let csr = params
        .serialize_request(&key_pair)
        .map_err(|e| IdentityError::Keygen(format!("serialize PKCS#10 CSR: {e}")))?;
    let csr_pem = csr
        .pem()
        .map_err(|e| IdentityError::Keygen(format!("encode CSR PEM: {e}")))?;

    Ok((key_pair.serialize_pem().into_bytes(), csr_pem.into_bytes()))
}

/// Builds a TLS 1.3-only `rustls::ClientConfig` pinned to the provided CA certificate.
pub fn build_tls13_client_config(
    ca_cert_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
) -> Result<Arc<rustls::ClientConfig>, IdentityError> {
    // Use ring consistently with backend TLS stack.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut root_store = RootCertStore::empty();
    let mut ca_reader = Cursor::new(ca_cert_pem);
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| IdentityError::Tls(format!("parse CA cert PEM: {e}")))?;
    if ca_certs.is_empty() {
        return Err(IdentityError::Tls(
            "CA cert PEM contains no certificates".to_string(),
        ));
    }
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| IdentityError::Tls(format!("add CA cert to root store: {e}")))?;
    }

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| IdentityError::Tls(format!("configure TLS 1.3 client versions: {e}")))?
        .with_root_certificates(root_store);

    let mut cfg = match client_identity {
        None => builder.with_no_client_auth(),
        Some((cert_pem, key_pem)) => {
            let mut cert_reader = Cursor::new(cert_pem);
            let cert_chain: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| IdentityError::Tls(format!("parse client cert PEM: {e}")))?;
            if cert_chain.is_empty() {
                return Err(IdentityError::Tls(
                    "client cert PEM contains no certificates".to_string(),
                ));
            }
            let mut key_reader = Cursor::new(key_pem);
            let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
                .map_err(|e| IdentityError::Tls(format!("parse client key PEM: {e}")))?
                .ok_or_else(|| {
                    IdentityError::Tls("client key PEM contains no private key".to_string())
                })?;
            builder
                .with_client_auth_cert(cert_chain, key)
                .map_err(|e| IdentityError::Tls(format!("configure client mTLS cert/key: {e}")))?
        }
    };

    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

/// Connects a Tonic `Channel` using TLS 1.3 (either server-auth only for Enroll, or mTLS).
pub async fn connect_tls13_channel(
    server_endpoint: &str,
    server_domain_override: Option<&str>,
    ca_cert_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
) -> Result<Channel, IdentityError> {
    let uri: Uri = server_endpoint
        .parse()
        .map_err(|e| IdentityError::Tls(format!("invalid server_endpoint URI: {e}")))?;
    let host = uri
        .host()
        .ok_or_else(|| IdentityError::Tls("server_endpoint missing host".to_string()))?
        .to_string();
    let port = uri.port_u16().unwrap_or(443);

    let tls_host = server_domain_override.unwrap_or(&host).to_string();
    let server_name = ServerName::try_from(tls_host.clone())
        .map_err(|e| IdentityError::Tls(format!("invalid TLS server name '{tls_host}': {e}")))?;

    let tls_cfg = build_tls13_client_config(ca_cert_pem, client_identity)?;
    let connector = TlsConnector::from(tls_cfg);

    let endpoint = Endpoint::from_shared(server_endpoint.to_string())?;
    let channel = endpoint
        .connect_with_connector(service_fn(move |_: Uri| {
            let connector = connector.clone();
            let host = host.clone();
            let server_name = server_name.clone();
            async move {
                let tcp = TcpStream::connect((host.as_str(), port)).await?;
                let tls = connector.connect(server_name, tcp).await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            }
        }))
        .await?;

    Ok(channel)
}

/// Loads an already-enrolled/external identity or performs token-based CSR enrollment.
pub async fn ensure_enrolled(
    cfg: &AgentConfig,
    storage: &AgentStorage,
    host_meta: HostMetadata,
) -> Result<PersistedAgentState, IdentityError> {
    if let Some(existing) = storage.load_if_enrolled()? {
        return Ok(existing);
    }

    match cfg.enrollment_mode {
        EnrollmentMode::External => load_external_identity(cfg, storage),
        EnrollmentMode::Token => {
            let token = cfg
                .enrollment_token
                .as_deref()
                .filter(|t| !t.trim().is_empty())
                .ok_or_else(|| {
                    IdentityError::InvalidData(
                        "enrollment_token is required when agent is not yet enrolled".to_string(),
                    )
                })?;

            let ca_cert_pem = std::fs::read(&cfg.ca_cert_path)?;
            let cn = if host_meta.hostname.is_empty() {
                "aegis-agent"
            } else {
                &host_meta.hostname
            };
            let (key_pem, csr_pem) = generate_keypair_and_csr(cn)?;

            let channel = connect_tls13_channel(
                &cfg.server_endpoint,
                cfg.server_domain_override.as_deref(),
                &ca_cert_pem,
                None,
            )
            .await?;

            let mut client = AgentServiceClient::new(channel);
            let resp = client
                .enroll(EnrollRequest {
                    enrollment_token: token.to_string(),
                    csr_pem,
                    host: Some(host_meta),
                })
                .await?
                .into_inner();

            let org_id = Uuid::parse_str(&resp.org_id).map_err(|e| {
                IdentityError::InvalidData(format!("invalid org_id from Enroll: {e}"))
            })?;
            let agent_id = Uuid::parse_str(&resp.agent_id).map_err(|e| {
                IdentityError::InvalidData(format!("invalid agent_id from Enroll: {e}"))
            })?;

            let state = PersistedAgentState {
                identity: PersistedIdentity {
                    org_id,
                    agent_id,
                    not_after_rfc3339: resp.not_after_rfc3339,
                },
                client_cert_pem: resp.client_cert_pem,
                client_key_pem: key_pem,
                ca_cert_pem: resp.ca_cert_pem,
                remediation_public_keys: resp
                    .remediation_public_keys
                    .iter()
                    .map(StoredSigningKey::from_proto)
                    .collect(),
            };

            storage.save_all(&state)?;
            Ok(state)
        }
    }
}

fn load_external_identity(
    cfg: &AgentConfig,
    storage: &AgentStorage,
) -> Result<PersistedAgentState, IdentityError> {
    let cert_path = cfg.external_client_cert_path.as_ref().ok_or_else(|| {
        IdentityError::InvalidData("external_client_cert_path missing".to_string())
    })?;
    let key_path = cfg.external_client_key_path.as_ref().ok_or_else(|| {
        IdentityError::InvalidData("external_client_key_path missing".to_string())
    })?;

    let client_cert_pem = std::fs::read(cert_path)?;
    let client_key_pem = std::fs::read(key_path)?;
    let ca_cert_pem = std::fs::read(&cfg.ca_cert_path)?;

    let (_, pem) = parse_x509_pem(&client_cert_pem)
        .map_err(|e| IdentityError::InvalidData(format!("parse external cert PEM: {e}")))?;
    let (_, cert) = X509Certificate::from_der(&pem.contents)
        .map_err(|e| IdentityError::InvalidData(format!("parse external cert DER: {e}")))?;

    let san = cert
        .subject_alternative_name()
        .map_err(|e| IdentityError::InvalidData(format!("external cert SAN error: {e}")))?
        .ok_or_else(|| IdentityError::InvalidData("external cert missing SAN".to_string()))?;

    let spiffe = san
        .value
        .general_names
        .iter()
        .find_map(|gn| match gn {
            GeneralName::URI(uri) if uri.starts_with("spiffe://") => Some(parse_spiffe_uri(uri)),
            _ => None,
        })
        .ok_or_else(|| {
            IdentityError::InvalidData("external cert missing SPIFFE SAN URI".to_string())
        })?
        .map_err(|e| IdentityError::InvalidData(format!("invalid SPIFFE SAN: {e}")))?;

    let not_after_dt = chrono::DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
        .ok_or_else(|| {
        IdentityError::InvalidData("invalid external cert notAfter".to_string())
    })?;

    let state = PersistedAgentState {
        identity: PersistedIdentity {
            org_id: spiffe.org_id,
            agent_id: spiffe.agent_id,
            not_after_rfc3339: not_after_dt.to_rfc3339(),
        },
        client_cert_pem,
        client_key_pem,
        ca_cert_pem,
        remediation_public_keys: Vec::new(),
    };
    storage.save_all(&state)?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, IsCa};
    use x509_parser::certification_request::X509CertificationRequest;

    #[test]
    fn generates_ecdsa_p256_keypair_and_valid_pkcs10_csr() {
        let (key_pem, csr_pem) = generate_keypair_and_csr("node-01").expect("generate keypair+CSR");

        let key_str = std::str::from_utf8(&key_pem).expect("key UTF-8");
        assert!(key_str.contains("BEGIN PRIVATE KEY"));

        let (_, pem) = parse_x509_pem(&csr_pem).expect("parse CSR PEM");
        assert_eq!(pem.label, "CERTIFICATE REQUEST");

        let (_, csr) = X509CertificationRequest::from_der(&pem.contents).expect("parse CSR DER");
        csr.verify_signature()
            .expect("CSR proof-of-possession signature must verify");
        assert!(!csr.certification_request_info.subject_pki.raw.is_empty());
    }

    #[test]
    fn builds_tls13_client_config_with_pinned_ca() {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let cfg = build_tls13_client_config(ca_cert.pem().as_bytes(), None)
            .expect("TLS 1.3 client config");
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec()]);
    }
}
