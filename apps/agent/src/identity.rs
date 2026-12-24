use std::io::Cursor;
use std::sync::Arc;

use aegis_proto::aegis::v1::agent_service_client::AgentServiceClient;
use aegis_proto::aegis::v1::{EnrollRequest, HostMetadata, RenewCertificateRequest};
use aegis_proto::parse_spiffe_uri;
use chrono::{DateTime, Utc};
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::watch;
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

    let transport_uri = format!("http://{host}:{port}");
    let endpoint = Endpoint::from_shared(transport_uri)?.origin(uri);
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

/// Validates a persisted (or externally loaded) agent state: CA/cert/key consistency,
/// SPIFFE SAN identity match, and non-expiration.
pub fn validate_persisted_state(state: &PersistedAgentState) -> Result<(), IdentityError> {
    // Verify CA cert, client cert chain, and matching client private key via rustls.
    let _ = build_tls13_client_config(
        &state.ca_cert_pem,
        Some((&state.client_cert_pem, &state.client_key_pem)),
    )?;

    let (_, pem) = parse_x509_pem(&state.client_cert_pem)
        .map_err(|e| IdentityError::InvalidData(format!("parse client cert PEM: {e}")))?;
    let (_, cert) = X509Certificate::from_der(&pem.contents)
        .map_err(|e| IdentityError::InvalidData(format!("parse client cert DER: {e}")))?;

    let not_after = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
        .ok_or_else(|| IdentityError::InvalidData("invalid client cert notAfter".to_string()))?;
    if not_after <= Utc::now() {
        return Err(IdentityError::InvalidData(
            "persisted client certificate is expired".to_string(),
        ));
    }

    let san = cert
        .subject_alternative_name()
        .map_err(|e| IdentityError::InvalidData(format!("client cert SAN error: {e}")))?
        .ok_or_else(|| IdentityError::InvalidData("client cert missing SAN".to_string()))?;

    let mut spiffe_ids = Vec::new();
    for gn in &san.value.general_names {
        if let GeneralName::URI(uri) = gn {
            if uri.starts_with("spiffe://") {
                let parsed = parse_spiffe_uri(uri)
                    .map_err(|e| IdentityError::InvalidData(format!("invalid SPIFFE SAN: {e}")))?;
                spiffe_ids.push(parsed);
            }
        }
    }

    if spiffe_ids.len() != 1 {
        return Err(IdentityError::InvalidData(format!(
            "client cert must contain exactly 1 SPIFFE SAN URI, found {}",
            spiffe_ids.len()
        )));
    }

    let spiffe = spiffe_ids[0];
    if spiffe.org_id != state.identity.org_id || spiffe.agent_id != state.identity.agent_id {
        return Err(IdentityError::InvalidData(format!(
            "client cert SPIFFE identity ({}/{}) does not match persisted identity ({}/{})",
            spiffe.org_id, spiffe.agent_id, state.identity.org_id, state.identity.agent_id
        )));
    }

    Ok(())
}

/// Loads an already-enrolled/external identity or performs token-based CSR enrollment.
pub async fn ensure_enrolled(
    cfg: &AgentConfig,
    storage: &AgentStorage,
    host_meta: HostMetadata,
) -> Result<PersistedAgentState, IdentityError> {
    let storage_clone = storage.clone();
    if let Some(existing) = tokio::task::spawn_blocking(
        move || -> Result<Option<PersistedAgentState>, IdentityError> {
            let loaded = storage_clone.load_if_enrolled()?;
            if let Some(ref state) = loaded {
                validate_persisted_state(state)?;
            }
            Ok(loaded)
        },
    )
    .await
    .map_err(|e| IdentityError::InvalidData(format!("state load task panicked: {e}")))??
    {
        return Ok(existing);
    }

    match cfg.enrollment_mode {
        EnrollmentMode::External => {
            let cfg_clone = cfg.clone();
            let storage_clone = storage.clone();
            tokio::task::spawn_blocking(move || load_external_identity(&cfg_clone, &storage_clone))
                .await
                .map_err(|e| {
                    IdentityError::InvalidData(format!("external identity load panicked: {e}"))
                })?
        }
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

            let ca_path = cfg.ca_cert_path.clone();
            let cn = if host_meta.hostname.is_empty() {
                "aegis-agent".to_string()
            } else {
                host_meta.hostname.clone()
            };
            let (ca_cert_pem, key_pem, csr_pem) =
                tokio::task::spawn_blocking(move || -> Result<_, IdentityError> {
                    let ca_cert_pem = std::fs::read(&ca_path)?;
                    let (key_pem, csr_pem) = generate_keypair_and_csr(&cn)?;
                    Ok((ca_cert_pem, key_pem, csr_pem))
                })
                .await
                .map_err(|e| IdentityError::Keygen(format!("CSR task panicked: {e}")))??;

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

            let storage_clone = storage.clone();
            let state_to_save = state.clone();
            tokio::task::spawn_blocking(move || -> Result<(), IdentityError> {
                validate_persisted_state(&state_to_save)?;
                storage_clone.save_all(&state_to_save)?;
                Ok(())
            })
            .await
            .map_err(|e| IdentityError::InvalidData(format!("save state panicked: {e}")))??;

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
    validate_persisted_state(&state)?;
    storage.save_all(&state)?;
    Ok(state)
}

/// Extracts `(not_before, not_after)` from a PEM-encoded X.509 certificate.
pub fn cert_validity_window_from_pem(
    cert_pem: &[u8],
) -> Result<(DateTime<Utc>, DateTime<Utc>), IdentityError> {
    let (_, pem) = parse_x509_pem(cert_pem)
        .map_err(|e| IdentityError::InvalidData(format!("parse cert PEM: {e}")))?;
    let (_, cert) = X509Certificate::from_der(&pem.contents)
        .map_err(|e| IdentityError::InvalidData(format!("parse cert DER: {e}")))?;

    let not_before = DateTime::from_timestamp(cert.validity().not_before.timestamp(), 0)
        .ok_or_else(|| IdentityError::InvalidData("invalid cert notBefore".to_string()))?;
    let not_after = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)
        .ok_or_else(|| IdentityError::InvalidData("invalid cert notAfter".to_string()))?;

    Ok((not_before, not_after))
}

/// Computes the duration to wait until 70% of the certificate's lifetime has elapsed.
pub fn compute_renewal_delay(
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    now: DateTime<Utc>,
) -> std::time::Duration {
    let total_ms = (not_after - not_before).num_milliseconds();
    if total_ms <= 0 {
        return std::time::Duration::ZERO;
    }

    let elapsed_target_ms = (total_ms.saturating_mul(7)) / 10;
    let renew_at = not_before + chrono::Duration::milliseconds(elapsed_target_ms);
    if now >= renew_at {
        return std::time::Duration::ZERO;
    }

    (renew_at - now)
        .to_std()
        .unwrap_or(std::time::Duration::ZERO)
}

/// Rotates keypair + CSR over mTLS `RenewCertificate` and atomically persists rotated cert + keys.
pub async fn renew_certificate_once(
    cfg: &AgentConfig,
    storage: &AgentStorage,
    current: &PersistedAgentState,
    hostname: &str,
) -> Result<PersistedAgentState, IdentityError> {
    let hostname_owned = hostname.to_string();
    let (new_key_pem, csr_pem) =
        tokio::task::spawn_blocking(move || generate_keypair_and_csr(&hostname_owned))
            .await
            .map_err(|e| IdentityError::Keygen(format!("CSR task panicked: {e}")))??;
    let channel = connect_tls13_channel(
        &cfg.server_endpoint,
        cfg.server_domain_override.as_deref(),
        &current.ca_cert_pem,
        Some((&current.client_cert_pem, &current.client_key_pem)),
    )
    .await?;

    let mut client = AgentServiceClient::new(channel);
    let resp = client
        .renew_certificate(RenewCertificateRequest { csr_pem })
        .await?
        .into_inner();

    let new_state = PersistedAgentState {
        identity: PersistedIdentity {
            org_id: current.identity.org_id,
            agent_id: current.identity.agent_id,
            not_after_rfc3339: resp.not_after_rfc3339,
        },
        client_cert_pem: resp.client_cert_pem,
        client_key_pem: new_key_pem,
        ca_cert_pem: resp.ca_cert_pem,
        remediation_public_keys: resp
            .remediation_public_keys
            .iter()
            .map(StoredSigningKey::from_proto)
            .collect(),
    };

    let storage_clone = storage.clone();
    let state_to_save = new_state.clone();
    tokio::task::spawn_blocking(move || -> Result<(), IdentityError> {
        validate_persisted_state(&state_to_save)?;
        storage_clone.save_all(&state_to_save)?;
        Ok(())
    })
    .await
    .map_err(|e| IdentityError::InvalidData(format!("save renewed state panicked: {e}")))??;
    Ok(new_state)
}

/// Spawns the background certificate renewal actor scheduling rotation at 70% cert lifetime.
pub fn spawn_renewal_actor(
    cfg: AgentConfig,
    storage: AgentStorage,
    state_tx: watch::Sender<PersistedAgentState>,
    hostname: String,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }

            let current = state_tx.borrow().clone();
            let wait_duration = match cert_validity_window_from_pem(&current.client_cert_pem) {
                Ok((nb, na)) => compute_renewal_delay(nb, na, Utc::now()),
                Err(err) => {
                    tracing::warn!(error = %err, "failed to parse cert validity; retrying in 60s");
                    std::time::Duration::from_secs(60)
                }
            };

            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(wait_duration) => {
                    match cfg.enrollment_mode {
                        EnrollmentMode::External => {
                            let cfg_clone = cfg.clone();
                            let storage_clone = storage.clone();
                            if let Ok(Ok(reloaded)) = tokio::task::spawn_blocking(move || {
                                load_external_identity(&cfg_clone, &storage_clone)
                            })
                            .await
                            {
                                let _ = state_tx.send(reloaded);
                            }
                            // Check external files periodically rather than busy-looping when near 70%
                            tokio::time::sleep(std::time::Duration::from_secs(300)).await;
                        }
                        EnrollmentMode::Token => {
                            match renew_certificate_once(&cfg, &storage, &current, &hostname).await {
                                Ok(new_state) => {
                                    tracing::info!(
                                        org_id = %new_state.identity.org_id,
                                        agent_id = %new_state.identity.agent_id,
                                        not_after = %new_state.identity.not_after_rfc3339,
                                        "proactively renewed mTLS agent certificate at 70% lifetime"
                                    );
                                    let _ = state_tx.send(new_state);
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        error = %err,
                                        "proactive certificate renewal failed; retrying in 30s"
                                    );
                                    tokio::select! {
                                        _ = shutdown_rx.changed() => {}
                                        _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    })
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

    #[test]
    fn renewal_schedule_at_70_percent_elapsed() {
        let nb = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let na = nb + chrono::Duration::days(7); // 604800 secs; 70% = 423360 secs

        let delay_at_start = compute_renewal_delay(nb, na, nb);
        assert_eq!(delay_at_start.as_secs(), 423_360);

        // At 50% elapsed (3.5 days = 302400 secs), remaining to 70% is 120960 secs
        let at_half = nb + chrono::Duration::seconds(302_400);
        assert_eq!(compute_renewal_delay(nb, na, at_half).as_secs(), 120_960);

        // At 75% elapsed (near-expiry): renew immediately
        let near_expiry = nb + chrono::Duration::seconds(450_000);
        assert_eq!(
            compute_renewal_delay(nb, na, near_expiry),
            std::time::Duration::ZERO
        );

        // Already expired or invalid window: renew immediately
        let expired = na + chrono::Duration::hours(1);
        assert_eq!(
            compute_renewal_delay(nb, na, expired),
            std::time::Duration::ZERO
        );
        assert_eq!(compute_renewal_delay(na, nb, nb), std::time::Duration::ZERO);
    }

    #[test]
    fn parses_cert_validity_window_from_pem() {
        let params = CertificateParams::new(vec!["agent.local".to_string()]).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();

        let (nb, na) = cert_validity_window_from_pem(cert.pem().as_bytes()).unwrap();
        assert!(na > nb);
    }

    fn mk_signed_test_state(
        org_id: Uuid,
        agent_id: Uuid,
        san_org: Uuid,
        san_agent: Uuid,
        not_before_offset: chrono::Duration,
        not_after_offset: chrono::Duration,
    ) -> PersistedAgentState {
        use aegis_proto::build_spiffe_uri;
        use rcgen::{Ia5String, SanType};

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params = CertificateParams::default();
        leaf_params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from(build_spiffe_uri(san_org, san_agent)).unwrap(),
        )];
        let now = Utc::now();
        let nb = now + not_before_offset;
        let na = now + not_after_offset;
        leaf_params.not_before =
            ::time::OffsetDateTime::from_unix_timestamp(nb.timestamp()).unwrap();
        leaf_params.not_after =
            ::time::OffsetDateTime::from_unix_timestamp(na.timestamp()).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        PersistedAgentState {
            identity: PersistedIdentity {
                org_id,
                agent_id,
                not_after_rfc3339: na.to_rfc3339(),
            },
            client_cert_pem: leaf_cert.pem().into_bytes(),
            client_key_pem: leaf_key.serialize_pem().into_bytes(),
            ca_cert_pem: ca_cert.pem().into_bytes(),
            remediation_public_keys: Vec::new(),
        }
    }

    #[test]
    fn validate_persisted_state_accepts_valid_and_rejects_corrupt_mismatched_or_expired() {
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();

        let valid = mk_signed_test_state(
            org_id,
            agent_id,
            org_id,
            agent_id,
            chrono::Duration::minutes(-5),
            chrono::Duration::days(7),
        );
        validate_persisted_state(&valid).expect("valid state passes");

        // Corrupt cert PEM
        let mut corrupt_cert = valid.clone();
        corrupt_cert.client_cert_pem = b"NOT A CERT".to_vec();
        assert!(validate_persisted_state(&corrupt_cert).is_err());

        // Corrupt CA PEM
        let mut corrupt_ca = valid.clone();
        corrupt_ca.ca_cert_pem = b"NOT A CA".to_vec();
        assert!(validate_persisted_state(&corrupt_ca).is_err());

        // Mismatched private key
        let mut wrong_key = valid.clone();
        wrong_key.client_key_pem = KeyPair::generate().unwrap().serialize_pem().into_bytes();
        assert!(validate_persisted_state(&wrong_key).is_err());

        // Mismatched SPIFFE SAN
        let mismatched = mk_signed_test_state(
            org_id,
            agent_id,
            Uuid::new_v4(),
            agent_id,
            chrono::Duration::minutes(-5),
            chrono::Duration::days(7),
        );
        let err = validate_persisted_state(&mismatched).unwrap_err();
        assert!(err
            .to_string()
            .contains("does not match persisted identity"));

        // Expired client certificate
        let expired = mk_signed_test_state(
            org_id,
            agent_id,
            org_id,
            agent_id,
            chrono::Duration::days(-10),
            chrono::Duration::hours(-1),
        );
        let err = validate_persisted_state(&expired).unwrap_err();
        assert!(err.to_string().contains("expired"));
    }
}
