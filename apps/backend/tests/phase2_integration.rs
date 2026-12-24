use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aegis_backend::crypto::remediation_signer::RemediationSigner;
use aegis_backend::error::BackendError;
use aegis_backend::grpc::auth_interceptor::spawn_revocation_listener;
use aegis_backend::grpc::tls::build_mtls_server_config;
use aegis_backend::grpc::{serve_grpc_mtls, ActiveControlStreams, AgentGrpcService};
use aegis_backend::nats::{provision_streams, NatsPublisher};
use aegis_backend::pki::internal_ca::InternalCaIssuer;
use aegis_backend::pki::spiffe::parse_agent_client_cert_der;
use aegis_backend::worker::chunk_assembler::AssembledScan;
use aegis_backend::worker::{run_scans_worker, ScanIngestHandler};
use aegis_database::{
    app_pool, migrate, migrator_pool, with_tenant_tx, DatabaseError, OrgRole, PgPool, TenantContext,
};
use aegis_proto::aegis::v1::agent_message::Payload as AgentPayload;
use aegis_proto::aegis::v1::agent_service_client::AgentServiceClient;
use aegis_proto::aegis::v1::{
    AgentMessage, EnrollRequest, Heartbeat, HostMetadata, RenewCertificateRequest, ScanResultChunk,
};
use aegis_proto::build_spiffe_uri;
use async_nats::jetstream;
use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, Ia5String, IsCa, KeyPair,
    SanType,
};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};
use testcontainers::core::{ContainerAsync, IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use testcontainers_modules::postgres::Postgres as PostgresImage;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Mutex, Notify};
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Code;
use uuid::Uuid;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer;

const INIT_ROLES_SQL: &str = include_str!("../../../deploy/compose/init-roles.sql");

#[derive(Debug, Clone)]
struct RecordedFailure {
    org_id: Uuid,
    agent_id: Uuid,
    scan_job_id: Uuid,
    engine: String,
    reason: String,
}

#[derive(Default)]
struct RecordingScanHandler {
    assembled: Mutex<Vec<AssembledScan>>,
    failed: Mutex<Vec<RecordedFailure>>,
    notify: Notify,
}

#[async_trait]
impl ScanIngestHandler for RecordingScanHandler {
    async fn on_scan_assembled(&self, scan: AssembledScan) -> Result<(), BackendError> {
        self.assembled.lock().await.push(scan);
        self.notify.notify_waiters();
        Ok(())
    }

    async fn on_scan_failed(
        &self,
        org_id: Uuid,
        agent_id: Uuid,
        scan_job_id: Uuid,
        engine: &str,
        reason: &str,
    ) -> Result<(), BackendError> {
        self.failed.lock().await.push(RecordedFailure {
            org_id,
            agent_id,
            scan_job_id,
            engine: engine.to_string(),
            reason: reason.to_string(),
        });
        self.notify.notify_waiters();
        Ok(())
    }
}

impl RecordingScanHandler {
    async fn wait_for_assembled(&self, scan_job_id: Uuid) -> AssembledScan {
        let deadline = tokio::time::sleep(Duration::from_secs(15));
        tokio::pin!(deadline);
        loop {
            {
                let guard = self.assembled.lock().await;
                if let Some(found) = guard.iter().find(|s| s.scan_job_id == scan_job_id) {
                    return found.clone();
                }
            }
            tokio::select! {
                _ = &mut deadline => panic!("timed out waiting for assembled scan {scan_job_id}"),
                _ = self.notify.notified() => {}
            }
        }
    }

    async fn wait_for_failure(&self, scan_job_id: Uuid) -> RecordedFailure {
        let deadline = tokio::time::sleep(Duration::from_secs(15));
        tokio::pin!(deadline);
        loop {
            {
                let guard = self.failed.lock().await;
                if let Some(found) = guard.iter().find(|f| f.scan_job_id == scan_job_id) {
                    return found.clone();
                }
            }
            tokio::select! {
                _ = &mut deadline => panic!("timed out waiting for failed scan {scan_job_id}"),
                _ = self.notify.notified() => {}
            }
        }
    }
}

struct TestPki {
    ca_cert_pem: Vec<u8>,
    ca_key_pem: String,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    remediation_signer: Arc<RemediationSigner>,
}

fn generate_test_pki() -> TestPki {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Aegis Phase2 Test Root CA");
    let ca_key = KeyPair::generate().expect("CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");

    let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).expect("srv params");
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    srv_params.is_ca = IsCa::ExplicitNoCa;
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().expect("server key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .expect("sign server cert");

    let sk = SigningKey::generate(&mut OsRng);
    let sk_pem = sk
        .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .expect("encode ed25519 key")
        .to_string();
    let signer = RemediationSigner::from_pkcs8_pem("phase2-test-v1", &sk_pem)
        .expect("create remediation signer");

    TestPki {
        ca_cert_pem: ca_cert.pem().into_bytes(),
        ca_key_pem: ca_key.serialize_pem(),
        server_cert_pem: srv_cert.pem().into_bytes(),
        server_key_pem: srv_key.serialize_pem().into_bytes(),
        remediation_signer: Arc::new(signer),
    }
}

fn build_csr(spoofed_sans: bool) -> (Vec<u8>, String) {
    let mut params = if spoofed_sans {
        CertificateParams::new(vec!["evil.spoofed.example.com".to_string()]).unwrap()
    } else {
        CertificateParams::default()
    };
    if spoofed_sans {
        params
            .distinguished_name
            .push(DnType::CommonName, "spoofed-agent");
        let victim_spiffe =
            Ia5String::try_from(build_spiffe_uri(Uuid::new_v4(), Uuid::new_v4())).unwrap();
        params.subject_alt_names.push(SanType::URI(victim_spiffe));
    }
    let key = KeyPair::generate().expect("agent keypair");
    let csr = params.serialize_request(&key).expect("serialize CSR");
    (csr.pem().unwrap().into_bytes(), key.serialize_pem())
}

fn encode_csr_pem(der: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 63) as usize] as char);
        b64.push(TABLE[((n >> 12) & 63) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    format!("-----BEGIN CERTIFICATE REQUEST-----\n{b64}\n-----END CERTIFICATE REQUEST-----\n")
        .into_bytes()
}

fn build_tampered_csr_pem() -> Vec<u8> {
    let params = CertificateParams::default();
    let key = KeyPair::generate().expect("tampered key");
    let csr = params.serialize_request(&key).expect("serialize CSR");
    let mut der = csr.der().to_vec();
    let idx = der.len() - 5;
    der[idx] ^= 0xFF;
    encode_csr_pem(&der)
}

fn generate_expired_client_cert(
    ca_cert_pem: &[u8],
    ca_key_pem: &str,
    org_id: Uuid,
    agent_id: Uuid,
) -> (Vec<u8>, String) {
    let ca_key = KeyPair::from_pem(ca_key_pem).expect("parse CA key");
    let ca_params =
        CertificateParams::from_ca_cert_pem(std::str::from_utf8(ca_cert_pem).unwrap()).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut params = CertificateParams::default();
    params.is_ca = IsCa::ExplicitNoCa;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.subject_alt_names = vec![SanType::URI(
        Ia5String::try_from(build_spiffe_uri(org_id, agent_id)).unwrap(),
    )];
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(10);
    params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);

    let key = KeyPair::generate().expect("expired client key");
    let cert = params
        .signed_by(&key, &ca_cert, &ca_key)
        .expect("sign expired cert");
    (cert.pem().into_bytes(), key.serialize_pem())
}

async fn wait_for_pool(url: &str, max_conns: u32, is_migrator: bool) -> PgPool {
    let mut last_err = None;
    for _ in 0..60 {
        let attempt = if is_migrator {
            migrator_pool(url).await
        } else {
            app_pool(url, max_conns).await
        };
        match attempt {
            Ok(pool) => {
                if sqlx::query_scalar::<_, i32>("SELECT 1")
                    .fetch_one(&pool)
                    .await
                    .is_ok()
                {
                    return pool;
                }
            }
            Err(err) => last_err = Some(err),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("timed out waiting for Postgres pool: {last_err:?}");
}

async fn start_infra() -> (
    ContainerAsync<PostgresImage>,
    ContainerAsync<GenericImage>,
    PgPool,
    PgPool,
    async_nats::Client,
    jetstream::Context,
) {
    let pg_fut = PostgresImage::default()
        .with_db_name("aegis_fleetscope")
        .with_user("postgres")
        .with_password("postgres_dev")
        .with_init_sql(INIT_ROLES_SQL.as_bytes().to_vec())
        .with_name("timescale/timescaledb")
        .with_tag("2.17.2-pg16")
        .start();

    let nats_fut = GenericImage::new("nats", "2.10-alpine")
        .with_exposed_port(4222.tcp())
        .with_wait_for(WaitFor::message_on_stderr("Server is ready"))
        .with_cmd(["-js"])
        .start();

    let (pg_res, nats_res) = tokio::join!(pg_fut, nats_fut);
    let pg_container = pg_res.expect("start timescaledb");
    let nats_container = nats_res.expect("start nats");

    let pg_host = pg_container.get_host().await.unwrap();
    let pg_port = pg_container.get_host_port_ipv4(5432).await.unwrap();
    let migrator_url = format!(
        "postgres://aegis_migrator:aegis_migrator_dev@{pg_host}:{pg_port}/aegis_fleetscope"
    );
    let app_url =
        format!("postgres://aegis_app:aegis_app_dev@{pg_host}:{pg_port}/aegis_fleetscope");

    let migrator = wait_for_pool(&migrator_url, 5, true).await;
    migrate(&migrator).await.expect("apply migrations");
    let app = wait_for_pool(&app_url, 16, false).await;

    let nats_host = nats_container.get_host().await.unwrap();
    let nats_port = nats_container.get_host_port_ipv4(4222).await.unwrap();
    let nats_client = async_nats::connect(format!("nats://{nats_host}:{nats_port}"))
        .await
        .expect("connect nats");
    let js = jetstream::new(nats_client.clone());
    provision_streams(&js).await.expect("provision streams");

    (pg_container, nats_container, migrator, app, nats_client, js)
}

async fn connect_grpc_channel(
    addr: SocketAddr,
    ca_cert_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
) -> Result<Channel, tonic::transport::Error> {
    let mut tls = ClientTlsConfig::new()
        .domain_name("localhost")
        .ca_certificate(Certificate::from_pem(ca_cert_pem));
    if let Some((cert_pem, key_pem)) = client_identity {
        tls = tls.identity(Identity::from_pem(cert_pem, key_pem));
    }

    Endpoint::from_shared(format!("https://127.0.0.1:{}", addr.port()))
        .expect("valid endpoint URI")
        .tls_config(tls)?
        .connect()
        .await
}

fn host_meta(hostname: &str) -> HostMetadata {
    HostMetadata {
        hostname: hostname.to_string(),
        kind: "linux_host".to_string(),
        os_name: "ubuntu".to_string(),
        os_version: "24.04".to_string(),
        kernel_version: "6.8.0".to_string(),
        arch: "x86_64".to_string(),
        agent_version: "0.1.0".to_string(),
        capabilities: vec!["openscap".to_string(), "trivy".to_string()],
    }
}

#[tokio::test]
async fn phase2_pki_mtls_and_nats_ingestion_suite() {
    let (_pg, _nats, migrator, app, nats_client, js) = start_infra().await;
    let pki = generate_test_pki();

    // Seed org and admin user for token creation.
    let org_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO organizations (id, slug, name) VALUES ($1, 'phase2-org', 'Phase 2 Org')",
    )
    .bind(org_id)
    .execute(&migrator)
    .await
    .expect("seed org");
    sqlx::query(
        "INSERT INTO users (id, email, display_name, auth_provider) VALUES ($1, 'admin@phase2.test', 'Admin', 'local')",
    )
    .bind(user_id)
    .execute(&migrator)
    .await
    .expect("seed user");

    let issuer = Arc::new(
        InternalCaIssuer::from_pem(pki.ca_cert_pem.clone(), pki.ca_key_pem.clone())
            .expect("create InternalCaIssuer"),
    );
    let streams = ActiveControlStreams::new();
    let publisher = NatsPublisher::new(js.clone());
    let grpc_service = AgentGrpcService::new(
        app.clone(),
        issuer,
        Arc::clone(&pki.remediation_signer),
        7,
        streams.clone(),
        publisher,
    );

    let tls_config =
        build_mtls_server_config(&pki.ca_cert_pem, &pki.server_cert_pem, &pki.server_key_pem)
            .expect("build TLS 1.3 mTLS config");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral gRPC port");
    let grpc_addr = listener.local_addr().expect("grpc local addr");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let grpc_handle = tokio::spawn(serve_grpc_mtls(
        listener,
        tls_config,
        grpc_service,
        shutdown_rx.clone(),
    ));
    let rev_handle = spawn_revocation_listener(nats_client.clone(), streams.clone())
        .await
        .expect("spawn revocation listener");

    let scan_handler = Arc::new(RecordingScanHandler::default());
    let worker_handle = tokio::spawn(run_scans_worker(
        js.clone(),
        scan_handler.clone(),
        shutdown_rx.clone(),
    ));

    // Seed two single-use enrollment tokens under TenantContext.
    let ctx = TenantContext::for_user(org_id, user_id, OrgRole::Owner, vec![]);
    let raw_token_1 = "enroll-token-one-use-1";
    let raw_token_2 = "enroll-token-one-use-2";
    let raw_token_3 = "enroll-token-one-use-3";
    for (label, raw) in [
        ("tok-1", raw_token_1),
        ("tok-2", raw_token_2),
        ("tok-3", raw_token_3),
    ] {
        let hash = Sha256::digest(raw.as_bytes()).to_vec();
        let label = label.to_string();
        with_tenant_tx(&app, &ctx, move |tx| {
            Box::pin(async move {
                sqlx::query(
                    "INSERT INTO enrollment_tokens (org_id, label, token_hash, max_uses, expires_at, created_by)
                     VALUES ($1, $2, $3, 1, $4, $5)",
                )
                .bind(org_id)
                .bind(label)
                .bind(hash)
                .bind(Utc::now() + ChronoDuration::hours(1))
                .bind(user_id)
                .execute(&mut **tx)
                .await?;
                Ok::<(), DatabaseError>(())
            })
        })
        .await
        .expect("seed enrollment token");
    }

    // -------------------------------------------------------------------------
    // 1. CSR Enrollment (Enroll) + SAN stripping + single-use + PoP validation
    // -------------------------------------------------------------------------
    let unauth_ch = connect_grpc_channel(grpc_addr, &pki.ca_cert_pem, None)
        .await
        .expect("connect TLS 1.3 without client cert");
    let mut enroll_client = AgentServiceClient::new(unauth_ch.clone());

    // 1a. Invalid CSR PoP fails without consuming token_1
    let tampered_csr = build_tampered_csr_pem();
    let pop_err = enroll_client
        .enroll(EnrollRequest {
            enrollment_token: raw_token_1.to_string(),
            csr_pem: tampered_csr,
            host: Some(host_meta("bad-csr-host")),
        })
        .await
        .expect_err("tampered CSR PoP must fail");
    assert_eq!(pop_err.code(), Code::InvalidArgument);

    // 1b. Valid CSR (with spoofed extra DNS + SPIFFE SANs) consumes token_1 and strips spoofed SANs
    let (csr1_pem, key1_pem) = build_csr(true);
    let enroll_resp = enroll_client
        .enroll(EnrollRequest {
            enrollment_token: raw_token_1.to_string(),
            csr_pem: csr1_pem,
            host: Some(host_meta("agent-one.internal")),
        })
        .await
        .expect("Enroll with valid token_1 after failed PoP")
        .into_inner();

    let agent_1_id = Uuid::parse_str(&enroll_resp.agent_id).expect("agent_1 UUID");
    assert_eq!(enroll_resp.org_id, org_id.to_string());
    assert!(!enroll_resp.remediation_public_keys.is_empty());

    let (_, pem) = parse_x509_pem(&enroll_resp.client_cert_pem).expect("parse issued cert PEM");
    let (_, x509) = X509Certificate::from_der(&pem.contents).expect("parse issued cert DER");
    assert!(!x509.is_ca(), "issued leaf cert must have CA:FALSE");
    let san = x509
        .subject_alternative_name()
        .expect("SAN extension")
        .expect("SAN present");
    assert_eq!(
        san.value.general_names.len(),
        1,
        "spoofed CSR SANs must be stripped"
    );
    match &san.value.general_names[0] {
        GeneralName::URI(uri) => {
            assert_eq!(*uri, build_spiffe_uri(org_id, agent_1_id));
        }
        other => panic!("expected single URI SAN, got {other:?}"),
    }
    let parsed_1 = parse_agent_client_cert_der(&pem.contents).expect("parse SPIFFE cert");
    assert_eq!(parsed_1.identity.org_id, org_id);
    assert_eq!(parsed_1.identity.agent_id, agent_1_id);

    // 1c. Re-using single-use token_1 fails
    let (csr_reuse, _) = build_csr(false);
    let reuse_err = enroll_client
        .enroll(EnrollRequest {
            enrollment_token: raw_token_1.to_string(),
            csr_pem: csr_reuse,
            host: Some(host_meta("reuse-host")),
        })
        .await
        .expect_err("reusing single-use token must fail");
    assert_eq!(reuse_err.code(), Code::Unauthenticated);

    // -------------------------------------------------------------------------
    // 2. mTLS Negative Security Tests
    // -------------------------------------------------------------------------
    // 2a. Missing client cert on RenewCertificate and ControlStream fails with Unauthenticated
    let (renew_no_cert_csr, _) = build_csr(false);
    let renew_no_cert_err = enroll_client
        .renew_certificate(RenewCertificateRequest {
            csr_pem: renew_no_cert_csr,
        })
        .await
        .expect_err("RenewCertificate without client cert must fail");
    assert_eq!(renew_no_cert_err.code(), Code::Unauthenticated);

    let (_tx_no_cert, rx_no_cert) = mpsc::channel::<AgentMessage>(1);
    let cs_no_cert_err = enroll_client
        .control_stream(ReceiverStream::new(rx_no_cert))
        .await
        .expect_err("ControlStream without client cert must fail");
    assert_eq!(cs_no_cert_err.code(), Code::Unauthenticated);

    // 2b. TLS 1.2-only client handshake rejected by TLS 1.3-only server
    let mut root_store = RootCertStore::empty();
    let mut ca_reader = Cursor::new(&pki.ca_cert_pem);
    for cert in rustls_pemfile::certs(&mut ca_reader) {
        root_store.add(cert.unwrap()).unwrap();
    }
    #[allow(deprecated)]
    let tls12_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .expect("TLS 1.2 client config")
    .with_root_certificates(root_store)
    .with_no_client_auth();
    let tls12_connector = TlsConnector::from(Arc::new(tls12_cfg));
    let raw_tcp = TcpStream::connect(grpc_addr).await.expect("tcp connect");
    let server_name = ServerName::try_from("localhost").unwrap();
    let tls12_res = tls12_connector.connect(server_name, raw_tcp).await;
    assert!(
        tls12_res.is_err(),
        "TLS 1.2-only handshake must be rejected by TLS 1.3-only server"
    );

    // 2c. Expired client cert fails TLS handshake / RPC
    let (expired_cert_pem, expired_key_pem) =
        generate_expired_client_cert(&pki.ca_cert_pem, &pki.ca_key_pem, org_id, agent_1_id);
    let expired_rpc_failed = match connect_grpc_channel(
        grpc_addr,
        &pki.ca_cert_pem,
        Some((&expired_cert_pem, expired_key_pem.as_bytes())),
    )
    .await
    {
        Err(_) => true,
        Ok(ch) => {
            let mut client = AgentServiceClient::new(ch);
            let (csr_exp, _) = build_csr(false);
            client
                .renew_certificate(RenewCertificateRequest { csr_pem: csr_exp })
                .await
                .is_err()
        }
    };
    assert!(expired_rpc_failed, "expired client cert must fail");

    // 2d. Enroll agent_2, revoke its cert in DB, and prove ControlStream + RenewCertificate fail with PermissionDenied
    let (csr2_pem, key2_pem) = build_csr(false);
    let enroll_2 = enroll_client
        .enroll(EnrollRequest {
            enrollment_token: raw_token_2.to_string(),
            csr_pem: csr2_pem,
            host: Some(host_meta("agent-two.internal")),
        })
        .await
        .expect("enroll agent_2")
        .into_inner();
    let agent_2_id = Uuid::parse_str(&enroll_2.agent_id).unwrap();

    with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            sqlx::query(
                "UPDATE agent_certificates SET revoked_at = now(), revocation_reason = 'compromised'
                 WHERE agent_id = $1",
            )
            .bind(agent_2_id)
            .execute(&mut **tx)
            .await?;
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("revoke agent_2 certificate");

    let ch_2 = connect_grpc_channel(
        grpc_addr,
        &pki.ca_cert_pem,
        Some((&enroll_2.client_cert_pem, key2_pem.as_bytes())),
    )
    .await
    .expect("TLS channel for agent_2");
    let mut client_2 = AgentServiceClient::new(ch_2);

    let (csr2_renew, _) = build_csr(false);
    let rev_renew_err = client_2
        .renew_certificate(RenewCertificateRequest {
            csr_pem: csr2_renew,
        })
        .await
        .expect_err("revoked cert RenewCertificate must fail");
    assert_eq!(rev_renew_err.code(), Code::PermissionDenied);

    let (_tx_rev, rx_rev) = mpsc::channel::<AgentMessage>(1);
    let rev_cs_err = client_2
        .control_stream(ReceiverStream::new(rx_rev))
        .await
        .expect_err("revoked cert ControlStream must fail");
    assert_eq!(rev_cs_err.code(), Code::PermissionDenied);

    // 2e. Active ControlStream is immediately terminated when agent.revoked is published on AEGIS_EVENTS
    let (csr3_pem, key3_pem) = build_csr(false);
    let enroll_3 = enroll_client
        .enroll(EnrollRequest {
            enrollment_token: raw_token_3.to_string(),
            csr_pem: csr3_pem,
            host: Some(host_meta("agent-three.internal")),
        })
        .await
        .expect("enroll agent_3")
        .into_inner();
    let agent_3_id = Uuid::parse_str(&enroll_3.agent_id).unwrap();

    let ch_3 = connect_grpc_channel(
        grpc_addr,
        &pki.ca_cert_pem,
        Some((&enroll_3.client_cert_pem, key3_pem.as_bytes())),
    )
    .await
    .expect("mTLS channel agent_3");
    let mut client_3 = AgentServiceClient::new(ch_3);
    let (tx_3, rx_3) = mpsc::channel::<AgentMessage>(8);
    let mut resp_3 = client_3
        .control_stream(ReceiverStream::new(rx_3))
        .await
        .expect("open ControlStream for agent_3")
        .into_inner();

    // Send a valid heartbeat to confirm stream is active & registered.
    tx_3.send(AgentMessage {
        payload: Some(AgentPayload::Heartbeat(Heartbeat {
            agent_id: agent_3_id.to_string(),
            uptime_secs: 10,
            ram_bytes: 1024,
            cpu_pct: 5.0,
            active_jobs: 0,
        })),
    })
    .await
    .expect("send valid heartbeat");

    tokio::time::sleep(Duration::from_millis(150)).await;
    let revoked_payload = serde_json::json!({
        "event_type": "agent.revoked",
        "org_id": org_id,
        "agent_id": agent_3_id,
    });
    nats_client
        .publish(
            format!("aegis.org.{org_id}.events.agents"),
            serde_json::to_vec(&revoked_payload).unwrap().into(),
        )
        .await
        .expect("publish agent.revoked");
    nats_client.flush().await.expect("flush nats");

    let terminated = tokio::time::timeout(Duration::from_secs(5), resp_3.next())
        .await
        .expect("active ControlStream termination timeout")
        .expect("stream yielded item");
    let term_status = terminated.expect_err("active ControlStream must close with error");
    assert_eq!(term_status.code(), Code::PermissionDenied);
    drop(tx_3);

    // -------------------------------------------------------------------------
    // 3. RenewCertificate + ControlStream with renewed cert
    // -------------------------------------------------------------------------
    let ch_1 = connect_grpc_channel(
        grpc_addr,
        &pki.ca_cert_pem,
        Some((&enroll_resp.client_cert_pem, key1_pem.as_bytes())),
    )
    .await
    .expect("mTLS channel agent_1");
    let mut client_1 = AgentServiceClient::new(ch_1);

    let (renew_csr_pem, renew_key_pem) = build_csr(false);
    let renew_resp = client_1
        .renew_certificate(RenewCertificateRequest {
            csr_pem: renew_csr_pem,
        })
        .await
        .expect("RenewCertificate succeeds")
        .into_inner();

    let (_, renew_pem) = parse_x509_pem(&renew_resp.client_cert_pem).expect("parse renewed cert");
    let parsed_renewed =
        parse_agent_client_cert_der(&renew_pem.contents).expect("parse renewed SPIFFE cert");
    assert_ne!(
        parsed_renewed.serial_hex, parsed_1.serial_hex,
        "renewed cert must have new serial"
    );

    let cert_count: i64 = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let count = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM agent_certificates WHERE agent_id = $1",
            )
            .bind(agent_1_id)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<i64, DatabaseError>(count)
        })
    })
    .await
    .expect("count agent_1 certificates");
    assert_eq!(cert_count, 2, "agent_certificates must record renewed cert");

    // Old cert's not_after must be scheduled for short expiry (<= now() + 65 seconds).
    let old_serial = parsed_1.serial_hex.clone();
    let old_not_after: chrono::DateTime<Utc> = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let ts = sqlx::query_scalar::<_, chrono::DateTime<Utc>>(
                "SELECT not_after FROM agent_certificates WHERE agent_id = $1 AND serial_hex = $2",
            )
            .bind(agent_1_id)
            .bind(old_serial)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<chrono::DateTime<Utc>, DatabaseError>(ts)
        })
    })
    .await
    .expect("query old cert not_after");
    assert!(
        old_not_after <= Utc::now() + ChronoDuration::seconds(65),
        "old cert not_after ({old_not_after}) must be <= now + 65s"
    );

    // Re-using the superseded old cert for RenewCertificate must fail with PermissionDenied.
    let (superseded_csr, _) = build_csr(false);
    let superseded_err = client_1
        .renew_certificate(RenewCertificateRequest {
            csr_pem: superseded_csr,
        })
        .await
        .expect_err("renewing with superseded cert must fail");
    assert_eq!(superseded_err.code(), Code::PermissionDenied);

    // -------------------------------------------------------------------------
    // 4. Chunked Scan Publishing (> 64 KB) -> NATS AEGIS_SCANS -> Worker SHA-256
    //    + Corrupted checksum rejection + Mismatched Heartbeat agent_id rejection
    // -------------------------------------------------------------------------
    let ch_1_renewed = connect_grpc_channel(
        grpc_addr,
        &pki.ca_cert_pem,
        Some((&renew_resp.client_cert_pem, renew_key_pem.as_bytes())),
    )
    .await
    .expect("mTLS channel with renewed cert");
    let mut client_1_renewed = AgentServiceClient::new(ch_1_renewed);
    let (tx_1, rx_1) = mpsc::channel::<AgentMessage>(32);
    let mut resp_1 = client_1_renewed
        .control_stream(ReceiverStream::new(rx_1))
        .await
        .expect("ControlStream with renewed cert")
        .into_inner();

    // 4a. Multi-chunk (> 64 KB) valid ScanResultChunk stream
    let valid_scan_job_id = Uuid::new_v4();
    let payload_bytes: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    let expected_sha256 = hex::encode(Sha256::digest(&payload_bytes));
    let chunks: Vec<&[u8]> = payload_bytes.chunks(65536).collect();
    assert_eq!(chunks.len(), 3, "150 KB splits into 3 chunks <= 64 KB");

    for (idx, chunk_slice) in chunks.iter().enumerate() {
        let is_final = idx + 1 == chunks.len();
        tx_1.send(AgentMessage {
            payload: Some(AgentPayload::ScanChunk(ScanResultChunk {
                scan_job_id: valid_scan_job_id.to_string(),
                engine: "openscap".to_string(),
                seq: idx as u32,
                data: chunk_slice.to_vec(),
                is_final,
                sha256_total: if is_final {
                    expected_sha256.clone()
                } else {
                    String::new()
                },
                error: String::new(),
            })),
        })
        .await
        .expect("send valid scan chunk");
    }

    let assembled = scan_handler.wait_for_assembled(valid_scan_job_id).await;
    assert_eq!(assembled.org_id, org_id);
    assert_eq!(assembled.agent_id, agent_1_id);
    assert_eq!(assembled.payload, payload_bytes);
    assert_eq!(assembled.sha256_hex, expected_sha256);

    // 4b. Corrupted checksum chunk stream -> worker fails cleanly
    let bad_scan_job_id = Uuid::new_v4();
    let bad_payload = b"corrupted-trivy-payload-that-fails-sha256";
    tx_1.send(AgentMessage {
        payload: Some(AgentPayload::ScanChunk(ScanResultChunk {
            scan_job_id: bad_scan_job_id.to_string(),
            engine: "trivy".to_string(),
            seq: 0,
            data: bad_payload.to_vec(),
            is_final: true,
            sha256_total: "f".repeat(64),
            error: String::new(),
        })),
    })
    .await
    .expect("send corrupted scan chunk");

    let failure = scan_handler.wait_for_failure(bad_scan_job_id).await;
    assert_eq!(failure.org_id, org_id);
    assert_eq!(failure.agent_id, agent_1_id);
    assert_eq!(failure.engine, "trivy");
    assert!(
        failure.reason.contains("SHA-256 trailer mismatch"),
        "unexpected failure reason: {}",
        failure.reason
    );

    // 4c. Oversized ScanResultChunk (65_537 bytes > 64 KiB) is rejected with InvalidArgument
    tx_1.send(AgentMessage {
        payload: Some(AgentPayload::ScanChunk(ScanResultChunk {
            scan_job_id: Uuid::new_v4().to_string(),
            engine: "openscap".to_string(),
            seq: 0,
            data: vec![0x42; 65_537],
            is_final: true,
            sha256_total: "a".repeat(64),
            error: String::new(),
        })),
    })
    .await
    .expect("send oversized scan chunk");

    let oversized_item = tokio::time::timeout(Duration::from_secs(5), resp_1.next())
        .await
        .expect("oversized chunk response timeout")
        .expect("stream item");
    let oversized_err = oversized_item.expect_err("oversized ScanResultChunk must be rejected");
    assert_eq!(oversized_err.code(), Code::InvalidArgument);
    drop(tx_1);

    // 4d. Mismatched agent_id in Heartbeat fails with PermissionDenied and writes denied audit_logs row
    let (tx_1b, rx_1b) = mpsc::channel::<AgentMessage>(8);
    let mut resp_1b = client_1_renewed
        .control_stream(ReceiverStream::new(rx_1b))
        .await
        .expect("reopen ControlStream with renewed cert")
        .into_inner();

    let forged_agent_id = Uuid::new_v4();
    tx_1b
        .send(AgentMessage {
            payload: Some(AgentPayload::Heartbeat(Heartbeat {
                agent_id: forged_agent_id.to_string(),
                uptime_secs: 42,
                ram_bytes: 2048,
                cpu_pct: 12.5,
                active_jobs: 1,
            })),
        })
        .await
        .expect("send forged heartbeat");

    let mismatch_item = tokio::time::timeout(Duration::from_secs(5), resp_1b.next())
        .await
        .expect("mismatch response timeout")
        .expect("stream item");
    let mismatch_err = mismatch_item.expect_err("mismatched Heartbeat agent_id must be denied");
    assert_eq!(mismatch_err.code(), Code::PermissionDenied);

    let denied_audits: i64 = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let count = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM audit_logs
                 WHERE actor_id = $1
                   AND action = 'agent.identity_mismatch'
                   AND outcome = 'denied'",
            )
            .bind(agent_1_id)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<i64, DatabaseError>(count)
        })
    })
    .await
    .expect("query mismatch audit log");
    assert_eq!(
        denied_audits, 1,
        "identity mismatch must write denied audit_logs row"
    );

    drop(tx_1b);
    let _ = shutdown_tx.send(true);
    rev_handle.abort();
    let _ = grpc_handle.await;
    let _ = worker_handle.await;
}
