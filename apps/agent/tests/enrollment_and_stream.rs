#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicU32;
use std::sync::Arc;
use std::time::Duration;

use aegis_agent::config::AgentConfig;
use aegis_agent::control::{
    create_bounded_dispatch_channels, run_control_stream_actor, BOUNDED_CHANNEL_CAPACITY,
};
use aegis_agent::identity::{ensure_enrolled, spawn_renewal_actor};
use aegis_agent::inventory::{collect_host_metadata, spawn_telemetry_actor};
use aegis_agent::storage::AgentStorage;
use aegis_backend::crypto::remediation_signer::RemediationSigner;
use aegis_backend::error::BackendError;
use aegis_backend::grpc::auth_interceptor::spawn_revocation_listener;
use aegis_backend::grpc::tls::build_mtls_server_config;
use aegis_backend::grpc::{serve_grpc_mtls, ActiveControlStreams, AgentGrpcService};
use aegis_backend::nats::{provision_streams, NatsPublisher};
use aegis_backend::pki::internal_ca::verify_csr_and_extract_spki;
use aegis_backend::pki::spiffe::parse_agent_client_cert_der;
use aegis_backend::pki::{CertificateIssuer, CertificateRequest, IssuedCertificate};
use aegis_backend::worker::heartbeat::run_heartbeat_worker;
use aegis_database::{
    app_pool, migrate, migrator_pool, with_tenant_tx, DatabaseError, OrgRole, PgPool, TenantContext,
};
use aegis_proto::aegis::v1::AgentMessage;
use aegis_proto::build_spiffe_uri;
use async_nats::jetstream;
use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rand::RngCore;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    Ia5String, IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber, SubjectPublicKeyInfo,
    PKCS_ED25519,
};
use sha2::{Digest, Sha256};
use testcontainers::core::{ContainerAsync, IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use testcontainers_modules::postgres::Postgres as PostgresImage;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;
use x509_parser::pem::parse_x509_pem;

const INIT_ROLES_SQL: &str = include_str!("../../../deploy/compose/init-roles.sql");

struct ShortTtlCaIssuer {
    ca_cert_pem: Vec<u8>,
    ca_key_pem: String,
    ttl_secs: i64,
}

#[async_trait]
impl CertificateIssuer for ShortTtlCaIssuer {
    async fn issue_agent_cert(
        &self,
        req: CertificateRequest,
    ) -> Result<IssuedCertificate, BackendError> {
        let ca_cert_pem = self.ca_cert_pem.clone();
        let ca_key_pem = self.ca_key_pem.clone();
        let ttl_secs = self.ttl_secs;

        tokio::task::spawn_blocking(move || {
            let spki_der = verify_csr_and_extract_spki(&req.csr_pem)?;
            let subject_pubkey = SubjectPublicKeyInfo::from_der(&spki_der)
                .map_err(|e| BackendError::Pki(format!("invalid CSR SPKI: {e}")))?;

            let ca_cert_str = std::str::from_utf8(&ca_cert_pem).unwrap();
            let ca_key = KeyPair::from_pem(&ca_key_pem).unwrap();
            let ca_params = CertificateParams::from_ca_cert_pem(ca_cert_str).unwrap();
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();

            // Use a 1-second backdate + short TTL (~10s) so 70% renewal triggers in ~6.7s.
            let now = Utc::now();
            let not_before = now - ChronoDuration::seconds(1);
            let not_after = now + ChronoDuration::seconds(ttl_secs);

            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::OrganizationName, "Aegis FleetScope");
            dn.push(DnType::CommonName, format!("agent-{}", req.agent_id));
            params.distinguished_name = dn;
            params.is_ca = IsCa::ExplicitNoCa;
            params.key_usages = vec![
                KeyUsagePurpose::DigitalSignature,
                KeyUsagePurpose::KeyEncipherment,
            ];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
            params.subject_alt_names = vec![SanType::URI(
                Ia5String::try_from(build_spiffe_uri(req.org_id, req.agent_id)).unwrap(),
            )];

            let mut serial_bytes = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut serial_bytes);
            serial_bytes[0] &= 0x7F;
            if serial_bytes.iter().all(|&b| b == 0) {
                serial_bytes[15] = 1;
            }
            params.serial_number = Some(SerialNumber::from_slice(&serial_bytes));
            params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before.timestamp())
                .map_err(|e| BackendError::Pki(format!("not_before: {e}")))?;
            params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after.timestamp())
                .map_err(|e| BackendError::Pki(format!("not_after: {e}")))?;

            let leaf = params
                .signed_by(&subject_pubkey, &ca_cert, &ca_key)
                .map_err(|e| BackendError::Pki(format!("sign leaf cert: {e}")))?;

            let leaf_der = leaf.der().to_vec();
            let leaf_pem = leaf.pem().into_bytes();
            let fingerprint_sha256: [u8; 32] = Sha256::digest(&leaf_der).into();
            let serial_hex = hex::encode(serial_bytes);

            Ok(IssuedCertificate {
                cert_pem: leaf_pem,
                ca_cert_pem,
                serial_hex,
                fingerprint_sha256,
                not_before,
                not_after,
            })
        })
        .await
        .map_err(|e| BackendError::Internal(format!("signing join error: {e}")))?
    }

    fn ca_cert_pem(&self) -> &[u8] {
        &self.ca_cert_pem
    }

    fn issuer_kind(&self) -> &'static str {
        "internal_ca"
    }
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

#[tokio::test]
async fn agent_enrolls_streams_telemetry_and_renews_at_70_percent_lifetime() {
    let (_pg, _nats, migrator, app, nats_client, js) = start_infra().await;

    // 1. Ephemeral CA, server TLS 1.3 cert, and Ed25519 remediation signing key
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Aegis Phase3 Test CA");
    let ca_key = KeyPair::generate().expect("CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");
    let ca_cert_pem = ca_cert.pem().into_bytes();
    let ca_key_pem = ca_key.serialize_pem();

    let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    srv_params.is_ca = IsCa::ExplicitNoCa;
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().expect("server key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_cert, &ca_key)
        .expect("sign server cert");

    let rem_key = KeyPair::generate_for(&PKCS_ED25519).expect("ed25519 key");
    let rem_signer = Arc::new(
        RemediationSigner::from_pkcs8_pem("phase3-v1", &rem_key.serialize_pem())
            .expect("remediation signer"),
    );

    // 2. Seed organization, user, and enrollment token
    let org_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let raw_token = "phase3-e2e-enroll-token";
    let token_hash = Sha256::digest(raw_token.as_bytes()).to_vec();

    sqlx::query(
        "INSERT INTO organizations (id, slug, name) VALUES ($1, 'phase3-org', 'Phase 3 Org')",
    )
    .bind(org_id)
    .execute(&migrator)
    .await
    .expect("seed org");
    sqlx::query(
        "INSERT INTO users (id, email, display_name, auth_provider) VALUES ($1, 'ops@phase3.test', 'Ops', 'local')",
    )
    .bind(user_id)
    .execute(&migrator)
    .await
    .expect("seed user");

    let ctx = TenantContext::for_user(org_id, user_id, OrgRole::Owner, vec![]);
    with_tenant_tx(&app, &ctx, move |tx| {
        let token_hash = token_hash.clone();
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO enrollment_tokens (org_id, label, token_hash, max_uses, expires_at, created_by)
                 VALUES ($1, 'phase3-token', $2, 1, $3, $4)",
            )
            .bind(org_id)
            .bind(token_hash)
            .bind(Utc::now() + ChronoDuration::hours(1))
            .bind(user_id)
            .execute(&mut **tx)
            .await?;
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("seed enrollment token");

    // 3. Start backend gRPC mTLS server (with 10s leaf cert TTL) + heartbeat worker
    let issuer = Arc::new(ShortTtlCaIssuer {
        ca_cert_pem: ca_cert_pem.clone(),
        ca_key_pem,
        ttl_secs: 10,
    });
    let streams = ActiveControlStreams::new();
    let service = AgentGrpcService::new(
        app.clone(),
        issuer,
        rem_signer,
        1,
        streams.clone(),
        NatsPublisher::new(js.clone()),
    );
    let tls_cfg = build_mtls_server_config(
        &ca_cert_pem,
        srv_cert.pem().as_bytes(),
        srv_key.serialize_pem().as_bytes(),
    )
    .expect("build server TLS 1.3 config");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gRPC");
    let grpc_addr = listener.local_addr().unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let grpc_handle = tokio::spawn(serve_grpc_mtls(
        listener,
        tls_cfg,
        service,
        shutdown_rx.clone(),
    ));
    let rev_handle = spawn_revocation_listener(nats_client, streams)
        .await
        .expect("spawn revocation listener");
    let hb_worker_handle = tokio::spawn(run_heartbeat_worker(
        js.clone(),
        app.clone(),
        shutdown_rx.clone(),
    ));

    // 4. Write real TOML agent config + CA cert in a tempdir and start real aegis-agent runtime
    let tmp = tempfile::tempdir().expect("tempdir");
    let ca_file = tmp.path().join("ca.crt");
    let state_dir = tmp.path().join("state");
    let config_file = tmp.path().join("agent.toml");
    std::fs::write(&ca_file, &ca_cert_pem).expect("write ca.crt");

    let toml_cfg = format!(
        r#"
server_endpoint = "https://127.0.0.1:{port}"
server_domain_override = "localhost"
ca_cert_path = "{ca}"
state_dir = "{state}"
enrollment_mode = "token"
enrollment_token = "{token}"
heartbeat_interval_secs = 1
inventory_interval_secs = 1
host_kind = "linux_host"
hostname_override = "phase3-agent-01"
"#,
        port = grpc_addr.port(),
        ca = ca_file.display(),
        state = state_dir.display(),
        token = raw_token,
    );
    std::fs::write(&config_file, toml_cfg).expect("write agent.toml");

    let cfg = AgentConfig::load(Some(&config_file)).expect("load AgentConfig from TOML");
    let storage = AgentStorage::new(&cfg.state_dir);
    let host_meta = collect_host_metadata(&cfg);
    let hostname = host_meta.hostname.clone();

    let initial_state = ensure_enrolled(&cfg, &storage, host_meta)
        .await
        .expect("agent Enroll over TLS 1.3");
    assert_eq!(initial_state.identity.org_id, org_id);
    let agent_id = initial_state.identity.agent_id;

    // Verify 0700 state dir and 0600 file permissions + local ECDSA key + SPIFFE SAN
    #[cfg(unix)]
    {
        let dir_mode = std::fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "state_dir must be 0700");
        for path in [
            storage.key_path(),
            storage.cert_path(),
            storage.ca_cert_path(),
            storage.identity_path(),
            storage.remediation_keys_path(),
        ] {
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} must be 0600", path.display());
        }
    }

    let (_, initial_pem) = parse_x509_pem(&initial_state.client_cert_pem).unwrap();
    let initial_parsed = parse_agent_client_cert_der(&initial_pem.contents).unwrap();
    assert_eq!(initial_parsed.identity.org_id, org_id);
    assert_eq!(initial_parsed.identity.agent_id, agent_id);
    let initial_serial = initial_parsed.serial_hex.clone();

    let (state_tx, mut state_rx) = watch::channel(initial_state);
    let renewal_handle = spawn_renewal_actor(
        cfg.clone(),
        storage.clone(),
        state_tx,
        hostname,
        shutdown_rx.clone(),
    );

    let (dispatch_txs, _dispatch_rxs) = create_bounded_dispatch_channels();
    let (outbound_tx, outbound_rx) = mpsc::channel::<AgentMessage>(BOUNDED_CHANNEL_CAPACITY);
    let active_jobs = Arc::new(AtomicU32::new(0));
    let telemetry_handle = spawn_telemetry_actor(
        cfg.clone(),
        state_rx.clone(),
        active_jobs,
        outbound_tx.clone(),
        shutdown_rx.clone(),
    );
    let control_handle = tokio::spawn(run_control_stream_actor(
        cfg.clone(),
        state_rx.clone(),
        dispatch_txs,
        outbound_rx,
        outbound_tx,
        shutdown_rx.clone(),
    ));

    // 5. Verify Heartbeat + HostInventory persist into PostgreSQL `agents` table
    #[derive(sqlx::FromRow)]
    struct AgentTelemetryRow {
        status: String,
        last_seen_at: Option<DateTime<Utc>>,
        os_name: String,
        kernel_version: String,
        arch: String,
        inventory: serde_json::Value,
    }

    let mut initial_last_seen: Option<DateTime<Utc>> = None;
    for _ in 0..40 {
        let row: Option<AgentTelemetryRow> = with_tenant_tx(&app, &ctx, move |tx| {
            Box::pin(async move {
                let r = sqlx::query_as(
                    "SELECT status, last_seen_at, os_name, kernel_version, arch, inventory
                         FROM agents WHERE id = $1",
                )
                .bind(agent_id)
                .fetch_optional(&mut **tx)
                .await?;
                Ok::<_, DatabaseError>(r)
            })
        })
        .await
        .expect("query agents row");

        if let Some(r) = row {
            if let Some(last_seen) = r.last_seen_at {
                if r.status == "online"
                    && !r.os_name.is_empty()
                    && !r.kernel_version.is_empty()
                    && r.arch == std::env::consts::ARCH
                    && r.inventory.get("packages_count").is_some()
                {
                    initial_last_seen = Some(last_seen);
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let first_seen = initial_last_seen.expect("agent telemetry must populate agents table");

    // 6. Wait for proactive 70% certificate renewal (~6.7s into 11s window)
    tokio::time::timeout(Duration::from_secs(15), state_rx.changed())
        .await
        .expect("proactive certificate renewal did not occur within 15s")
        .expect("state watch channel closed");

    let renewed_state = state_rx.borrow().clone();
    let (_, renewed_pem) = parse_x509_pem(&renewed_state.client_cert_pem).unwrap();
    let renewed_parsed = parse_agent_client_cert_der(&renewed_pem.contents).unwrap();
    assert_ne!(
        renewed_parsed.serial_hex, initial_serial,
        "renewed certificate must have a new serial"
    );

    #[cfg(unix)]
    {
        for path in [storage.key_path(), storage.cert_path()] {
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "renewed {} must stay 0600", path.display());
        }
    }

    let cert_count: i64 = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let c = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM agent_certificates WHERE agent_id = $1",
            )
            .bind(agent_id)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<i64, DatabaseError>(c)
        })
    })
    .await
    .expect("count agent_certificates");
    assert_eq!(cert_count, 2, "agent_certificates must have 2 rows");

    let old_serial_for_check = initial_serial.clone();
    let old_not_after: DateTime<Utc> = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let ts = sqlx::query_scalar::<_, DateTime<Utc>>(
                "SELECT not_after FROM agent_certificates WHERE agent_id = $1 AND serial_hex = $2",
            )
            .bind(agent_id)
            .bind(old_serial_for_check)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<DateTime<Utc>, DatabaseError>(ts)
        })
    })
    .await
    .expect("query old cert not_after");
    assert!(old_not_after <= Utc::now() + ChronoDuration::seconds(65));

    // 7. Verify agent reconnected ControlStream with renewed cert and updated last_seen_at
    let renewal_completed_at = Utc::now();
    let mut saw_post_renewal_hb = false;
    for _ in 0..30 {
        let last_seen: Option<DateTime<Utc>> = with_tenant_tx(&app, &ctx, move |tx| {
            Box::pin(async move {
                let ts = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
                    "SELECT last_seen_at FROM agents WHERE id = $1",
                )
                .bind(agent_id)
                .fetch_one(&mut **tx)
                .await?;
                Ok::<Option<DateTime<Utc>>, DatabaseError>(ts)
            })
        })
        .await
        .expect("query updated last_seen_at");

        if let Some(ts) = last_seen {
            if ts > first_seen && ts >= renewal_completed_at {
                saw_post_renewal_hb = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        saw_post_renewal_hb,
        "agent must reconnect ControlStream with renewed cert and continue updating last_seen_at"
    );

    // 8. Shutdown cleanly
    let _ = shutdown_tx.send(true);
    rev_handle.abort();
    let _ = renewal_handle.await;
    let _ = telemetry_handle.await;
    let _ = control_handle.await;
    let _ = hb_worker_handle.await;
    let _ = grpc_handle.await;
}
