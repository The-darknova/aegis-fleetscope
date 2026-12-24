use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicU32;
use std::sync::Arc;
use std::time::Duration;

use aegis_agent::config::AgentConfig;
use aegis_agent::control::{
    create_bounded_dispatch_channels, run_control_stream_actor, BOUNDED_CHANNEL_CAPACITY,
};
use aegis_agent::identity::ensure_enrolled;
use aegis_agent::inventory::collect_host_metadata;
use aegis_agent::remediation::fixers::{execute_verified_remediation, FixerPaths};
use aegis_agent::remediation::nonce_store::{NonceStore, NonceStoreError};
use aegis_agent::remediation::{
    build_canonical_remediation_payload, handle_remediation_command,
    spawn_remediation_worker_actor, RemediationKind, RemediationVerifier, RemediationVerifyError,
    VerifiedRemediationCommand,
};
use aegis_agent::storage::AgentStorage;
use aegis_backend::auth::oidc::OidcStateStore;
use aegis_backend::crypto::jwt::JwtManager;
use aegis_backend::crypto::password::hash_password;
use aegis_backend::crypto::remediation_signer::RemediationSigner;
use aegis_backend::grpc::auth_interceptor::spawn_revocation_listener;
use aegis_backend::grpc::tls::build_mtls_server_config;
use aegis_backend::grpc::{serve_grpc_mtls, ActiveControlStreams, AgentGrpcService};
use aegis_backend::http::sse::{spawn_nats_sse_bridge, SseEventHub};
use aegis_backend::http::{build_router, AppState};
use aegis_backend::nats::{
    provision_streams, spawn_control_dispatcher, NatsControlDispatcher, NatsPublisher,
};
use aegis_backend::pki::internal_ca::InternalCaIssuer;
use aegis_backend::worker::remediation_ingestor::run_remediations_worker;
use aegis_database::{
    app_pool, migrate, migrator_pool, with_tenant_tx, DatabaseError, PgPool, TenantContext,
};
use aegis_proto::aegis::v1::agent_service_client::AgentServiceClient;
use aegis_proto::aegis::v1::{
    agent_message, AgentMessage, EnrollRequest, HostMetadata, RemediationCommand, RemediationResult,
};
use async_nats::jetstream;
use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, SecondsFormat, Utc};
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType,
};
use serde_json::{json, Value};
use testcontainers::core::{ContainerAsync, IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use testcontainers_modules::postgres::Postgres as PostgresImage;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use uuid::Uuid;

const INIT_ROLES_SQL: &str = include_str!("../../../deploy/compose/init-roles.sql");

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

    let (pg, nats) = tokio::join!(pg_fut, nats_fut);
    let pg = pg.expect("start timescaledb");
    let nats = nats.expect("start nats");

    let pg_host = pg.get_host().await.unwrap();
    let pg_port = pg.get_host_port_ipv4(5432).await.unwrap();
    let migrator_url = format!(
        "postgres://aegis_migrator:aegis_migrator_dev@{pg_host}:{pg_port}/aegis_fleetscope"
    );
    let app_url =
        format!("postgres://aegis_app:aegis_app_dev@{pg_host}:{pg_port}/aegis_fleetscope");
    let migrator = wait_for_pool(&migrator_url, 5, true).await;
    let app = wait_for_pool(&app_url, 12, false).await;
    migrate(&migrator).await.expect("run migrations");

    let nats_host = nats.get_host().await.unwrap();
    let nats_port = nats.get_host_port_ipv4(4222).await.unwrap();
    let nats_client = async_nats::connect(format!("nats://{nats_host}:{nats_port}"))
        .await
        .expect("connect nats");
    let js = jetstream::new(nats_client.clone());
    provision_streams(&js).await.expect("provision streams");

    (pg, nats, migrator, app, nats_client, js)
}

async fn connect_grpc_channel(
    addr: SocketAddr,
    ca_cert_pem: &[u8],
    client_identity: Option<(&[u8], &[u8])>,
) -> Channel {
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca_cert_pem))
        .domain_name("localhost");
    if let Some((cert_pem, key_pem)) = client_identity {
        tls = tls.identity(Identity::from_pem(cert_pem, key_pem));
    }
    Endpoint::from_shared(format!("https://127.0.0.1:{}", addr.port()))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .expect("connect gRPC")
}

async fn send_json(
    builder: openidconnect::reqwest::RequestBuilder,
    payload: &Value,
) -> openidconnect::reqwest::Response {
    builder
        .header("content-type", "application/json")
        .body(serde_json::to_vec(payload).expect("serialize JSON"))
        .send()
        .await
        .expect("HTTP JSON request")
}

async fn read_json(resp: openidconnect::reqwest::Response) -> Value {
    let bytes = resp.bytes().await.expect("read response bytes");
    serde_json::from_slice(&bytes).expect("parse response JSON")
}

async fn login_user(
    http: &openidconnect::reqwest::Client,
    base: &str,
    email: &str,
    password: &str,
) -> Value {
    let resp = send_json(
        http.post(format!("{base}/api/v1/auth/login")),
        &json!({ "email": email, "password": password }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "login failed for {email}");
    read_json(resp).await
}

#[allow(clippy::too_many_arguments)]
fn build_signed_remediation_cmd(
    signing_key: &SigningKey,
    kid: &str,
    org_id: Uuid,
    agent_id: Uuid,
    request_id: Uuid,
    kind: &str,
    target_ref: &str,
    dry_run: bool,
    nonce: Uuid,
    expires_at_rfc3339: String,
) -> RemediationCommand {
    let org_s = org_id.hyphenated().to_string();
    let agent_s = agent_id.hyphenated().to_string();
    let req_s = request_id.hyphenated().to_string();
    let nonce_s = nonce.hyphenated().to_string();

    let canonical_payload = build_canonical_remediation_payload(
        &org_s,
        &agent_s,
        &req_s,
        kind,
        target_ref,
        dry_run,
        &nonce_s,
        &expires_at_rfc3339,
    );
    let sig = signing_key.sign(&canonical_payload);

    RemediationCommand {
        remediation_request_id: req_s,
        org_id: org_s,
        agent_id: agent_s,
        kind: kind.to_string(),
        target_ref: target_ref.to_string(),
        dry_run,
        nonce: nonce_s,
        expires_at_rfc3339,
        signing_key_id: kid.to_string(),
        canonical_payload,
        ed25519_signature: sig.to_bytes().to_vec(),
    }
}

#[tokio::test]
async fn phase6_signed_remediation_security_and_e2e_suite() {
    let (_pg, _nats, migrator, app, nats_client, js) = start_infra().await;

    // Generate PKI & Ed25519 signing keys
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Aegis Phase6 Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_cert_pem = ca_cert.pem().into_bytes();

    let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    srv_params
        .subject_alt_names
        .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    srv_params.is_ca = IsCa::ExplicitNoCa;
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let rem_sk = SigningKey::generate(&mut OsRng);
    let rem_pem = rem_sk.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let rem_signer = Arc::new(RemediationSigner::from_pkcs8_pem("phase6-v1", &rem_pem).unwrap());

    let jwt_sk = SigningKey::generate(&mut OsRng);
    let jwt_priv = jwt_sk.to_pkcs8_pem(LineEnding::LF).unwrap();
    let jwt_pub = jwt_sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let jwt = Arc::new(JwtManager::from_ed_pem(jwt_priv.as_bytes(), jwt_pub.as_bytes()).unwrap());

    // Bind ephemeral HTTP & gRPC listeners
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_base = format!("http://127.0.0.1:{}", http_addr.port());

    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();

    // Start backend bridges, worker, HTTP REST/SSE server, and Tonic mTLS gRPC server
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let streams = ActiveControlStreams::new();
    let rev_handle = spawn_revocation_listener(nats_client.clone(), streams.clone())
        .await
        .unwrap();
    let ctrl_handle =
        spawn_control_dispatcher(nats_client.clone(), streams.clone(), shutdown_rx.clone())
            .await
            .unwrap();
    let sse_hub = SseEventHub::new();
    let sse_handle =
        spawn_nats_sse_bridge(nats_client.clone(), sse_hub.clone(), shutdown_rx.clone())
            .await
            .unwrap();

    let publisher = NatsPublisher::new(js.clone());
    let rem_worker_handle = tokio::spawn({
        let js_c = js.clone();
        let app_c = app.clone();
        let pub_c = publisher.clone();
        let sd_c = shutdown_rx.clone();
        async move { run_remediations_worker(js_c, app_c, Some(pub_c), sd_c).await }
    });

    let grpc_service = AgentGrpcService::new(
        app.clone(),
        Arc::new(InternalCaIssuer::from_pem(ca_cert_pem.clone(), ca_key.serialize_pem()).unwrap()),
        Arc::clone(&rem_signer),
        7,
        streams,
        publisher.clone(),
    );
    let tls_cfg = build_mtls_server_config(
        &ca_cert_pem,
        srv_cert.pem().as_bytes(),
        srv_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let grpc_handle = tokio::spawn(serve_grpc_mtls(
        grpc_listener,
        tls_cfg,
        grpc_service,
        shutdown_rx.clone(),
    ));

    let app_state = AppState {
        pool: app.clone(),
        jwt,
        remediation_signer: rem_signer,
        oidc_states: OidcStateStore::new(),
        oidc_redirect_url: format!("{http_base}/api/v1/auth/oidc/callback"),
        nats_client: Some(nats_client.clone()),
        nats_publisher: Some(publisher),
        control_dispatcher: Some(NatsControlDispatcher::new(js.clone())),
        sse_hub,
    };
    let http_router = build_router(app_state);
    let mut http_sd = shutdown_rx.clone();
    let http_handle = tokio::spawn(async move {
        let _ = axum::serve(http_listener, http_router)
            .with_graceful_shutdown(async move {
                let _ = http_sd.changed().await;
            })
            .await;
    });

    // Seed Org A (require_two_person_remediation = true) + Host Groups + Users
    let org_a = Uuid::new_v4();
    let hg_1 = Uuid::new_v4();
    let hg_2 = Uuid::new_v4();
    let admin1_id = Uuid::new_v4();
    let admin2_id = Uuid::new_v4();
    let admin_hg1_id = Uuid::new_v4();
    let op_id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO organizations (id, slug, name, require_two_person_remediation)
         VALUES ($1, 'org-a', 'Org A', true)",
    )
    .bind(org_a)
    .execute(&migrator)
    .await
    .expect("seed org-a");

    let pw_a1 = hash_password("Admin1Pass123!".to_string()).await.unwrap();
    let pw_a2 = hash_password("Admin2Pass123!".to_string()).await.unwrap();
    let pw_ahg1 = hash_password("AdminHg1Pass123!".to_string()).await.unwrap();
    let pw_op = hash_password("OperatorPass123!".to_string()).await.unwrap();

    for (uid, email, name, hash) in [
        (admin1_id, "admin1@orga.test", "Admin 1", pw_a1),
        (admin2_id, "admin2@orga.test", "Admin 2", pw_a2),
        (admin_hg1_id, "admin_hg1@orga.test", "Admin HG1", pw_ahg1),
        (op_id, "op@orga.test", "Operator", pw_op),
    ] {
        sqlx::query(
            "INSERT INTO users (id, email, display_name, password_hash, auth_provider, is_active)
             VALUES ($1, $2, $3, $4, 'local', true)",
        )
        .bind(uid)
        .bind(email)
        .bind(name)
        .bind(hash)
        .execute(&migrator)
        .await
        .expect("seed user");
    }

    let sys_a = TenantContext::for_system(org_a);
    with_tenant_tx(&app, &sys_a, move |tx| {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO host_groups (id, org_id, name) VALUES ($1, $3, 'hg-1'), ($2, $3, 'hg-2')",
            )
            .bind(hg_1)
            .bind(hg_2)
            .bind(org_a)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "INSERT INTO org_memberships (org_id, user_id, role, allowed_host_group_ids)
                 VALUES ($1, $2, 'admin', '{}'),
                        ($1, $3, 'admin', '{}'),
                        ($1, $4, 'admin', $6),
                        ($1, $5, 'operator', '{}')",
            )
            .bind(org_a)
            .bind(admin1_id)
            .bind(admin2_id)
            .bind(admin_hg1_id)
            .bind(op_id)
            .bind(vec![hg_1])
            .execute(&mut **tx)
            .await?;
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("seed host groups and memberships");

    let http = openidconnect::reqwest::Client::builder()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    let admin1_tok = login_user(&http, &http_base, "admin1@orga.test", "Admin1Pass123!").await
        ["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let admin2_tok = login_user(&http, &http_base, "admin2@orga.test", "Admin2Pass123!").await
        ["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let admin_hg1_tok = login_user(&http, &http_base, "admin_hg1@orga.test", "AdminHg1Pass123!")
        .await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let op_tok = login_user(&http, &http_base, "op@orga.test", "OperatorPass123!").await
        ["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Mint enrollment tokens for Agent A (HG_1) and Agent B (HG_2)
    let tok1_json = read_json(
        send_json(
            http.post(format!("{http_base}/api/v1/enrollment-tokens"))
                .bearer_auth(&admin1_tok),
            &json!({ "label": "agent-a", "host_group_id": hg_1, "max_uses": 1, "expires_in_hours": 1 }),
        )
        .await,
    )
    .await;
    let tok2_json = read_json(
        send_json(
            http.post(format!("{http_base}/api/v1/enrollment-tokens"))
                .bearer_auth(&admin1_tok),
            &json!({ "label": "agent-b", "host_group_id": hg_2, "max_uses": 1, "expires_in_hours": 1 }),
        )
        .await,
    )
    .await;

    // Temp workspace for real Agent A state, mock oscap executable, and isolated fixer root
    let temp_dir = tempfile::tempdir().unwrap();
    let ca_file = temp_dir.path().join("ca.crt");
    fs::write(&ca_file, &ca_cert_pem).unwrap();

    let state_dir_a = temp_dir.path().join("agent-a-state");
    fs::create_dir_all(&state_dir_a).unwrap();
    fs::set_permissions(&state_dir_a, fs::Permissions::from_mode(0o700)).unwrap();

    let oscap_content = temp_dir.path().join("ssg-test-ds.xml");
    fs::write(&oscap_content, b"<Benchmark/>").unwrap();
    let oscap_bin = temp_dir.path().join("mock-oscap.sh");
    fs::write(&oscap_bin, "#!/bin/sh\necho \"OSCAP_ARGS:$*\"\nexit 0\n").unwrap();
    fs::set_permissions(&oscap_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let agent_a_cfg = AgentConfig {
        server_endpoint: format!("https://127.0.0.1:{}", grpc_addr.port()),
        server_domain_override: Some("localhost".to_string()),
        ca_cert_path: ca_file.clone(),
        state_dir: state_dir_a.clone(),
        enrollment_token: Some(tok1_json["plaintext_token"].as_str().unwrap().to_string()),
        oscap_bin,
        oscap_remediation_content: oscap_content,
        ..Default::default()
    };

    // Enroll Agent A via real aegis-agent ensure_enrolled
    let storage_a = AgentStorage::new(&agent_a_cfg.state_dir);
    let host_meta_a = collect_host_metadata(&agent_a_cfg);
    let agent_a_state = ensure_enrolled(&agent_a_cfg, &storage_a, host_meta_a)
        .await
        .expect("Agent A ensure_enrolled");
    let agent_a_id = agent_a_state.identity.agent_id;

    // Enroll Agent B directly over Tonic TLS 1.3
    let unauth_ch = connect_grpc_channel(grpc_addr, &ca_cert_pem, None).await;
    let mut enroll_client = AgentServiceClient::new(unauth_ch);
    let kp_b = KeyPair::generate().unwrap();
    let csr_b = CertificateParams::default()
        .serialize_request(&kp_b)
        .unwrap();
    let enr_b = enroll_client
        .enroll(EnrollRequest {
            enrollment_token: tok2_json["plaintext_token"].as_str().unwrap().to_string(),
            csr_pem: csr_b.pem().unwrap().into_bytes(),
            host: Some(HostMetadata {
                hostname: "agent-b-hg2".to_string(),
                kind: "linux_host".to_string(),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    let agent_b_id = Uuid::parse_str(&enr_b.agent_id).unwrap();

    // -------------------------------------------------------------------------
    // 1. Negative Security Suite (REST RBAC, 2-Person Rule, Allowlists, Reject)
    // -------------------------------------------------------------------------

    // 1a. Unallowlisted kind ('shell') and unsafe target_ref ('rm -rf /') -> 422
    assert_eq!(
        send_json(
            http.post(format!("{http_base}/api/v1/remediations"))
                .bearer_auth(&op_tok),
            &json!({
                "agent_id": agent_a_id,
                "kind": "shell",
                "target_ref": "rm -rf /",
                "dry_run": true
            }),
        )
        .await
        .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        send_json(
            http.post(format!("{http_base}/api/v1/remediations"))
                .bearer_auth(&op_tok),
            &json!({
                "agent_id": agent_a_id,
                "kind": "builtin_fixer",
                "target_ref": "rm -rf /",
                "dry_run": true
            }),
        )
        .await
        .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // 1b. Two-person rule: Admin 1 creates req_1, self-approval -> 403 + remediation.approval_denied
    let req1_resp = send_json(
        http.post(format!("{http_base}/api/v1/remediations"))
            .bearer_auth(&admin1_tok),
        &json!({
            "agent_id": agent_a_id,
            "kind": "builtin_fixer",
            "target_ref": "aegis.dry_run_noop",
            "dry_run": true
        }),
    )
    .await;
    assert_eq!(req1_resp.status(), StatusCode::CREATED);
    let req1_json = read_json(req1_resp).await;
    let req1_id = Uuid::parse_str(req1_json["id"].as_str().unwrap()).unwrap();
    assert_eq!(req1_json["status"], "pending_approval");

    let self_approve = send_json(
        http.post(format!("{http_base}/api/v1/remediations/{req1_id}/approve"))
            .bearer_auth(&admin1_tok),
        &json!({ "ttl_minutes": 15 }),
    )
    .await;
    assert_eq!(self_approve.status(), StatusCode::FORBIDDEN);

    let approval_denied_cnt: i64 = with_tenant_tx(&app, &sys_a, move |tx| {
        Box::pin(async move {
            let c = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM audit_logs WHERE action = 'remediation.approval_denied' AND outcome = 'denied' AND resource_id = $1",
            )
            .bind(req1_id.to_string())
            .fetch_one(&mut **tx)
            .await?;
            Ok::<i64, DatabaseError>(c)
        })
    })
    .await
    .unwrap();
    assert_eq!(approval_denied_cnt, 1);

    // 1c. RBAC: Operator cannot approve or reject (403)
    assert_eq!(
        send_json(
            http.post(format!("{http_base}/api/v1/remediations/{req1_id}/approve"))
                .bearer_auth(&op_tok),
            &json!({ "ttl_minutes": 15 }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_json(
            http.post(format!("{http_base}/api/v1/remediations/{req1_id}/reject"))
                .bearer_auth(&op_tok),
            &json!({ "reason": "operator cannot reject" }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // 1d. Host-group scope + rejection workflow on Agent B (HG_2)
    let req_hg2_resp = send_json(
        http.post(format!("{http_base}/api/v1/remediations"))
            .bearer_auth(&op_tok),
        &json!({
            "agent_id": agent_b_id,
            "kind": "builtin_fixer",
            "target_ref": "aegis.dry_run_noop",
            "dry_run": true
        }),
    )
    .await;
    assert_eq!(req_hg2_resp.status(), StatusCode::CREATED);
    let req_hg2_id =
        Uuid::parse_str(read_json(req_hg2_resp).await["id"].as_str().unwrap()).unwrap();

    // Scoped admin_hg1 cannot approve or reject Agent B in HG_2 (403)
    assert_eq!(
        send_json(
            http.post(format!(
                "{http_base}/api/v1/remediations/{req_hg2_id}/approve"
            ))
            .bearer_auth(&admin_hg1_tok),
            &json!({}),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_json(
            http.post(format!(
                "{http_base}/api/v1/remediations/{req_hg2_id}/reject"
            ))
            .bearer_auth(&admin_hg1_tok),
            &json!({ "reason": "out of scope" }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );

    // Admin 2 rejects req_hg2_id -> status = 'rejected', remediation.rejected logged, subsequent approve -> 409
    let reject_resp = send_json(
        http.post(format!(
            "{http_base}/api/v1/remediations/{req_hg2_id}/reject"
        ))
        .bearer_auth(&admin2_tok),
        &json!({ "reason": "change freeze active" }),
    )
    .await;
    assert_eq!(reject_resp.status(), StatusCode::OK);
    let reject_json = read_json(reject_resp).await;
    assert_eq!(reject_json["status"], "rejected");
    assert_eq!(reject_json["rejection_reason"], "change freeze active");

    assert_eq!(
        send_json(
            http.post(format!(
                "{http_base}/api/v1/remediations/{req_hg2_id}/approve"
            ))
            .bearer_auth(&admin1_tok),
            &json!({}),
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );

    // -------------------------------------------------------------------------
    // 2. Agent Verifier & Executor Negative Security Suite
    // -------------------------------------------------------------------------
    let verifier_nonce_path = temp_dir.path().join("verifier-nonces.json");
    let verifier_nonces = NonceStore::load(&verifier_nonce_path).await.unwrap();
    let verifier = RemediationVerifier;
    let now = Utc::now();
    let valid_exp =
        (now + ChronoDuration::minutes(15)).to_rfc3339_opts(SecondsFormat::Millis, true);

    // Tampered Ed25519 signature
    let mut bad_sig = build_signed_remediation_cmd(
        &rem_sk,
        "phase6-v1",
        org_a,
        agent_a_id,
        Uuid::new_v4(),
        "builtin_fixer",
        "aegis.dry_run_noop",
        true,
        Uuid::new_v4(),
        valid_exp.clone(),
    );
    bad_sig.ed25519_signature[0] ^= 0xff;
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&bad_sig, &agent_a_state, &verifier_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::InvalidSignature(_)
    ));

    // Also prove handle_remediation_command rejects tampered command via CommandAck(accepted=false) without execution
    let (neg_out_tx, mut neg_out_rx) = mpsc::channel(8);
    let fixer_root = temp_dir.path().join("fixer-root");
    let isolated_paths = FixerPaths::for_root(&fixer_root);
    handle_remediation_command(
        &agent_a_cfg,
        &isolated_paths,
        &agent_a_state,
        &verifier_nonces,
        bad_sig,
        &neg_out_tx,
    )
    .await;
    match neg_out_rx.recv().await.unwrap().payload.unwrap() {
        agent_message::Payload::Ack(ack) => assert!(!ack.accepted),
        other => panic!("expected rejected CommandAck, got {other:?}"),
    }

    // Tampered canonical_payload / field swap
    let mut tampered_payload = build_signed_remediation_cmd(
        &rem_sk,
        "phase6-v1",
        org_a,
        agent_a_id,
        Uuid::new_v4(),
        "builtin_fixer",
        "aegis.dry_run_noop",
        true,
        Uuid::new_v4(),
        valid_exp.clone(),
    );
    tampered_payload.dry_run = false;
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&tampered_payload, &agent_a_state, &verifier_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::CanonicalPayloadMismatch
    ));

    // Unknown signing_key_id
    let mut unknown_kid = build_signed_remediation_cmd(
        &rem_sk,
        "phase6-v1",
        org_a,
        agent_a_id,
        Uuid::new_v4(),
        "builtin_fixer",
        "aegis.dry_run_noop",
        true,
        Uuid::new_v4(),
        valid_exp.clone(),
    );
    unknown_kid.signing_key_id = "unknown-kid-99".to_string();
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&unknown_kid, &agent_a_state, &verifier_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::UnknownSigningKey(_)
    ));

    // Expired command
    let expired_ts =
        (now - ChronoDuration::seconds(10)).to_rfc3339_opts(SecondsFormat::Millis, true);
    let expired_cmd = build_signed_remediation_cmd(
        &rem_sk,
        "phase6-v1",
        org_a,
        agent_a_id,
        Uuid::new_v4(),
        "builtin_fixer",
        "aegis.dry_run_noop",
        true,
        Uuid::new_v4(),
        expired_ts,
    );
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&expired_cmd, &agent_a_state, &verifier_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::Expired(_)
    ));

    // Replayed nonce (and across NonceStore reload)
    let replay_cmd = build_signed_remediation_cmd(
        &rem_sk,
        "phase6-v1",
        org_a,
        agent_a_id,
        Uuid::new_v4(),
        "builtin_fixer",
        "aegis.dry_run_noop",
        true,
        Uuid::new_v4(),
        valid_exp.clone(),
    );
    verifier
        .verify_and_record_nonce(&replay_cmd, &agent_a_state, &verifier_nonces, now)
        .await
        .expect("first nonce use succeeds");
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&replay_cmd, &agent_a_state, &verifier_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::Nonce(NonceStoreError::Replayed(_))
    ));
    let reloaded_nonces = NonceStore::load(&verifier_nonce_path).await.unwrap();
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&replay_cmd, &agent_a_state, &reloaded_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::Nonce(NonceStoreError::Replayed(_))
    ));

    // Wrong org_id and wrong agent_id
    let wrong_org = build_signed_remediation_cmd(
        &rem_sk,
        "phase6-v1",
        Uuid::new_v4(),
        agent_a_id,
        Uuid::new_v4(),
        "builtin_fixer",
        "aegis.dry_run_noop",
        true,
        Uuid::new_v4(),
        valid_exp.clone(),
    );
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&wrong_org, &agent_a_state, &verifier_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::OrgMismatch(_, _)
    ));

    let wrong_agent = build_signed_remediation_cmd(
        &rem_sk,
        "phase6-v1",
        org_a,
        agent_b_id,
        Uuid::new_v4(),
        "builtin_fixer",
        "aegis.dry_run_noop",
        true,
        Uuid::new_v4(),
        valid_exp.clone(),
    );
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&wrong_agent, &agent_a_state, &verifier_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::AgentMismatch(_, _)
    ));

    // Unallowlisted kind ('shell') and unsafe target_ref ('rm -rf /') at agent verifier
    let bad_kind = build_signed_remediation_cmd(
        &rem_sk,
        "phase6-v1",
        org_a,
        agent_a_id,
        Uuid::new_v4(),
        "shell",
        "aegis.dry_run_noop",
        true,
        Uuid::new_v4(),
        valid_exp.clone(),
    );
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&bad_kind, &agent_a_state, &verifier_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::UnsupportedKind(_)
    ));

    let bad_target = build_signed_remediation_cmd(
        &rem_sk,
        "phase6-v1",
        org_a,
        agent_a_id,
        Uuid::new_v4(),
        "builtin_fixer",
        "rm -rf /",
        true,
        Uuid::new_v4(),
        valid_exp,
    );
    assert!(matches!(
        verifier
            .verify_and_record_nonce(&bad_target, &agent_a_state, &verifier_nonces, now)
            .await
            .unwrap_err(),
        RemediationVerifyError::InvalidTargetRef(_)
    ));

    // Unknown builtin fixer ID fails cleanly in executor without touching host
    let unknown_fixer_outcome = execute_verified_remediation(
        &agent_a_cfg,
        &isolated_paths,
        &VerifiedRemediationCommand {
            remediation_request_id: Uuid::new_v4(),
            org_id: org_a,
            agent_id: agent_a_id,
            kind: RemediationKind::BuiltinFixer,
            target_ref: "custom.unallowlisted_exec".to_string(),
            dry_run: false,
            nonce: Uuid::new_v4().hyphenated().to_string(),
            expires_at: now + ChronoDuration::minutes(15),
        },
    )
    .await;
    assert_ne!(unknown_fixer_outcome.exit_code, 0);
    assert!(!unknown_fixer_outcome.changed);
    assert!(unknown_fixer_outcome
        .output_summary
        .contains("unallowlisted builtin fixer"));

    // Builtin fixer isolated apply (sysctl.net_ipv4_ip_forward_disable) writes inside tempdir
    let sysctl_apply_outcome = execute_verified_remediation(
        &agent_a_cfg,
        &isolated_paths,
        &VerifiedRemediationCommand {
            remediation_request_id: Uuid::new_v4(),
            org_id: org_a,
            agent_id: agent_a_id,
            kind: RemediationKind::BuiltinFixer,
            target_ref: "sysctl.net_ipv4_ip_forward_disable".to_string(),
            dry_run: false,
            nonce: Uuid::new_v4().hyphenated().to_string(),
            expires_at: now + ChronoDuration::minutes(15),
        },
    )
    .await;
    assert_eq!(sysctl_apply_outcome.exit_code, 0);
    assert!(sysctl_apply_outcome.changed);
    assert_eq!(
        fs::read_to_string(&isolated_paths.sysctl_dropin).unwrap(),
        "net.ipv4.ip_forward = 0\n"
    );

    // -------------------------------------------------------------------------
    // 3. E2E Happy-Path (Dry-Run + Approved Apply + SSE + Append-Only Audits)
    // -------------------------------------------------------------------------

    // Start real aegis-agent ControlStream + RemediationWorker actor for Agent A
    let (agent_shutdown_tx, agent_shutdown_rx) = watch::channel(false);
    let (_state_tx, state_rx) = watch::channel(agent_a_state.clone());
    let agent_a_nonces = NonceStore::load(storage_a.nonces_path()).await.unwrap();
    let (dispatch_txs, mut dispatch_rxs) = create_bounded_dispatch_channels();
    let (outbound_tx, outbound_rx) = mpsc::channel::<AgentMessage>(BOUNDED_CHANNEL_CAPACITY);
    let active_jobs = Arc::new(AtomicU32::new(0));

    let agent_rem_handle = spawn_remediation_worker_actor(
        agent_a_cfg.clone(),
        state_rx.clone(),
        agent_a_nonces,
        dispatch_rxs.remediation_rx,
        active_jobs,
        outbound_tx.clone(),
        agent_shutdown_rx.clone(),
    );
    let agent_ctrl_handle = tokio::spawn(run_control_stream_actor(
        agent_a_cfg,
        state_rx,
        dispatch_txs,
        outbound_rx,
        outbound_tx,
        agent_shutdown_rx,
    ));

    // Drain unused scan_rx / cancel_rx so channels stay clean if ever used
    let drain_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(_) = dispatch_rxs.scan_rx.recv() => {}
                Some(_) = dispatch_rxs.cancel_rx.recv() => {}
                else => break,
            }
        }
    });

    // Give ControlStream a brief moment to register with ActiveControlStreams
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Subscribe to /api/v1/events/stream SSE as Operator
    let mut sse_resp = http
        .get(format!("{http_base}/api/v1/events/stream"))
        .bearer_auth(&op_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 3a. Admin 2 approves req1 (dry_run = true, builtin_fixer = aegis.dry_run_noop)
    let approve1_resp = send_json(
        http.post(format!("{http_base}/api/v1/remediations/{req1_id}/approve"))
            .bearer_auth(&admin2_tok),
        &json!({ "ttl_minutes": 15 }),
    )
    .await;
    assert_eq!(approve1_resp.status(), StatusCode::OK);
    let approve1_json = read_json(approve1_resp).await;
    assert_eq!(approve1_json["signing_key_id"], "phase6-v1");
    assert_eq!(approve1_json["status"], "dispatched");

    // Poll GET /api/v1/remediations until req1 reaches succeeded with execution
    let mut req1_done = false;
    for _ in 0..40 {
        let list_resp = http
            .get(format!(
                "{http_base}/api/v1/remediations?agent_id={agent_a_id}"
            ))
            .bearer_auth(&op_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json = read_json(list_resp).await;
        if let Some(item) = list_json["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|it| it["id"] == req1_id.to_string())
        {
            if item["status"] == "succeeded" {
                let execs = item["executions"].as_array().unwrap();
                assert_eq!(execs.len(), 1);
                assert_eq!(execs[0]["dry_run"], true);
                assert_eq!(execs[0]["exit_code"], 0);
                assert_eq!(execs[0]["changed"], false);
                assert_eq!(execs[0]["output_sha256"].as_str().unwrap().len(), 64);
                req1_done = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(req1_done, "req1 did not reach succeeded state in time");

    // 3b. Operator creates dry_run = false oscap_rule apply -> Admin 2 approves -> agent executes -> succeeded
    let req2_resp = send_json(
        http.post(format!("{http_base}/api/v1/remediations"))
            .bearer_auth(&op_tok),
        &json!({
            "agent_id": agent_a_id,
            "kind": "oscap_rule",
            "target_ref": "xccdf_org.ssgproject.content_rule_accounts_tmout",
            "dry_run": false
        }),
    )
    .await;
    assert_eq!(req2_resp.status(), StatusCode::CREATED);
    let req2_id = Uuid::parse_str(read_json(req2_resp).await["id"].as_str().unwrap()).unwrap();

    let approve2_resp = send_json(
        http.post(format!("{http_base}/api/v1/remediations/{req2_id}/approve"))
            .bearer_auth(&admin2_tok),
        &json!({ "ttl_minutes": 15 }),
    )
    .await;
    assert_eq!(approve2_resp.status(), StatusCode::OK);

    let mut req2_done = false;
    for _ in 0..40 {
        let list_resp = http
            .get(format!(
                "{http_base}/api/v1/remediations?agent_id={agent_a_id}"
            ))
            .bearer_auth(&op_tok)
            .send()
            .await
            .unwrap();
        let list_json = read_json(list_resp).await;
        if let Some(item) = list_json["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|it| it["id"] == req2_id.to_string())
        {
            if item["status"] == "succeeded" {
                let execs = item["executions"].as_array().unwrap();
                assert_eq!(execs.len(), 1);
                assert_eq!(execs[0]["dry_run"], false);
                assert_eq!(execs[0]["exit_code"], 0);
                assert_eq!(execs[0]["changed"], true);
                let summary = execs[0]["output_summary"].as_str().unwrap();
                assert!(
                    summary.contains("--remediate")
                        && summary.contains("xccdf_org.ssgproject.content_rule_accounts_tmout"),
                    "unexpected oscap summary: {summary}"
                );
                req2_done = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(req2_done, "req2 oscap_rule apply did not succeed in time");

    // Collect SSE events emitted across req1 + req2 lifecycle
    let mut sse_body = String::new();
    let sse_deadline = tokio::time::sleep(Duration::from_millis(400));
    tokio::pin!(sse_deadline);
    loop {
        tokio::select! {
            _ = &mut sse_deadline => break,
            chunk = sse_resp.chunk() => {
                match chunk {
                    Ok(Some(bytes)) => sse_body.push_str(&String::from_utf8_lossy(&bytes)),
                    _ => break,
                }
            }
        }
    }
    assert!(
        sse_body.contains("remediation.updated")
            && sse_body.contains(&req1_id.to_string())
            && sse_body.contains(&req2_id.to_string()),
        "expected remediation.updated SSE events for req1 and req2; got: {sse_body}"
    );
    drop(sse_resp);

    // Stop Agent A cleanly before testing Agent B cross-agent RemediationResult spoofing
    let _ = agent_shutdown_tx.send(true);
    let _ = agent_ctrl_handle.await;
    let _ = agent_rem_handle.await;
    let _ = drain_handle.await;

    // -------------------------------------------------------------------------
    // 4. Cross-Agent RemediationResult Spoofing Negative Test
    // -------------------------------------------------------------------------
    let req3_resp = send_json(
        http.post(format!("{http_base}/api/v1/remediations"))
            .bearer_auth(&op_tok),
        &json!({
            "agent_id": agent_a_id,
            "kind": "builtin_fixer",
            "target_ref": "aegis.dry_run_noop",
            "dry_run": true
        }),
    )
    .await;
    assert_eq!(req3_resp.status(), StatusCode::CREATED);
    let req3_json = read_json(req3_resp).await;
    let req3_id = Uuid::parse_str(req3_json["id"].as_str().unwrap()).unwrap();
    let req3_nonce = req3_json["nonce"].as_str().unwrap().to_string();

    let approve3_resp = send_json(
        http.post(format!("{http_base}/api/v1/remediations/{req3_id}/approve"))
            .bearer_auth(&admin2_tok),
        &json!({ "ttl_minutes": 15 }),
    )
    .await;
    assert_eq!(approve3_resp.status(), StatusCode::OK);

    // Connect Agent B over mTLS and send a spoofed RemediationResult claiming Agent A's req3_id
    let kp_b_pem = kp_b.serialize_pem();
    let ch_b = connect_grpc_channel(
        grpc_addr,
        &ca_cert_pem,
        Some((&enr_b.client_cert_pem, kp_b_pem.as_bytes())),
    )
    .await;
    let mut client_b = AgentServiceClient::new(ch_b);
    let (tx_b, rx_b) = mpsc::channel::<AgentMessage>(4);
    let _inbound_b = client_b
        .control_stream(ReceiverStream::new(rx_b))
        .await
        .expect("Agent B ControlStream")
        .into_inner();

    let now_str = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
    tx_b.send(AgentMessage {
        payload: Some(agent_message::Payload::RemediationResult(
            RemediationResult {
                remediation_request_id: req3_id.to_string(),
                nonce: req3_nonce,
                dry_run: true,
                exit_code: 0,
                changed: false,
                output_summary: "spoofed by agent B".to_string(),
                output_sha256: "0".repeat(64),
                started_at: now_str.clone(),
                completed_at: now_str,
            },
        )),
    })
    .await
    .unwrap();

    // Wait for worker to process spoofed result and record agent.remediation_mismatch
    let mut mismatch_logged = false;
    for _ in 0..30 {
        let cnt: i64 = with_tenant_tx(&app, &sys_a, move |tx| {
            Box::pin(async move {
                let c = sqlx::query_scalar::<_, i64>(
                    "SELECT COUNT(*) FROM audit_logs
                     WHERE action = 'agent.remediation_mismatch'
                       AND outcome = 'denied'
                       AND resource_id = $1",
                )
                .bind(req3_id.to_string())
                .fetch_one(&mut **tx)
                .await?;
                Ok::<i64, DatabaseError>(c)
            })
        })
        .await
        .unwrap();
        if cnt >= 1 {
            mismatch_logged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        mismatch_logged,
        "expected agent.remediation_mismatch audit log for spoofed Agent B result"
    );

    // Verify Agent A's req3 remained untouched (dispatched, 0 executions)
    let req3_after = read_json(
        http.get(format!(
            "{http_base}/api/v1/remediations?agent_id={agent_a_id}"
        ))
        .bearer_auth(&op_tok)
        .send()
        .await
        .unwrap(),
    )
    .await;
    let req3_row = req3_after["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|it| it["id"] == req3_id.to_string())
        .unwrap();
    assert_eq!(req3_row["status"], "dispatched");
    assert!(req3_row["executions"].as_array().unwrap().is_empty());

    // Verify full append-only audit trail via GET /api/v1/audit-logs
    let audits_json = read_json(
        http.get(format!("{http_base}/api/v1/audit-logs?limit=200"))
            .bearer_auth(&admin1_tok)
            .send()
            .await
            .unwrap(),
    )
    .await;
    let actions: Vec<&str> = audits_json["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["action"].as_str().unwrap())
        .collect();
    for expected_action in [
        "remediation.requested",
        "remediation.approval_denied",
        "remediation.approved",
        "remediation.rejected",
        "remediation.executed",
        "agent.remediation_mismatch",
    ] {
        assert!(
            actions.contains(&expected_action),
            "missing expected audit action {expected_action} in {actions:?}"
        );
    }

    drop(tx_b);
    drop(http);
    let _ = shutdown_tx.send(true);
    rev_handle.abort();
    let _ = rem_worker_handle.await;
    let _ = ctrl_handle.await;
    let _ = sse_handle.await;
    let _ = http_handle.await;
    let _ = grpc_handle.await;
}
