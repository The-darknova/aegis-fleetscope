use std::collections::HashMap;
use std::net::SocketAddr;
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;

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
    ScanEventPayload,
};
use aegis_backend::pki::internal_ca::InternalCaIssuer;
use aegis_database::{
    app_pool, migrate, migrator_pool, with_tenant_tx, DatabaseError, PgPool, TenantContext,
};
use aegis_proto::aegis::v1::agent_service_client::AgentServiceClient;
use aegis_proto::aegis::v1::{server_message, AgentMessage, EnrollRequest, HostMetadata};
use async_nats::jetstream;
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::SigningKey;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use rand::rngs::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use testcontainers::core::{ContainerAsync, IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use testcontainers_modules::postgres::Postgres as PostgresImage;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, RwLock};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Code;
use uuid::Uuid;

const INIT_ROLES_SQL: &str = include_str!("../../../deploy/compose/init-roles.sql");

// =============================================================================
// In-process RS256 OIDC Test Provider (Discovery, JWKS, Authorize, Token/PKCE)
// =============================================================================

#[derive(Clone)]
struct OidcAuthCodeRecord {
    nonce: String,
    code_challenge: String,
    email: String,
    email_verified: bool,
    sub: String,
    groups: Vec<String>,
    tamper_nonce: bool,
}

#[derive(Clone)]
struct TestOidcState {
    issuer: String,
    kid: String,
    rsa_encoding_key: EncodingKey,
    n_b64: String,
    e_b64: String,
    codes: Arc<RwLock<HashMap<String, OidcAuthCodeRecord>>>,
    next_tamper_nonce: Arc<RwLock<bool>>,
    next_email: Arc<RwLock<String>>,
    next_email_verified: Arc<RwLock<bool>>,
    next_sub: Arc<RwLock<String>>,
    next_groups: Arc<RwLock<Vec<String>>>,
}

impl TestOidcState {
    fn new(issuer: String) -> Self {
        let pem_out = StdCommand::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey RSA 2048");
        assert!(pem_out.status.success(), "openssl genpkey failed");
        let priv_pem = pem_out.stdout;

        let mut mod_child = StdCommand::new("openssl")
            .args(["rsa", "-modulus", "-noout"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn openssl rsa -modulus");
        {
            use std::io::Write;
            mod_child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&priv_pem)
                .unwrap();
        }
        let mod_out = mod_child.wait_with_output().unwrap();
        assert!(mod_out.status.success());
        let mod_str = String::from_utf8(mod_out.stdout).unwrap();
        let hex_mod = mod_str
            .trim()
            .strip_prefix("Modulus=")
            .expect("Modulus= prefix");
        let mod_bytes = hex::decode(hex_mod).expect("decode modulus hex");

        Self {
            issuer,
            kid: "test-oidc-rsa-1".to_string(),
            rsa_encoding_key: EncodingKey::from_rsa_pem(&priv_pem).expect("RSA EncodingKey"),
            n_b64: URL_SAFE_NO_PAD.encode(&mod_bytes),
            e_b64: "AQAB".to_string(),
            codes: Arc::new(RwLock::new(HashMap::new())),
            next_tamper_nonce: Arc::new(RwLock::new(false)),
            next_email: Arc::new(RwLock::new("oidc.user@orga.test".to_string())),
            next_email_verified: Arc::new(RwLock::new(true)),
            next_sub: Arc::new(RwLock::new("oidc-sub-1".to_string())),
            next_groups: Arc::new(RwLock::new(vec!["sec-operators".to_string()])),
        }
    }
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    redirect_uri: String,
    state: String,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

async fn oidc_discovery(State(st): State<TestOidcState>) -> Json<Value> {
    Json(json!({
        "issuer": st.issuer,
        "authorization_endpoint": format!("{}/authorize", st.issuer),
        "token_endpoint": format!("{}/token", st.issuer),
        "jwks_uri": format!("{}/jwks.json", st.issuer),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "profile", "groups"],
        "claims_supported": ["sub", "email", "name", "groups"]
    }))
}

async fn oidc_jwks(State(st): State<TestOidcState>) -> Json<Value> {
    Json(json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": st.kid,
            "n": st.n_b64,
            "e": st.e_b64,
        }]
    }))
}

async fn oidc_authorize(
    State(st): State<TestOidcState>,
    Query(q): Query<AuthorizeQuery>,
) -> impl IntoResponse {
    assert_eq!(q.code_challenge_method.as_deref(), Some("S256"));
    let code = Uuid::new_v4().to_string();
    let tamper_nonce = *st.next_tamper_nonce.read().await;
    let email = st.next_email.read().await.clone();
    let email_verified = *st.next_email_verified.read().await;
    let sub = st.next_sub.read().await.clone();
    let groups = st.next_groups.read().await.clone();
    st.codes.write().await.insert(
        code.clone(),
        OidcAuthCodeRecord {
            nonce: q.nonce.unwrap_or_default(),
            code_challenge: q.code_challenge.unwrap_or_default(),
            email,
            email_verified,
            sub,
            groups,
            tamper_nonce,
        },
    );
    let sep = if q.redirect_uri.contains('?') {
        '&'
    } else {
        '?'
    };
    let target = format!("{}{}code={}&state={}", q.redirect_uri, sep, code, q.state);
    Redirect::temporary(&target)
}

#[derive(Deserialize)]
struct TokenForm {
    code: String,
    code_verifier: String,
}

#[derive(Serialize)]
struct IdTokenPayload {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    nonce: String,
    email: String,
    email_verified: bool,
    name: String,
    groups: Vec<String>,
}

async fn oidc_token(
    State(st): State<TestOidcState>,
    Form(form): Form<TokenForm>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let rec = st.codes.write().await.remove(&form.code).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
    })?;

    let computed_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(form.code_verifier.as_bytes()));
    if computed_challenge != rec.code_challenge {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(
                json!({"error": "invalid_grant", "error_description": "PKCE verification failed"}),
            ),
        ));
    }

    let now = Utc::now().timestamp();
    let nonce = if rec.tamper_nonce {
        "tampered-nonce".to_string()
    } else {
        rec.nonce
    };
    let claims = IdTokenPayload {
        iss: st.issuer.clone(),
        sub: rec.sub,
        aud: "aegis-test-client".to_string(),
        exp: now + 300,
        iat: now,
        nonce,
        email: rec.email,
        email_verified: rec.email_verified,
        name: "OIDC User".to_string(),
        groups: rec.groups,
    };

    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(st.kid.clone());
    let id_token = encode(&header, &claims, &st.rsa_encoding_key).expect("sign RS256 id_token");

    Ok(Json(json!({
        "access_token": "oidc-provider-access-token",
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
    })))
}

// =============================================================================
// Infra + Test Helpers
// =============================================================================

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
    let app = wait_for_pool(&app_url, 20, false).await;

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
) -> Channel {
    let mut tls = ClientTlsConfig::new()
        .domain_name("localhost")
        .ca_certificate(Certificate::from_pem(ca_cert_pem));
    if let Some((cert_pem, key_pem)) = client_identity {
        tls = tls.identity(Identity::from_pem(cert_pem, key_pem));
    }

    Endpoint::from_shared(format!("https://127.0.0.1:{}", addr.port()))
        .expect("valid endpoint")
        .tls_config(tls)
        .expect("tls config")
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

async fn drive_oidc_callback(
    http: &openidconnect::reqwest::Client,
    base: &str,
    org_slug: &str,
) -> openidconnect::reqwest::Response {
    let start_resp = http
        .get(format!("{base}/api/v1/auth/oidc/start?org_slug={org_slug}"))
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start = read_json(start_resp).await;
    let authz = http
        .get(start["authorization_url"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(authz.status(), StatusCode::TEMPORARY_REDIRECT);
    let loc =
        openidconnect::url::Url::parse(authz.headers().get("location").unwrap().to_str().unwrap())
            .unwrap();
    let code = loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    http.get(format!(
        "{base}/api/v1/auth/oidc/callback?code={code}&state={}",
        start["state"].as_str().unwrap()
    ))
    .send()
    .await
    .unwrap()
}

#[tokio::test]
async fn phase5_auth_oidc_rbac_dispatch_and_sse_suite() {
    let (_pg, _nats, migrator, app, nats_client, js) = start_infra().await;

    // Generate PKI & Ed25519 keys
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Aegis Phase5 Test CA");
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
    let rem_signer = Arc::new(RemediationSigner::from_pkcs8_pem("phase5-v1", &rem_pem).unwrap());

    let jwt_sk = SigningKey::generate(&mut OsRng);
    let jwt_priv = jwt_sk.to_pkcs8_pem(LineEnding::LF).unwrap();
    let jwt_pub = jwt_sk
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let jwt = Arc::new(JwtManager::from_ed_pem(jwt_priv.as_bytes(), jwt_pub.as_bytes()).unwrap());

    // Bind ephemeral HTTP & OIDC & gRPC listeners
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_base = format!("http://127.0.0.1:{}", http_addr.port());

    let oidc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let oidc_addr = oidc_listener.local_addr().unwrap();
    let oidc_issuer = format!("http://127.0.0.1:{}", oidc_addr.port());

    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();

    // Start in-process OIDC provider
    let oidc_state = TestOidcState::new(oidc_issuer.clone());
    let oidc_router = Router::new()
        .route("/.well-known/openid-configuration", get(oidc_discovery))
        .route("/jwks.json", get(oidc_jwks))
        .route("/authorize", get(oidc_authorize))
        .route("/token", post(oidc_token))
        .with_state(oidc_state.clone());

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut oidc_sd = shutdown_rx.clone();
    let oidc_handle = tokio::spawn(async move {
        let _ = axum::serve(oidc_listener, oidc_router)
            .with_graceful_shutdown(async move {
                let _ = oidc_sd.changed().await;
            })
            .await;
    });

    // Start backend bridges, HTTP REST/SSE server, and Tonic mTLS gRPC server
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

    // Seed Org A (with OIDC config) + Org B + users + HG_1 / HG_2
    let org_a = Uuid::new_v4();
    let org_b = Uuid::new_v4();
    let owner_a = Uuid::new_v4();
    let admin_a = Uuid::new_v4();
    let op_hg1_a = Uuid::new_v4();
    let auditor_a = Uuid::new_v4();
    let owner_b = Uuid::new_v4();
    let hg_1 = Uuid::new_v4();
    let hg_2 = Uuid::new_v4();

    let oidc_json = json!({
        "issuer_url": oidc_issuer,
        "client_id": "aegis-test-client",
        "client_secret": "aegis-test-secret",
        "redirect_url": format!("{http_base}/api/v1/auth/oidc/callback"),
        "groups_claim": "groups",
        "role_map": {
            "sec-operators": "operator",
            "sec-admins": "admin"
        }
    });

    sqlx::query(
        "INSERT INTO organizations (id, slug, name, oidc_config)
         VALUES ($1, 'org-a', 'Org A', $3), ($2, 'org-b', 'Org B', NULL)",
    )
    .bind(org_a)
    .bind(org_b)
    .bind(&oidc_json)
    .execute(&migrator)
    .await
    .expect("seed orgs");

    let pw_owner = hash_password("OwnerPass123!".to_string()).await.unwrap();
    let pw_admin = hash_password("AdminPass123!".to_string()).await.unwrap();
    let pw_op = hash_password("OpHg1Pass123!".to_string()).await.unwrap();
    let pw_aud = hash_password("AuditorPass123!".to_string()).await.unwrap();
    let pw_b = hash_password("OrgBPass123!".to_string()).await.unwrap();

    for (uid, email, name, hash) in [
        (owner_a, "owner@orga.test", "Owner A", pw_owner),
        (admin_a, "admin@orga.test", "Admin A", pw_admin),
        (op_hg1_a, "op_hg1@orga.test", "Op HG1", pw_op),
        (auditor_a, "auditor@orga.test", "Auditor A", pw_aud),
        (owner_b, "owner@orgb.test", "Owner B", pw_b),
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
                 VALUES ($1, $2, 'owner', '{}'),
                        ($1, $3, 'admin', '{}'),
                        ($1, $4, 'operator', $6),
                        ($1, $5, 'auditor', '{}')",
            )
            .bind(org_a)
            .bind(owner_a)
            .bind(admin_a)
            .bind(op_hg1_a)
            .bind(auditor_a)
            .bind(vec![hg_1])
            .execute(&mut **tx)
            .await?;
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("seed Org A host groups and memberships");

    let sys_b = TenantContext::for_system(org_b);
    with_tenant_tx(&app, &sys_b, move |tx| {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO org_memberships (org_id, user_id, role, allowed_host_group_ids)
                 VALUES ($1, $2, 'owner', '{}')",
            )
            .bind(org_b)
            .bind(owner_b)
            .execute(&mut **tx)
            .await?;
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("seed Org B membership");

    let http = openidconnect::reqwest::Client::builder()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // -------------------------------------------------------------------------
    // 1. Local Auth, Refresh Rotation, Family Reuse Detection, and Logout
    // -------------------------------------------------------------------------
    let owner_login = login_user(&http, &http_base, "owner@orga.test", "OwnerPass123!").await;
    let owner_access = owner_login["access_token"].as_str().unwrap().to_string();
    let rt1 = owner_login["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(owner_login["role"], "owner");

    let me_resp = http
        .get(format!("{http_base}/api/v1/auth/me"))
        .bearer_auth(&owner_access)
        .send()
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me_json = read_json(me_resp).await;
    assert_eq!(me_json["email"], "owner@orga.test");
    assert_eq!(me_json["org_id"], org_a.to_string());

    // Rotate refresh_token -> rt2
    let rot_resp = send_json(
        http.post(format!("{http_base}/api/v1/auth/refresh")),
        &json!({ "refresh_token": rt1 }),
    )
    .await;
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rot_json = read_json(rot_resp).await;
    let rt2 = rot_json["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(rt1, rt2);

    // Replay already-rotated rt1 -> 401 AND revokes entire family_id
    let replay_resp = send_json(
        http.post(format!("{http_base}/api/v1/auth/refresh")),
        &json!({ "refresh_token": rt1 }),
    )
    .await;
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    // Subsequent refresh using valid rt2 in revoked family -> 401!
    let family_revoked_resp = send_json(
        http.post(format!("{http_base}/api/v1/auth/refresh")),
        &json!({ "refresh_token": rt2 }),
    )
    .await;
    assert_eq!(family_revoked_resp.status(), StatusCode::UNAUTHORIZED);

    // Confirm audit_logs recorded auth.refresh_reuse_detected
    let reuse_audits: i64 = with_tenant_tx(&app, &sys_a, move |tx| {
        Box::pin(async move {
            let c = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.refresh_reuse_detected' AND outcome = 'denied'",
            )
            .fetch_one(&mut **tx)
            .await?;
            Ok::<i64, DatabaseError>(c)
        })
    })
    .await
    .unwrap();
    assert_eq!(reuse_audits, 2);

    // Login again and verify logout revokes refresh session
    let login2 = login_user(&http, &http_base, "owner@orga.test", "OwnerPass123!").await;
    let access2 = login2["access_token"].as_str().unwrap().to_string();
    let rt3 = login2["refresh_token"].as_str().unwrap().to_string();
    let logout_resp = send_json(
        http.post(format!("{http_base}/api/v1/auth/logout"))
            .bearer_auth(&access2),
        &json!({ "refresh_token": rt3 }),
    )
    .await;
    assert_eq!(logout_resp.status(), StatusCode::NO_CONTENT);

    let post_logout_refresh = send_json(
        http.post(format!("{http_base}/api/v1/auth/refresh")),
        &json!({ "refresh_token": rt3 }),
    )
    .await;
    assert_eq!(post_logout_refresh.status(), StatusCode::UNAUTHORIZED);

    // Wrong password records auth.login_failed audit log
    let bad_login = send_json(
        http.post(format!("{http_base}/api/v1/auth/login")),
        &json!({ "email": "owner@orga.test", "password": "WrongPassword!" }),
    )
    .await;
    assert_eq!(bad_login.status(), StatusCode::UNAUTHORIZED);
    let login_fail_audits: i64 = with_tenant_tx(&app, &sys_a, move |tx| {
        Box::pin(async move {
            let c = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.login_failed' AND outcome = 'denied'",
            )
            .fetch_one(&mut **tx)
            .await?;
            Ok::<i64, DatabaseError>(c)
        })
    })
    .await
    .unwrap();
    assert!(
        login_fail_audits >= 1,
        "expected auth.login_failed audit row"
    );

    // Cross-user logout returns 403, writes auth.logout_denied, and leaves target token active
    let target_admin_login =
        login_user(&http, &http_base, "admin@orga.test", "AdminPass123!").await;
    let target_admin_rt = target_admin_login["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    let cross_logout = send_json(
        http.post(format!("{http_base}/api/v1/auth/logout"))
            .bearer_auth(&owner_access),
        &json!({ "refresh_token": target_admin_rt }),
    )
    .await;
    assert_eq!(cross_logout.status(), StatusCode::FORBIDDEN);
    let logout_denied_audits: i64 = with_tenant_tx(&app, &sys_a, move |tx| {
        Box::pin(async move {
            let c = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.logout_denied' AND outcome = 'denied'",
            )
            .fetch_one(&mut **tx)
            .await?;
            Ok::<i64, DatabaseError>(c)
        })
    })
    .await
    .unwrap();
    assert_eq!(logout_denied_audits, 1);
    let still_active_refresh = send_json(
        http.post(format!("{http_base}/api/v1/auth/refresh")),
        &json!({ "refresh_token": target_admin_rt }),
    )
    .await;
    assert_eq!(still_active_refresh.status(), StatusCode::OK);

    // -------------------------------------------------------------------------
    // 2. Real Local OIDC PKCE Flow (valid + invalid state + tampered nonce)
    // -------------------------------------------------------------------------
    let start_resp = http
        .get(format!("{http_base}/api/v1/auth/oidc/start?org_slug=org-a"))
        .send()
        .await
        .unwrap();
    assert_eq!(start_resp.status(), StatusCode::OK);
    let start_json = read_json(start_resp).await;
    let auth_url = start_json["authorization_url"].as_str().unwrap();
    let state_param = start_json["state"].as_str().unwrap();
    assert!(auth_url.contains("code_challenge_method=S256"));

    // Follow authorization endpoint to obtain code
    let authz_resp = http.get(auth_url).send().await.unwrap();
    assert_eq!(authz_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    let loc = authz_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let loc_url = openidconnect::url::Url::parse(loc).unwrap();
    let code_param = loc_url
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // Invalid state fails (401)
    let bad_state_resp = http
        .get(format!(
            "{http_base}/api/v1/auth/oidc/callback?code={code_param}&state=wrong-state"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_state_resp.status(), StatusCode::UNAUTHORIZED);

    // Valid callback completes PKCE S256, validates RS256 ID token + nonce, maps sec-operators -> operator
    let cb_resp = http
        .get(format!(
            "{http_base}/api/v1/auth/oidc/callback?code={code_param}&state={state_param}"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(cb_resp.status(), StatusCode::OK);
    let cb_json = read_json(cb_resp).await;
    assert_eq!(cb_json["role"], "operator");
    let oidc_access = cb_json["access_token"].as_str().unwrap();
    let oidc_me = http
        .get(format!("{http_base}/api/v1/auth/me"))
        .bearer_auth(oidc_access)
        .send()
        .await
        .unwrap();
    assert_eq!(oidc_me.status(), StatusCode::OK);
    let oidc_me_json = read_json(oidc_me).await;
    assert_eq!(oidc_me_json["email"], "oidc.user@orga.test");
    assert_eq!(oidc_me_json["role"], "operator");

    // Tampered nonce in ID token must fail with 401
    *oidc_state.next_tamper_nonce.write().await = true;
    let start2_resp = http
        .get(format!("{http_base}/api/v1/auth/oidc/start?org_slug=org-a"))
        .send()
        .await
        .unwrap();
    let start2 = read_json(start2_resp).await;
    let authz2 = http
        .get(start2["authorization_url"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let loc2 =
        openidconnect::url::Url::parse(authz2.headers().get("location").unwrap().to_str().unwrap())
            .unwrap();
    let code2 = loc2
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let tampered_cb = http
        .get(format!(
            "{http_base}/api/v1/auth/oidc/callback?code={code2}&state={}",
            start2["state"].as_str().unwrap()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(tampered_cb.status(), StatusCode::UNAUTHORIZED);
    *oidc_state.next_tamper_nonce.write().await = false;

    // OIDC query validation (422 on empty org_slug / code / state)
    assert_eq!(
        http.get(format!("{http_base}/api/v1/auth/oidc/start?org_slug="))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        http.get(format!(
            "{http_base}/api/v1/auth/oidc/callback?code=&state=abc"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        http.get(format!(
            "{http_base}/api/v1/auth/oidc/callback?code=abc&state="
        ))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // PATCH /api/v1/orgs/current with invalid oidc_config returns 422
    let bad_oidc_patch = send_json(
        http.patch(format!("{http_base}/api/v1/orgs/current"))
            .bearer_auth(&owner_access),
        &json!({
            "oidc_config": {
                "issuer_url": "not-a-valid-url",
                "client_id": ""
            }
        }),
    )
    .await;
    assert_eq!(bad_oidc_patch.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Unmapped OIDC role returns 403 and records auth.oidc_failed audit log
    *oidc_state.next_groups.write().await = vec!["unmapped-group".to_string()];
    let unmapped_cb = drive_oidc_callback(&http, &http_base, "org-a").await;
    assert_eq!(unmapped_cb.status(), StatusCode::FORBIDDEN);
    *oidc_state.next_groups.write().await = vec!["sec-operators".to_string()];

    let oidc_fail_audits: i64 = with_tenant_tx(&app, &sys_a, move |tx| {
        Box::pin(async move {
            let c = sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.oidc_failed' AND outcome = 'denied'",
            )
            .fetch_one(&mut **tx)
            .await?;
            Ok::<i64, DatabaseError>(c)
        })
    })
    .await
    .unwrap();
    assert!(oidc_fail_audits >= 1, "expected auth.oidc_failed audit row");

    // OIDC login with email_verified: false fails closed (401/403)
    *oidc_state.next_email.write().await = "unverified@orga.test".to_string();
    *oidc_state.next_sub.write().await = "oidc-sub-unverified".to_string();
    *oidc_state.next_email_verified.write().await = false;
    let unverified_cb = drive_oidc_callback(&http, &http_base, "org-a").await;
    assert!(
        unverified_cb.status() == StatusCode::UNAUTHORIZED
            || unverified_cb.status() == StatusCode::FORBIDDEN,
        "unverified email must fail closed, got {}",
        unverified_cb.status()
    );
    *oidc_state.next_email_verified.write().await = true;

    // OIDC login matching existing local user email returns 403 without overwriting auth_provider/oidc_subject
    *oidc_state.next_email.write().await = "owner@orga.test".to_string();
    *oidc_state.next_sub.write().await = "oidc-sub-forged-owner".to_string();
    *oidc_state.next_groups.write().await = vec!["sec-admins".to_string()];
    let conflict_cb = drive_oidc_callback(&http, &http_base, "org-a").await;
    assert_eq!(conflict_cb.status(), StatusCode::FORBIDDEN);
    let (owner_provider, owner_sub): (String, Option<String>) = sqlx::query_as(
        "SELECT auth_provider, oidc_subject FROM users WHERE email = 'owner@orga.test'",
    )
    .fetch_one(&migrator)
    .await
    .unwrap();
    assert_eq!(owner_provider, "local");
    assert!(
        owner_sub.is_none(),
        "local account oidc_subject must remain NULL, got {owner_sub:?}"
    );
    *oidc_state.next_email.write().await = "oidc.user@orga.test".to_string();
    *oidc_state.next_sub.write().await = "oidc-sub-1".to_string();
    *oidc_state.next_groups.write().await = vec!["sec-operators".to_string()];

    // -------------------------------------------------------------------------
    // 3. RBAC Matrix, Host-Group Scope, 422 Validation, ControlStream & Revoke
    // -------------------------------------------------------------------------
    let admin_tok = login_user(&http, &http_base, "admin@orga.test", "AdminPass123!").await
        ["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let op_hg1_tok = login_user(&http, &http_base, "op_hg1@orga.test", "OpHg1Pass123!").await
        ["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let aud_tok = login_user(&http, &http_base, "auditor@orga.test", "AuditorPass123!").await
        ["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let org_b_tok = login_user(&http, &http_base, "owner@orgb.test", "OrgBPass123!").await
        ["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // PATCH /api/v1/orgs/current: Owner=200, Admin=403, Operator=403, Auditor=403
    for (tok, expected) in [
        (&owner_access, StatusCode::OK),
        (&admin_tok, StatusCode::FORBIDDEN),
        (&op_hg1_tok, StatusCode::FORBIDDEN),
        (&aud_tok, StatusCode::FORBIDDEN),
    ] {
        let r = send_json(
            http.patch(format!("{http_base}/api/v1/orgs/current"))
                .bearer_auth(tok),
            &json!({ "name": "Org A Updated" }),
        )
        .await;
        assert_eq!(r.status(), expected);
    }

    // Admin cannot invite an Owner (403); Owner can invite an Admin (201); Operator=403
    let admin_grant_owner = send_json(
        http.post(format!("{http_base}/api/v1/orgs/members"))
            .bearer_auth(&admin_tok),
        &json!({
            "email": "newowner@orga.test",
            "display_name": "New Owner",
            "role": "owner"
        }),
    )
    .await;
    assert_eq!(admin_grant_owner.status(), StatusCode::FORBIDDEN);

    let owner_grant_admin = send_json(
        http.post(format!("{http_base}/api/v1/orgs/members"))
            .bearer_auth(&owner_access),
        &json!({
            "email": "newadmin@orga.test",
            "display_name": "New Admin",
            "role": "admin"
        }),
    )
    .await;
    assert_eq!(owner_grant_admin.status(), StatusCode::CREATED);

    // 422 Validation errors
    let bad_policy = send_json(
        http.post(format!("{http_base}/api/v1/policies"))
            .bearer_auth(&admin_tok),
        &json!({
            "name": "bad",
            "engine": "unknown",
            "target_type": "host",
            "profile_id": "cis",
            "content_ref": "/tmp/a.xml"
        }),
    )
    .await;
    assert_eq!(bad_policy.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let bad_token = send_json(
        http.post(format!("{http_base}/api/v1/enrollment-tokens"))
            .bearer_auth(&admin_tok),
        &json!({
            "label": "bad",
            "max_uses": 0,
            "expires_in_hours": 1
        }),
    )
    .await;
    assert_eq!(bad_token.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Admin creates Policy (Operator/Auditor get 403)
    for (tok, expected) in [
        (&aud_tok, StatusCode::FORBIDDEN),
        (&op_hg1_tok, StatusCode::FORBIDDEN),
    ] {
        let r = send_json(
            http.post(format!("{http_base}/api/v1/policies"))
                .bearer_auth(tok),
            &json!({
                "name": "cis-host",
                "engine": "openscap",
                "target_type": "host",
                "profile_id": "cis",
                "content_ref": "/scap/cis.xml"
            }),
        )
        .await;
        assert_eq!(r.status(), expected);
    }
    let pol_resp = send_json(
        http.post(format!("{http_base}/api/v1/policies"))
            .bearer_auth(&admin_tok),
        &json!({
            "name": "cis-host",
            "engine": "openscap",
            "target_type": "host",
            "profile_id": "cis",
            "content_ref": "/scap/cis.xml"
        }),
    )
    .await;
    assert_eq!(pol_resp.status(), StatusCode::CREATED);
    let policy_id = read_json(pol_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Admin creates enrollment tokens for HG_1 and HG_2 (Operator gets 403)
    let op_tok_deny = send_json(
        http.post(format!("{http_base}/api/v1/enrollment-tokens"))
            .bearer_auth(&op_hg1_tok),
        &json!({ "label": "nope", "max_uses": 1, "expires_in_hours": 1 }),
    )
    .await;
    assert_eq!(op_tok_deny.status(), StatusCode::FORBIDDEN);

    let tok1_resp = send_json(
        http.post(format!("{http_base}/api/v1/enrollment-tokens"))
            .bearer_auth(&admin_tok),
        &json!({ "label": "hg1", "host_group_id": hg_1, "max_uses": 1, "expires_in_hours": 1 }),
    )
    .await;
    let tok1_json = read_json(tok1_resp).await;
    let tok2_resp = send_json(
        http.post(format!("{http_base}/api/v1/enrollment-tokens"))
            .bearer_auth(&admin_tok),
        &json!({ "label": "hg2", "host_group_id": hg_2, "max_uses": 1, "expires_in_hours": 1 }),
    )
    .await;
    let tok2_json = read_json(tok2_resp).await;

    // Enroll agent_1 (HG_1) and agent_2 (HG_2) over Tonic TLS 1.3
    let unauth_ch = connect_grpc_channel(grpc_addr, &ca_cert_pem, None).await;
    let mut enroll_client = AgentServiceClient::new(unauth_ch);
    let kp1 = KeyPair::generate().unwrap();
    let csr1 = CertificateParams::default()
        .serialize_request(&kp1)
        .unwrap();
    let enr1 = enroll_client
        .enroll(EnrollRequest {
            enrollment_token: tok1_json["plaintext_token"].as_str().unwrap().to_string(),
            csr_pem: csr1.pem().unwrap().into_bytes(),
            host: Some(HostMetadata {
                hostname: "agent-hg1".to_string(),
                kind: "linux_host".to_string(),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    let agent_1_id = Uuid::parse_str(&enr1.agent_id).unwrap();

    let kp2 = KeyPair::generate().unwrap();
    let csr2 = CertificateParams::default()
        .serialize_request(&kp2)
        .unwrap();
    let enr2 = enroll_client
        .enroll(EnrollRequest {
            enrollment_token: tok2_json["plaintext_token"].as_str().unwrap().to_string(),
            csr_pem: csr2.pem().unwrap().into_bytes(),
            host: Some(HostMetadata {
                hostname: "agent-hg2".to_string(),
                kind: "linux_host".to_string(),
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    let agent_2_id = Uuid::parse_str(&enr2.agent_id).unwrap();

    // Scoped Operator (HG_1) checks
    let list_scoped_resp = http
        .get(format!("{http_base}/api/v1/agents"))
        .bearer_auth(&op_hg1_tok)
        .send()
        .await
        .unwrap();
    let list_scoped = read_json(list_scoped_resp).await;
    assert_eq!(list_scoped["total"], 1);
    assert_eq!(list_scoped["items"][0]["id"], agent_1_id.to_string());

    assert_eq!(
        http.get(format!("{http_base}/api/v1/agents/{agent_1_id}"))
            .bearer_auth(&op_hg1_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!("{http_base}/api/v1/agents/{agent_2_id}"))
            .bearer_auth(&op_hg1_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_json(
            http.patch(format!("{http_base}/api/v1/agents/{agent_2_id}"))
                .bearer_auth(&op_hg1_tok),
            &json!({ "host_group_id": hg_1 }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_json(
            http.post(format!("{http_base}/api/v1/scans"))
                .bearer_auth(&op_hg1_tok),
            &json!({ "agent_id": agent_2_id, "policy_id": policy_id }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    // Auditor cannot trigger scan (403)
    assert_eq!(
        send_json(
            http.post(format!("{http_base}/api/v1/scans"))
                .bearer_auth(&aud_tok),
            &json!({ "agent_id": agent_1_id, "policy_id": policy_id }),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    // Audit logs RBAC: Operator -> 403; Auditor / Admin / Owner -> 200
    assert_eq!(
        http.get(format!("{http_base}/api/v1/audit-logs"))
            .bearer_auth(&op_hg1_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    for tok in [&aud_tok, &admin_tok, &owner_access] {
        assert_eq!(
            http.get(format!("{http_base}/api/v1/audit-logs"))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    // Host-group validation: non-existent host_group_ids on policy -> 422
    let unknown_hg = Uuid::new_v4();
    let bad_hg_policy = send_json(
        http.post(format!("{http_base}/api/v1/policies"))
            .bearer_auth(&admin_tok),
        &json!({
            "name": "bad-hg-policy",
            "engine": "openscap",
            "target_type": "host",
            "profile_id": "cis",
            "content_ref": "/scap/cis.xml",
            "host_group_ids": [unknown_hg]
        }),
    )
    .await;
    assert_eq!(bad_hg_policy.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Foreign tenant host_group_ids UUID on policy -> 422
    let foreign_hg_policy = send_json(
        http.post(format!("{http_base}/api/v1/policies"))
            .bearer_auth(&org_b_tok),
        &json!({
            "name": "foreign-hg-policy",
            "engine": "openscap",
            "target_type": "host",
            "profile_id": "cis",
            "content_ref": "/scap/cis.xml",
            "host_group_ids": [hg_1]
        }),
    )
    .await;
    assert_eq!(foreign_hg_policy.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Host-group validation: scan on agent outside policy.host_group_ids -> 422
    let hg1_policy_resp = send_json(
        http.post(format!("{http_base}/api/v1/policies"))
            .bearer_auth(&admin_tok),
        &json!({
            "name": "hg1-only-policy",
            "engine": "openscap",
            "target_type": "host",
            "profile_id": "cis",
            "content_ref": "/scap/cis.xml",
            "host_group_ids": [hg_1]
        }),
    )
    .await;
    assert_eq!(hg1_policy_resp.status(), StatusCode::CREATED);
    let hg1_policy_id = read_json(hg1_policy_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let out_of_policy_scan = send_json(
        http.post(format!("{http_base}/api/v1/scans"))
            .bearer_auth(&admin_tok),
        &json!({ "agent_id": agent_2_id, "policy_id": hg1_policy_id }),
    )
    .await;
    assert_eq!(
        out_of_policy_scan.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Connect agent_1 to ControlStream over mTLS, trigger POST /api/v1/scans -> ScanCommand arrives
    let kp1_pem = kp1.serialize_pem();
    let ch1 = connect_grpc_channel(
        grpc_addr,
        &ca_cert_pem,
        Some((&enr1.client_cert_pem, kp1_pem.as_bytes())),
    )
    .await;
    let mut client1 = AgentServiceClient::new(ch1);
    let (tx1, rx1) = mpsc::channel::<AgentMessage>(8);
    let mut inbound1 = client1
        .control_stream(ReceiverStream::new(rx1))
        .await
        .expect("ControlStream agent_1")
        .into_inner();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let scan_resp = send_json(
        http.post(format!("{http_base}/api/v1/scans"))
            .bearer_auth(&op_hg1_tok),
        &json!({ "agent_id": agent_1_id, "policy_id": policy_id }),
    )
    .await;
    assert_eq!(scan_resp.status(), StatusCode::ACCEPTED);
    let scan_json = read_json(scan_resp).await;
    let triggered_job_id = scan_json["id"].as_str().unwrap();

    let server_msg = tokio::time::timeout(Duration::from_secs(5), inbound1.next())
        .await
        .expect("ScanCommand timeout")
        .expect("ControlStream item")
        .expect("valid ServerMessage");
    match server_msg.payload.unwrap() {
        server_message::Payload::Scan(cmd) => {
            assert_eq!(cmd.scan_job_id, triggered_job_id);
            assert_eq!(cmd.engine, "openscap");
        }
        other => panic!("expected ScanCommand, got {other:?}"),
    }

    // Trigger POST /api/v1/agents/{id}/revoke -> active ControlStream disconnects immediately
    let rev_resp = send_json(
        http.post(format!("{http_base}/api/v1/agents/{agent_1_id}/revoke"))
            .bearer_auth(&admin_tok),
        &json!({ "reason": "decommissioned" }),
    )
    .await;
    assert_eq!(rev_resp.status(), StatusCode::NO_CONTENT);

    let rev_term = tokio::time::timeout(Duration::from_secs(5), inbound1.next())
        .await
        .expect("revocation disconnect timeout")
        .expect("stream yielded termination");
    assert_eq!(
        rev_term
            .expect_err("ControlStream must close on revocation")
            .code(),
        Code::PermissionDenied
    );
    drop(tx1);

    // -------------------------------------------------------------------------
    // 4. SSE Tenant & Host-Group Isolation (/api/v1/events/stream)
    // -------------------------------------------------------------------------
    let mut sse_a = http
        .get(format!("{http_base}/api/v1/events/stream"))
        .bearer_auth(&op_hg1_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_a.status(), StatusCode::OK);

    let mut sse_b = http
        .get(format!("{http_base}/api/v1/events/stream"))
        .bearer_auth(&org_b_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(sse_b.status(), StatusCode::OK);

    tokio::time::sleep(Duration::from_millis(100)).await;

    let pub_sse = NatsPublisher::new(js.clone());
    let ev_a_hg1 = Uuid::new_v4();
    let ev_a_hg2 = Uuid::new_v4();
    let ev_b = Uuid::new_v4();

    pub_sse
        .publish_scan_event(
            org_a,
            &ScanEventPayload {
                event_id: Uuid::new_v4(),
                event_type: "scan.completed".to_string(),
                org_id: org_a,
                agent_id: agent_1_id,
                host_group_id: Some(hg_1),
                resource_id: ev_a_hg1,
                status: "completed".to_string(),
                occurred_at: Utc::now(),
            },
        )
        .await
        .unwrap();
    pub_sse
        .publish_scan_event(
            org_a,
            &ScanEventPayload {
                event_id: Uuid::new_v4(),
                event_type: "scan.completed".to_string(),
                org_id: org_a,
                agent_id: agent_2_id,
                host_group_id: Some(hg_2),
                resource_id: ev_a_hg2,
                status: "completed".to_string(),
                occurred_at: Utc::now(),
            },
        )
        .await
        .unwrap();
    pub_sse
        .publish_scan_event(
            org_b,
            &ScanEventPayload {
                event_id: Uuid::new_v4(),
                event_type: "scan.completed".to_string(),
                org_id: org_b,
                agent_id: Uuid::new_v4(),
                host_group_id: None,
                resource_id: ev_b,
                status: "completed".to_string(),
                occurred_at: Utc::now(),
            },
        )
        .await
        .unwrap();

    // Collect chunks for 500ms on both SSE streams
    async fn collect_sse_window(resp: &mut openidconnect::reqwest::Response) -> String {
        let mut out = String::new();
        let deadline = tokio::time::sleep(Duration::from_millis(500));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => break,
                chunk = resp.chunk() => {
                    match chunk {
                        Ok(Some(bytes)) => out.push_str(&String::from_utf8_lossy(&bytes)),
                        _ => break,
                    }
                }
            }
        }
        out
    }

    let (body_a, body_b) = tokio::join!(
        collect_sse_window(&mut sse_a),
        collect_sse_window(&mut sse_b)
    );

    assert!(
        body_a.contains(&ev_a_hg1.to_string()),
        "Org A HG_1 operator must receive HG_1 event; got: {body_a}"
    );
    assert!(
        !body_a.contains(&ev_a_hg2.to_string()),
        "Org A HG_1 operator must NOT receive HG_2 event; got: {body_a}"
    );
    assert!(
        !body_a.contains(&ev_b.to_string()),
        "Org A user must NOT receive Org B event; got: {body_a}"
    );

    assert!(
        body_b.contains(&ev_b.to_string()),
        "Org B owner must receive Org B event; got: {body_b}"
    );
    assert!(
        !body_b.contains(&ev_a_hg1.to_string()) && !body_b.contains(&ev_a_hg2.to_string()),
        "Org B owner must NOT receive Org A events; got: {body_b}"
    );

    drop(sse_a);
    drop(sse_b);
    drop(http);

    let _ = shutdown_tx.send(true);
    rev_handle.abort();
    let _ = ctrl_handle.await;
    let _ = sse_handle.await;
    let _ = oidc_handle.await;
    let _ = http_handle.await;
    let _ = grpc_handle.await;
}
