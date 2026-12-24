use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aegis_backend::crypto::remediation_signer::RemediationSigner;
use aegis_backend::grpc::auth_interceptor::spawn_revocation_listener;
use aegis_backend::grpc::tls::build_mtls_server_config;
use aegis_backend::grpc::{serve_grpc_mtls, ActiveControlStreams, AgentGrpcService};
use aegis_backend::nats::{provision_streams, NatsPublisher, ScanEventPayload};
use aegis_backend::pki::internal_ca::InternalCaIssuer;
use aegis_backend::worker::run_scans_worker;
use aegis_backend::worker::scan_ingestor::DbScanIngestHandler;
use aegis_database::{
    app_pool, migrate, migrator_pool, with_tenant_tx, DatabaseError, OrgRole, PgPool, TenantContext,
};
use aegis_proto::aegis::v1::agent_message::Payload as AgentPayload;
use aegis_proto::aegis::v1::agent_service_client::AgentServiceClient;
use aegis_proto::aegis::v1::{AgentMessage, EnrollRequest, HostMetadata, ScanResultChunk};
use async_nats::jetstream;
use chrono::{Duration as ChronoDuration, Utc};
use ed25519_dalek::pkcs8::EncodePrivateKey;
use ed25519_dalek::SigningKey;
use futures::StreamExt;
use rand::rngs::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType,
};
use sha2::{Digest, Sha256};
use testcontainers::core::{ContainerAsync, IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{GenericImage, ImageExt};
use testcontainers_modules::postgres::Postgres as PostgresImage;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Mutex};
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use uuid::Uuid;

const INIT_ROLES_SQL: &str = include_str!("../../../deploy/compose/init-roles.sql");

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
        .push(DnType::CommonName, "Aegis Phase4 Test CA");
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
    let signer = RemediationSigner::from_pkcs8_pem("phase4-test-v1", &sk_pem)
        .expect("create remediation signer");

    TestPki {
        ca_cert_pem: ca_cert.pem().into_bytes(),
        ca_key_pem: ca_key.serialize_pem(),
        server_cert_pem: srv_cert.pem().into_bytes(),
        server_key_pem: srv_key.serialize_pem().into_bytes(),
        remediation_signer: Arc::new(signer),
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

async fn send_chunked_scan(
    tx: &mpsc::Sender<AgentMessage>,
    scan_job_id: Uuid,
    engine: &str,
    payload: &[u8],
) {
    let sha256_total = hex::encode(Sha256::digest(payload));
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![b"".as_slice()]
    } else {
        payload.chunks(65_536).collect()
    };

    for (idx, chunk_bytes) in chunks.iter().enumerate() {
        let is_final = idx + 1 == chunks.len();
        tx.send(AgentMessage {
            payload: Some(AgentPayload::ScanChunk(ScanResultChunk {
                scan_job_id: scan_job_id.to_string(),
                engine: engine.to_string(),
                seq: idx as u32,
                data: chunk_bytes.to_vec(),
                is_final,
                sha256_total: if is_final {
                    sha256_total.clone()
                } else {
                    String::new()
                },
                error: String::new(),
            })),
        })
        .await
        .expect("send scan chunk");
    }
}

async fn wait_for_scan_job_terminal(
    pool: &PgPool,
    ctx: &TenantContext,
    scan_job_id: Uuid,
) -> (String, Option<String>) {
    for _ in 0..80 {
        let row: (String, Option<String>) = with_tenant_tx(pool, ctx, move |tx| {
            Box::pin(async move {
                let r = sqlx::query_as::<_, (String, Option<String>)>(
                    "SELECT status, error_message FROM scan_jobs WHERE id = $1",
                )
                .bind(scan_job_id)
                .fetch_one(&mut **tx)
                .await?;
                Ok::<_, DatabaseError>(r)
            })
        })
        .await
        .expect("poll scan_jobs");

        if matches!(row.0.as_str(), "completed" | "failed") {
            return row;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    panic!("timed out waiting for scan_job {scan_job_id} to reach terminal state");
}

async fn create_scan_job(
    pool: &PgPool,
    ctx: &TenantContext,
    org_id: Uuid,
    agent_id: Uuid,
    policy_id: Uuid,
    engine: &str,
) -> Uuid {
    let job_id = Uuid::new_v4();
    let engine_owned = engine.to_string();
    with_tenant_tx(pool, ctx, move |tx| {
        Box::pin(async move {
            sqlx::query(
                "INSERT INTO scan_jobs (id, org_id, agent_id, policy_id, engine, status)
                 VALUES ($1, $2, $3, $4, $5, 'queued')",
            )
            .bind(job_id)
            .bind(org_id)
            .bind(agent_id)
            .bind(policy_id)
            .bind(engine_owned)
            .execute(&mut **tx)
            .await?;
            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("create scan_job");
    job_id
}

fn build_padded_openscap_arf(rules: &[(&str, &str, &str, &str, bool)], score: f32) -> Vec<u8> {
    let mut rule_defs = String::new();
    let mut rule_results = String::new();
    for &(id, title, sev, result, has_fix) in rules {
        let fix_xml = if has_fix {
            "<xccdf:fix system=\"urn:xccdf:fix:script:sh\">echo fixed</xccdf:fix>"
        } else {
            ""
        };
        rule_defs.push_str(&format!(
            "<xccdf:Rule id=\"{id}\" severity=\"{sev}\"><xccdf:title>{title}</xccdf:title>{fix_xml}</xccdf:Rule>"
        ));
        rule_results.push_str(&format!(
            "<xccdf:rule-result idref=\"{id}\" severity=\"{sev}\"><xccdf:result>{result}</xccdf:result></xccdf:rule-result>"
        ));
    }

    // Pad with an XML comment so total size exceeds 64 KiB and exercises multi-chunk streaming.
    let pad = "A".repeat(70 * 1024);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<arf:asset-report-collection xmlns:arf="http://scap.nist.gov/schema/asset-reporting-format/1.1"
                              xmlns:xccdf="http://checklists.nist.gov/xccdf/1.2">
  <!-- {pad} -->
  <arf:report-requests>
    <arf:report-request id="req-1">
      <arf:content>
        <xccdf:Benchmark id="xccdf_org.ssgproject.content_benchmark_LINUX">
          {rule_defs}
        </xccdf:Benchmark>
      </arf:content>
    </arf:report-request>
  </arf:report-requests>
  <arf:reports>
    <arf:report id="xccdf1">
      <arf:content>
        <xccdf:TestResult id="xccdf_org.open-scap_testresult_cis" start-time="2026-12-24T04:00:00Z" end-time="2026-12-24T04:01:00Z">
          {rule_results}
          <xccdf:score system="urn:xccdf:scoring:default" maximum="100">{score:.2}</xccdf:score>
        </xccdf:TestResult>
      </arf:content>
    </arf:report>
  </arf:reports>
</arf:asset-report-collection>"#
    )
    .into_bytes()
}

struct TrivyTestVuln<'a> {
    id: &'a str,
    pkg: &'a str,
    inst: &'a str,
    fixed: Option<&'a str>,
    sev: &'a str,
    title: &'a str,
}

fn build_padded_trivy_json(
    vulns: &[TrivyTestVuln<'_>],
    include_misconfig_and_secret: bool,
) -> Vec<u8> {
    let vuln_entries: Vec<serde_json::Value> = vulns
        .iter()
        .map(|v| {
            serde_json::json!({
                "VulnerabilityID": v.id,
                "PkgName": v.pkg,
                "InstalledVersion": v.inst,
                "FixedVersion": v.fixed.unwrap_or(""),
                "Severity": v.sev,
                "Title": v.title,
            })
        })
        .collect();

    let mut results = vec![serde_json::json!({
        "Target": "aegis-node:latest (alpine 3.20)",
        "Class": "os-pkgs",
        "Type": "alpine",
        "Vulnerabilities": vuln_entries,
    })];

    if include_misconfig_and_secret {
        results.push(serde_json::json!({
            "Target": "Dockerfile",
            "Class": "config",
            "Type": "dockerfile",
            "Misconfigurations": [
                {
                    "ID": "DS002",
                    "AVDID": "AVD-DS-0002",
                    "Title": "Image user should not be 'root'",
                    "Message": "Specify at least 1 USER command in Dockerfile",
                    "Severity": "HIGH",
                    "Status": "FAIL"
                },
                {
                    "ID": "DS026",
                    "AVDID": "AVD-DS-0026",
                    "Title": "Add HEALTHCHECK instruction",
                    "Severity": "LOW",
                    "Status": "PASS"
                }
            ]
        }));
        results.push(serde_json::json!({
            "Target": "config/secrets.env",
            "Class": "secret",
            "Secrets": [
                {
                    "RuleID": "aws-access-key-id",
                    "Category": "AWS",
                    "Severity": "CRITICAL",
                    "Title": "AWS Access Key ID"
                }
            ]
        }));
    }

    let doc = serde_json::json!({
        "SchemaVersion": 2,
        "ArtifactName": format!("aegis-node-{}", "x".repeat(70 * 1024)),
        "ArtifactType": "container_image",
        "Results": results,
    });
    serde_json::to_vec(&doc).expect("serialize trivy JSON")
}

#[tokio::test]
async fn phase4_chunked_scan_ingestion_and_drift_scoring_suite() {
    let (_pg, _nats, migrator, app, nats_client, js) = start_infra().await;
    let pki = generate_test_pki();

    let org_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let host_group_id = Uuid::new_v4();
    let openscap_policy_id = Uuid::new_v4();
    let trivy_policy_id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO organizations (id, slug, name) VALUES ($1, 'phase4-org', 'Phase 4 Org')",
    )
    .bind(org_id)
    .execute(&migrator)
    .await
    .expect("seed org");
    sqlx::query(
        "INSERT INTO users (id, email, display_name, auth_provider)
         VALUES ($1, 'sec@phase4.test', 'Sec', 'local')",
    )
    .bind(user_id)
    .execute(&migrator)
    .await
    .expect("seed user");

    let ctx = TenantContext::for_user(org_id, user_id, OrgRole::Owner, vec![]);
    let raw_token = "phase4-enroll-token";
    let token_hash = Sha256::digest(raw_token.as_bytes()).to_vec();

    with_tenant_tx(&app, &ctx, move |tx| {
        let token_hash = token_hash.clone();
        Box::pin(async move {
            sqlx::query("INSERT INTO host_groups (id, org_id, name) VALUES ($1, $2, 'prod-p4')")
                .bind(host_group_id)
                .bind(org_id)
                .execute(&mut **tx)
                .await?;

            sqlx::query(
                "INSERT INTO enrollment_tokens (org_id, host_group_id, label, token_hash, max_uses, expires_at, created_by)
                 VALUES ($1, $2, 'p4-tok', $3, 1, $4, $5)",
            )
            .bind(org_id)
            .bind(host_group_id)
            .bind(token_hash)
            .bind(Utc::now() + ChronoDuration::hours(1))
            .bind(user_id)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "INSERT INTO policies (id, org_id, name, engine, target_type, profile_id, content_ref)
                 VALUES ($1, $2, 'cis-l1', 'openscap', 'host', 'cis', '/scap/cis.xml'),
                        ($3, $2, 'trivy-fs', 'trivy', 'filesystem', 'default', '/srv')",
            )
            .bind(openscap_policy_id)
            .bind(org_id)
            .bind(trivy_policy_id)
            .execute(&mut **tx)
            .await?;

            Ok::<(), DatabaseError>(())
        })
    })
    .await
    .expect("seed host_group, token, and policies");

    // Start gRPC mTLS server + Phase 4 DbScanIngestHandler worker
    let issuer = Arc::new(
        InternalCaIssuer::from_pem(pki.ca_cert_pem.clone(), pki.ca_key_pem.clone())
            .expect("InternalCaIssuer"),
    );
    let streams = ActiveControlStreams::new();
    let publisher = NatsPublisher::new(js.clone());
    let grpc_service = AgentGrpcService::new(
        app.clone(),
        issuer,
        Arc::clone(&pki.remediation_signer),
        7,
        streams.clone(),
        publisher.clone(),
    );
    let tls_cfg =
        build_mtls_server_config(&pki.ca_cert_pem, &pki.server_cert_pem, &pki.server_key_pem)
            .expect("TLS 1.3 mTLS config");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let grpc_handle = tokio::spawn(serve_grpc_mtls(
        listener,
        tls_cfg,
        grpc_service,
        shutdown_rx.clone(),
    ));
    let rev_handle = spawn_revocation_listener(nats_client.clone(), streams)
        .await
        .expect("revocation listener");

    let ingest_handler = Arc::new(DbScanIngestHandler::new(app.clone(), Some(publisher)));
    let worker_handle = tokio::spawn(run_scans_worker(
        js.clone(),
        ingest_handler,
        shutdown_rx.clone(),
    ));

    // Subscribe to AEGIS_EVENTS scan topic before streaming scans
    let events: Arc<Mutex<Vec<ScanEventPayload>>> = Arc::new(Mutex::new(Vec::new()));
    let mut sub = nats_client
        .subscribe(format!("aegis.org.{org_id}.events.scans"))
        .await
        .expect("subscribe AEGIS_EVENTS scans");
    let events_clone = Arc::clone(&events);
    let events_task = tokio::spawn(async move {
        while let Some(msg) = sub.next().await {
            if let Ok(ev) = serde_json::from_slice::<ScanEventPayload>(&msg.payload) {
                events_clone.lock().await.push(ev);
            }
        }
    });

    // Enroll agent over TLS 1.3 and open mTLS ControlStream
    let unauth_ch = connect_grpc_channel(grpc_addr, &pki.ca_cert_pem, None).await;
    let mut enroll_client = AgentServiceClient::new(unauth_ch);
    let key_pair = KeyPair::generate().unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key_pair)
        .unwrap();
    let enroll_resp = enroll_client
        .enroll(EnrollRequest {
            enrollment_token: raw_token.to_string(),
            csr_pem: csr.pem().unwrap().into_bytes(),
            host: Some(HostMetadata {
                hostname: "p4-agent.internal".to_string(),
                kind: "linux_host".to_string(),
                os_name: "ubuntu".to_string(),
                os_version: "24.04".to_string(),
                kernel_version: "6.8.0".to_string(),
                arch: "x86_64".to_string(),
                agent_version: "0.1.0".to_string(),
                capabilities: vec!["oscap".to_string(), "trivy".to_string()],
            }),
        })
        .await
        .expect("Enroll agent")
        .into_inner();
    let agent_id = Uuid::parse_str(&enroll_resp.agent_id).unwrap();

    let key_pem = key_pair.serialize_pem();
    let mtls_ch = connect_grpc_channel(
        grpc_addr,
        &pki.ca_cert_pem,
        Some((&enroll_resp.client_cert_pem, key_pem.as_bytes())),
    )
    .await;
    let mut agent_client = AgentServiceClient::new(mtls_ch);
    let (tx, rx) = mpsc::channel::<AgentMessage>(32);
    let _inbound = agent_client
        .control_stream(ReceiverStream::new(rx))
        .await
        .expect("ControlStream")
        .into_inner();

    // -------------------------------------------------------------------------
    // 1. OpenSCAP Two-Scan Drift Test (> 64 KiB multi-chunk streaming)
    // -------------------------------------------------------------------------
    let oscap_job_1 =
        create_scan_job(&app, &ctx, org_id, agent_id, openscap_policy_id, "openscap").await;
    let arf_1 = build_padded_openscap_arf(
        &[
            ("rule_regressed", "Disable Root Login", "high", "pass", true),
            (
                "rule_resolved",
                "Disable IPv4 Forwarding",
                "medium",
                "fail",
                true,
            ),
            ("rule_unchanged", "Shadow File Perms", "low", "pass", false),
        ],
        66.0,
    );
    assert!(arf_1.len() > 65_536);
    send_chunked_scan(&tx, oscap_job_1, "openscap", &arf_1).await;

    let (st1, err1) = wait_for_scan_job_terminal(&app, &ctx, oscap_job_1).await;
    assert_eq!(st1, "completed", "scan 1 error: {err1:?}");

    #[derive(sqlx::FromRow)]
    struct OscapResultRow {
        id: Uuid,
        score: Option<f32>,
        previous_score: Option<f32>,
        score_delta: Option<f32>,
        passed_count: i32,
        failed_count: i32,
        drift_new_failures: i32,
        drift_resolved: i32,
    }

    let r1: OscapResultRow = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let r = sqlx::query_as(
                "SELECT id, score, previous_score, score_delta, passed_count, failed_count, drift_new_failures, drift_resolved
                 FROM scan_results WHERE scan_job_id = $1",
            )
            .bind(oscap_job_1)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(r)
        })
    })
    .await
    .expect("query oscap scan_result 1");

    assert_eq!(r1.score, Some(66.0));
    assert_eq!(r1.previous_score, None);
    assert_eq!(r1.score_delta, None);
    assert_eq!(r1.passed_count, 2);
    assert_eq!(r1.failed_count, 1);
    assert_eq!(r1.drift_new_failures, 1);
    assert_eq!(r1.drift_resolved, 0);

    let cf1: Vec<(String, String)> = with_tenant_tx(&app, &ctx, move |tx| {
        let sr_id = r1.id;
        Box::pin(async move {
            let rows = sqlx::query_as(
                "SELECT rule_id, drift_state FROM compliance_findings WHERE scan_result_id = $1",
            )
            .bind(sr_id)
            .fetch_all(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(rows)
        })
    })
    .await
    .expect("query compliance_findings 1");
    assert_eq!(cf1.len(), 3);
    assert!(cf1.iter().all(|(_, ds)| ds == "new"));

    let agent_score_1: Option<f32> = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let s = sqlx::query_scalar::<_, Option<f32>>(
                "SELECT compliance_score FROM agents WHERE id = $1",
            )
            .bind(agent_id)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(s)
        })
    })
    .await
    .expect("agent compliance_score 1");
    assert_eq!(agent_score_1, Some(66.0));

    // Scan 2: regressed, resolved, unchanged, and new rule
    let oscap_job_2 =
        create_scan_job(&app, &ctx, org_id, agent_id, openscap_policy_id, "openscap").await;
    let arf_2 = build_padded_openscap_arf(
        &[
            ("rule_regressed", "Disable Root Login", "high", "fail", true),
            (
                "rule_resolved",
                "Disable IPv4 Forwarding",
                "medium",
                "pass",
                true,
            ),
            ("rule_unchanged", "Shadow File Perms", "low", "pass", false),
            ("rule_new_fail", "Ensure gpgcheck", "high", "fail", false),
        ],
        50.0,
    );
    assert!(arf_2.len() > 65_536);
    send_chunked_scan(&tx, oscap_job_2, "openscap", &arf_2).await;

    let (st2, err2) = wait_for_scan_job_terminal(&app, &ctx, oscap_job_2).await;
    assert_eq!(st2, "completed", "scan 2 error: {err2:?}");

    let r2: OscapResultRow = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let r = sqlx::query_as(
                "SELECT id, score, previous_score, score_delta, passed_count, failed_count, drift_new_failures, drift_resolved
                 FROM scan_results WHERE scan_job_id = $1",
            )
            .bind(oscap_job_2)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(r)
        })
    })
    .await
    .expect("query oscap scan_result 2");

    assert_eq!(r2.score, Some(50.0));
    assert_eq!(r2.previous_score, Some(66.0));
    assert_eq!(r2.score_delta, Some(-16.0));
    assert_eq!(r2.passed_count, 2);
    assert_eq!(r2.failed_count, 2);
    assert_eq!(r2.drift_new_failures, 2); // rule_regressed + rule_new_fail
    assert_eq!(r2.drift_resolved, 1); // rule_resolved

    let cf2: HashMap<String, String> = with_tenant_tx(&app, &ctx, move |tx| {
        let sr_id = r2.id;
        Box::pin(async move {
            let rows = sqlx::query_as::<_, (String, String)>(
                "SELECT rule_id, drift_state FROM compliance_findings WHERE scan_result_id = $1",
            )
            .bind(sr_id)
            .fetch_all(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(rows.into_iter().collect())
        })
    })
    .await
    .expect("query compliance_findings 2");
    assert_eq!(
        cf2.get("rule_regressed").map(String::as_str),
        Some("regressed")
    );
    assert_eq!(
        cf2.get("rule_resolved").map(String::as_str),
        Some("resolved")
    );
    assert_eq!(
        cf2.get("rule_unchanged").map(String::as_str),
        Some("unchanged")
    );
    assert_eq!(cf2.get("rule_new_fail").map(String::as_str), Some("new"));

    let agent_score_2: Option<f32> = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let s = sqlx::query_scalar::<_, Option<f32>>(
                "SELECT compliance_score FROM agents WHERE id = $1",
            )
            .bind(agent_id)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(s)
        })
    })
    .await
    .expect("agent compliance_score 2");
    assert_eq!(agent_score_2, Some(50.0));

    // -------------------------------------------------------------------------
    // 2. Trivy Two-Scan Drift Test (> 64 KiB multi-chunk streaming)
    // -------------------------------------------------------------------------
    let trivy_job_1 = create_scan_job(&app, &ctx, org_id, agent_id, trivy_policy_id, "trivy").await;
    let trivy_1 = build_padded_trivy_json(
        &[
            TrivyTestVuln {
                id: "CVE-2025-1001",
                pkg: "openssl",
                inst: "3.0.13",
                fixed: Some("3.0.14"),
                sev: "CRITICAL",
                title: "OpenSSL bug",
            },
            TrivyTestVuln {
                id: "CVE-2025-1002",
                pkg: "curl",
                inst: "8.7.1",
                fixed: Some("8.8.0"),
                sev: "HIGH",
                title: "Curl bug",
            },
        ],
        true,
    );
    assert!(trivy_1.len() > 65_536);
    send_chunked_scan(&tx, trivy_job_1, "trivy", &trivy_1).await;

    let (tst1, terr1) = wait_for_scan_job_terminal(&app, &ctx, trivy_job_1).await;
    assert_eq!(tst1, "completed", "trivy 1 error: {terr1:?}");

    #[derive(sqlx::FromRow)]
    struct TrivyResultRow {
        id: Uuid,
        critical_count: i32,
        high_count: i32,
        medium_count: i32,
        drift_new_failures: i32,
        drift_resolved: i32,
    }

    let tr1: TrivyResultRow = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let r = sqlx::query_as(
                "SELECT id, critical_count, high_count, medium_count, drift_new_failures, drift_resolved
                 FROM scan_results WHERE scan_job_id = $1",
            )
            .bind(trivy_job_1)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(r)
        })
    })
    .await
    .expect("query trivy scan_result 1");
    assert_eq!(tr1.critical_count, 2); // CVE-2025-1001 + aws-access-key-id
    assert_eq!(tr1.high_count, 2); // CVE-2025-1002 + DS002
    assert_eq!(tr1.drift_new_failures, 4);
    assert_eq!(tr1.drift_resolved, 0);

    let vf1: HashMap<String, (String, String)> = with_tenant_tx(&app, &ctx, move |tx| {
        let sr_id = tr1.id;
        Box::pin(async move {
            let rows = sqlx::query_as::<_, (String, String, String)>(
                "SELECT vuln_id, finding_kind, drift_state FROM vulnerability_findings WHERE scan_result_id = $1",
            )
            .bind(sr_id)
            .fetch_all(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(
                rows.into_iter()
                    .map(|(v, k, d)| (v, (k, d)))
                    .collect(),
            )
        })
    })
    .await
    .expect("query vulnerability_findings 1");
    assert_eq!(vf1.len(), 4);
    assert_eq!(
        vf1.get("CVE-2025-1001").unwrap(),
        &("vulnerability".to_string(), "new".to_string())
    );
    assert_eq!(
        vf1.get("DS002").unwrap(),
        &("misconfig".to_string(), "new".to_string())
    );
    assert_eq!(
        vf1.get("aws-access-key-id").unwrap(),
        &("secret".to_string(), "new".to_string())
    );

    let (crit1, high1): (i32, i32) = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let r = sqlx::query_as(
                "SELECT vuln_critical_count, vuln_high_count FROM agents WHERE id = $1",
            )
            .bind(agent_id)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(r)
        })
    })
    .await
    .expect("agent vuln counts 1");
    assert_eq!((crit1, high1), (2, 2));

    // Trivy scan 2: CVE-2025-1002 resolved, CVE-2025-9999 new medium, others unchanged
    let trivy_job_2 = create_scan_job(&app, &ctx, org_id, agent_id, trivy_policy_id, "trivy").await;
    let trivy_2 = build_padded_trivy_json(
        &[
            TrivyTestVuln {
                id: "CVE-2025-1001",
                pkg: "openssl",
                inst: "3.0.13",
                fixed: Some("3.0.14"),
                sev: "CRITICAL",
                title: "OpenSSL bug",
            },
            TrivyTestVuln {
                id: "CVE-2025-9999",
                pkg: "zlib",
                inst: "1.2.13",
                fixed: Some("1.3.1"),
                sev: "MEDIUM",
                title: "Zlib bug",
            },
        ],
        true,
    );
    send_chunked_scan(&tx, trivy_job_2, "trivy", &trivy_2).await;

    let (tst2, terr2) = wait_for_scan_job_terminal(&app, &ctx, trivy_job_2).await;
    assert_eq!(tst2, "completed", "trivy 2 error: {terr2:?}");

    let tr2: TrivyResultRow = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let r = sqlx::query_as(
                "SELECT id, critical_count, high_count, medium_count, drift_new_failures, drift_resolved
                 FROM scan_results WHERE scan_job_id = $1",
            )
            .bind(trivy_job_2)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(r)
        })
    })
    .await
    .expect("query trivy scan_result 2");
    assert_eq!(tr2.critical_count, 2);
    assert_eq!(tr2.high_count, 1); // DS002 only
    assert_eq!(tr2.medium_count, 1); // CVE-2025-9999
    assert_eq!(tr2.drift_new_failures, 1);
    assert_eq!(tr2.drift_resolved, 1);

    let vf2: HashMap<String, String> = with_tenant_tx(&app, &ctx, move |tx| {
        let sr_id = tr2.id;
        Box::pin(async move {
            let rows = sqlx::query_as::<_, (String, String)>(
                "SELECT vuln_id, drift_state FROM vulnerability_findings WHERE scan_result_id = $1",
            )
            .bind(sr_id)
            .fetch_all(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(rows.into_iter().collect())
        })
    })
    .await
    .expect("query vulnerability_findings 2");
    assert_eq!(
        vf2.get("CVE-2025-1001").map(String::as_str),
        Some("unchanged")
    );
    assert_eq!(vf2.get("DS002").map(String::as_str), Some("unchanged"));
    assert_eq!(
        vf2.get("aws-access-key-id").map(String::as_str),
        Some("unchanged")
    );
    assert_eq!(vf2.get("CVE-2025-9999").map(String::as_str), Some("new"));
    assert_eq!(
        vf2.get("CVE-2025-1002").map(String::as_str),
        Some("resolved")
    );

    let (crit2, high2): (i32, i32) = with_tenant_tx(&app, &ctx, move |tx| {
        Box::pin(async move {
            let r = sqlx::query_as(
                "SELECT vuln_critical_count, vuln_high_count FROM agents WHERE id = $1",
            )
            .bind(agent_id)
            .fetch_one(&mut **tx)
            .await?;
            Ok::<_, DatabaseError>(r)
        })
    })
    .await
    .expect("agent vuln counts 2");
    assert_eq!((crit2, high2), (2, 1));

    // -------------------------------------------------------------------------
    // 3. Corrupted / Invalid Payload Test
    // -------------------------------------------------------------------------
    let bad_xml_job =
        create_scan_job(&app, &ctx, org_id, agent_id, openscap_policy_id, "openscap").await;
    send_chunked_scan(&tx, bad_xml_job, "openscap", b"<unclosed-xml").await;
    let (bad_xml_status, bad_xml_err) = wait_for_scan_job_terminal(&app, &ctx, bad_xml_job).await;
    assert_eq!(bad_xml_status, "failed");
    assert!(
        bad_xml_err.as_deref().is_some_and(|m| !m.is_empty()),
        "failed OpenSCAP job must record error_message"
    );

    let bad_json_job =
        create_scan_job(&app, &ctx, org_id, agent_id, trivy_policy_id, "trivy").await;
    send_chunked_scan(&tx, bad_json_job, "trivy", b"{invalid-trivy-json").await;
    let (bad_json_status, bad_json_err) =
        wait_for_scan_job_terminal(&app, &ctx, bad_json_job).await;
    assert_eq!(bad_json_status, "failed");
    assert!(
        bad_json_err.as_deref().is_some_and(|m| !m.is_empty()),
        "failed Trivy job must record error_message"
    );

    // Give AEGIS_EVENTS listener a moment to flush all events and verify expected events arrived
    tokio::time::sleep(Duration::from_millis(200)).await;
    let recorded_events = events.lock().await;
    for job_id in [oscap_job_1, oscap_job_2, trivy_job_1, trivy_job_2] {
        assert!(
            recorded_events.iter().any(|e| e.resource_id == job_id
                && e.event_type == "scan.status_changed"
                && e.status == "ingesting"),
            "missing ingesting event for {job_id}"
        );
        assert!(
            recorded_events.iter().any(|e| e.resource_id == job_id
                && e.event_type == "scan.status_changed"
                && e.status == "completed"),
            "missing completed status event for {job_id}"
        );
        assert!(
            recorded_events.iter().any(|e| e.resource_id == job_id
                && e.event_type == "scan.completed"
                && e.host_group_id == Some(host_group_id)),
            "missing scan.completed event for {job_id}"
        );
    }
    for bad_job_id in [bad_xml_job, bad_json_job] {
        assert!(
            recorded_events.iter().any(|e| e.resource_id == bad_job_id
                && e.event_type == "scan.status_changed"
                && e.status == "failed"),
            "missing failed event for {bad_job_id}"
        );
    }

    drop(tx);
    let _ = shutdown_tx.send(true);
    events_task.abort();
    rev_handle.abort();
    let _ = worker_handle.await;
    let _ = grpc_handle.await;
}
