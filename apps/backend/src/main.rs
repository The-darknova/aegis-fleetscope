use std::sync::Arc;
use std::time::Duration;

use aegis_backend::auth::oidc::OidcStateStore;
use aegis_backend::config::{AppEnv, BackendConfig, PkiMode};
use aegis_backend::crypto::jwt::JwtManager;
use aegis_backend::crypto::remediation_signer::RemediationSigner;
use aegis_backend::grpc::auth_interceptor::spawn_revocation_listener;
use aegis_backend::grpc::tls::build_mtls_server_config;
use aegis_backend::grpc::{serve_grpc_mtls, ActiveControlStreams, AgentGrpcService};
use aegis_backend::http::sse::{spawn_nats_sse_bridge, SseEventHub};
use aegis_backend::http::{build_router, AppState};
use aegis_backend::nats::{
    provision_streams, spawn_control_dispatcher, NatsControlDispatcher, NatsPublisher,
};
use aegis_backend::pki::external::ExternalPkiIssuer;
use aegis_backend::pki::internal_ca::InternalCaIssuer;
use aegis_backend::pki::CertificateIssuer;
use aegis_backend::seed::run_dev_seed;
use aegis_backend::worker::heartbeat::{run_heartbeat_worker, run_stale_agent_reaper};
use aegis_backend::worker::remediation_ingestor::run_remediations_worker;
use aegis_backend::worker::run_scans_worker;
use aegis_backend::worker::scan_ingestor::DbScanIngestHandler;
use anyhow::Context;
use chrono::Duration as ChronoDuration;
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "aegis-backend",
    version,
    about = "Aegis FleetScope control plane"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the gRPC mTLS and HTTP/SSE control-plane server
    Serve,
    /// Run the NATS JetStream background ingestion worker
    Worker,
    /// Export deterministic OpenAPI 3.1 JSON
    ExportOpenapi {
        /// Optional output file path (prints to stdout if omitted)
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Apply embedded SQLx migrations under MIGRATOR_DATABASE_URL / DATABASE_URL
    Migrate,
    /// Seed idempotent local development data (only allowed when AEGIS_ENV=dev)
    Seed,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    if let Command::ExportOpenapi { out } = &cli.command {
        use utoipa::OpenApi;
        let doc = aegis_backend::http::openapi::ApiDoc::openapi();
        let mut json = serde_json::to_string_pretty(&doc)
            .context("failed to serialize OpenAPI 3.1 document")?;
        json.push('\n');
        if let Some(path) = out {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, json.as_bytes())
                .with_context(|| format!("failed to write OpenAPI spec to {}", path.display()))?;
        } else {
            print!("{json}");
        }
        return Ok(());
    }

    let cfg = BackendConfig::from_env().context("failed to load backend configuration")?;

    match cli.command {
        Command::Migrate => {
            let url = cfg
                .migrator_database_url
                .as_deref()
                .unwrap_or(&cfg.database_url);
            let pool = aegis_database::migrator_pool(url).await?;
            aegis_database::migrate(&pool).await?;
            tracing::info!("database migrations applied successfully");
        }
        Command::Seed => {
            if cfg.env != AppEnv::Dev {
                anyhow::bail!("refusing to run dev seed outside AEGIS_ENV=dev");
            }
            let pool = aegis_database::app_pool(&cfg.database_url, 5).await?;
            run_dev_seed(&pool).await?;
        }
        Command::Serve => {
            let pool = aegis_database::app_pool(&cfg.database_url, 20).await?;
            let nats_client = async_nats::connect(&cfg.nats_url)
                .await
                .context("failed to connect to NATS")?;
            let js = async_nats::jetstream::new(nats_client.clone());
            provision_streams(&js).await?;

            let ca_cert_pem = std::fs::read(&cfg.ca_cert_path)
                .with_context(|| format!("read CA cert {}", cfg.ca_cert_path.display()))?;
            let server_cert_pem = std::fs::read(&cfg.server_cert_path)
                .with_context(|| format!("read server cert {}", cfg.server_cert_path.display()))?;
            let server_key_pem = std::fs::read(&cfg.server_key_path)
                .with_context(|| format!("read server key {}", cfg.server_key_path.display()))?;

            let issuer: Arc<dyn CertificateIssuer> = match cfg.pki_mode {
                PkiMode::Internal => {
                    let ca_key_path = cfg
                        .ca_key_path
                        .as_ref()
                        .context("CA_KEY_PATH missing in internal PKI mode")?;
                    let ca_key_pem = std::fs::read_to_string(ca_key_path)
                        .with_context(|| format!("read CA key {}", ca_key_path.display()))?;
                    Arc::new(InternalCaIssuer::from_pem(ca_cert_pem.clone(), ca_key_pem)?)
                }
                PkiMode::External => Arc::new(ExternalPkiIssuer::new(ca_cert_pem.clone())),
            };

            let rem_key_pem = std::fs::read_to_string(&cfg.remediation_signing_key_path)
                .with_context(|| {
                    format!(
                        "read remediation key {}",
                        cfg.remediation_signing_key_path.display()
                    )
                })?;
            let remediation_signer = Arc::new(RemediationSigner::from_pkcs8_pem(
                &cfg.remediation_signing_key_id,
                &rem_key_pem,
            )?);

            let jwt_priv_pem = std::fs::read(&cfg.jwt_private_key_path).with_context(|| {
                format!(
                    "read JWT private key {}",
                    cfg.jwt_private_key_path.display()
                )
            })?;
            let jwt_pub_pem = std::fs::read(&cfg.jwt_public_key_path).with_context(|| {
                format!("read JWT public key {}", cfg.jwt_public_key_path.display())
            })?;
            let jwt = Arc::new(JwtManager::from_ed_pem(&jwt_priv_pem, &jwt_pub_pem)?);

            let tls_config =
                build_mtls_server_config(&ca_cert_pem, &server_cert_pem, &server_key_pem)?;
            let streams = ActiveControlStreams::new();
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = shutdown_tx.send(true);
            });

            let _revocation_handle =
                spawn_revocation_listener(nats_client.clone(), streams.clone()).await?;
            let _control_handle =
                spawn_control_dispatcher(nats_client.clone(), streams.clone(), shutdown_rx.clone())
                    .await?;

            let sse_hub = SseEventHub::new();
            let _sse_bridge_handle =
                spawn_nats_sse_bridge(nats_client.clone(), sse_hub.clone(), shutdown_rx.clone())
                    .await?;

            let publisher = NatsPublisher::new(js.clone());
            let service = AgentGrpcService::new(
                pool.clone(),
                issuer,
                Arc::clone(&remediation_signer),
                cfg.agent_cert_ttl_days,
                streams,
                publisher.clone(),
            );

            let app_state = AppState {
                pool,
                jwt,
                remediation_signer,
                oidc_states: OidcStateStore::new(),
                oidc_redirect_url: cfg.oidc_redirect_url.clone(),
                nats_client: Some(nats_client),
                nats_publisher: Some(publisher),
                control_dispatcher: Some(NatsControlDispatcher::new(js)),
                sse_hub,
            };
            let http_router = build_router(app_state);
            let http_listener = TcpListener::bind(cfg.http_bind_addr)
                .await
                .with_context(|| format!("bind HTTP {}", cfg.http_bind_addr))?;

            let grpc_listener = TcpListener::bind(cfg.grpc_bind_addr)
                .await
                .with_context(|| format!("bind gRPC {}", cfg.grpc_bind_addr))?;
            tracing::info!(
                http_addr = %cfg.http_bind_addr,
                grpc_addr = %cfg.grpc_bind_addr,
                "starting Aegis HTTP REST and Tonic TLS 1.3 mTLS gRPC servers"
            );

            let mut http_shutdown = shutdown_rx.clone();
            let http_fut = async move {
                axum::serve(http_listener, http_router)
                    .with_graceful_shutdown(async move {
                        let _ = http_shutdown.changed().await;
                    })
                    .await
                    .context("HTTP server failed")
            };

            let grpc_fut = async move {
                serve_grpc_mtls(grpc_listener, tls_config, service, shutdown_rx)
                    .await
                    .map_err(anyhow::Error::from)
            };

            tokio::try_join!(http_fut, grpc_fut)?;
        }
        Command::Worker => {
            let pool = aegis_database::app_pool(&cfg.database_url, 20).await?;
            let nats_client = async_nats::connect(&cfg.nats_url)
                .await
                .context("failed to connect to NATS")?;
            let js = async_nats::jetstream::new(nats_client);
            provision_streams(&js).await?;

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = shutdown_tx.send(true);
            });

            let publisher = NatsPublisher::new(js.clone());
            let scan_handler = Arc::new(DbScanIngestHandler::new(
                pool.clone(),
                Some(publisher.clone()),
            ));

            tokio::try_join!(
                run_scans_worker(js.clone(), scan_handler, shutdown_rx.clone()),
                run_remediations_worker(
                    js.clone(),
                    pool.clone(),
                    Some(publisher),
                    shutdown_rx.clone()
                ),
                run_heartbeat_worker(js, pool.clone(), shutdown_rx.clone()),
                run_stale_agent_reaper(
                    pool,
                    ChronoDuration::seconds(90),
                    Duration::from_secs(30),
                    shutdown_rx,
                ),
            )?;
        }
        Command::ExportOpenapi { .. } => unreachable!("handled prior to config loading"),
    }

    Ok(())
}
