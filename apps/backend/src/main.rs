use std::sync::Arc;
use std::time::Duration;

use aegis_backend::config::{AppEnv, BackendConfig, PkiMode};
use aegis_backend::crypto::remediation_signer::RemediationSigner;
use aegis_backend::grpc::auth_interceptor::spawn_revocation_listener;
use aegis_backend::grpc::tls::build_mtls_server_config;
use aegis_backend::grpc::{serve_grpc_mtls, ActiveControlStreams, AgentGrpcService};
use aegis_backend::nats::{provision_streams, NatsPublisher};
use aegis_backend::pki::external::ExternalPkiIssuer;
use aegis_backend::pki::internal_ca::InternalCaIssuer;
use aegis_backend::pki::CertificateIssuer;
use aegis_backend::seed::run_dev_seed;
use aegis_backend::worker::heartbeat::{run_heartbeat_worker, run_stale_agent_reaper};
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
    /// Export deterministic OpenAPI 3.1 JSON (wired in Phase 5)
    ExportOpenapi,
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

            let tls_config =
                build_mtls_server_config(&ca_cert_pem, &server_cert_pem, &server_key_pem)?;
            let streams = ActiveControlStreams::new();
            let _revocation_handle =
                spawn_revocation_listener(nats_client, streams.clone()).await?;

            let service = AgentGrpcService::new(
                pool,
                issuer,
                remediation_signer,
                cfg.agent_cert_ttl_days,
                streams,
                NatsPublisher::new(js),
            );

            let listener = TcpListener::bind(cfg.grpc_bind_addr)
                .await
                .with_context(|| format!("bind gRPC {}", cfg.grpc_bind_addr))?;
            tracing::info!(addr = %cfg.grpc_bind_addr, "starting Tonic TLS 1.3 mTLS gRPC server");

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = shutdown_tx.send(true);
            });

            serve_grpc_mtls(listener, tls_config, service, shutdown_rx).await?;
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

            let scan_handler = Arc::new(DbScanIngestHandler::new(
                pool.clone(),
                Some(NatsPublisher::new(js.clone())),
            ));

            tokio::try_join!(
                run_scans_worker(js.clone(), scan_handler, shutdown_rx.clone()),
                run_heartbeat_worker(js, pool.clone(), shutdown_rx.clone()),
                run_stale_agent_reaper(
                    pool,
                    ChronoDuration::seconds(90),
                    Duration::from_secs(30),
                    shutdown_rx,
                ),
            )?;
        }
        Command::ExportOpenapi => {
            anyhow::bail!("export-openapi is wired in Phase 5");
        }
    }

    Ok(())
}
