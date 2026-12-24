use std::path::PathBuf;
use std::sync::atomic::AtomicU32;
use std::sync::Arc;

use aegis_agent::config::AgentConfig;
use aegis_agent::control::{
    create_bounded_dispatch_channels, run_control_stream_actor, BOUNDED_CHANNEL_CAPACITY,
};
use aegis_agent::identity::{ensure_enrolled, spawn_renewal_actor};
use aegis_agent::inventory::{collect_host_metadata, spawn_telemetry_actor};
use aegis_agent::remediation::nonce_store::NonceStore;
use aegis_agent::remediation::spawn_remediation_worker_actor;
use aegis_agent::scanners::spawn_scan_worker_actor;
use aegis_agent::storage::AgentStorage;
use aegis_proto::aegis::v1::AgentMessage;
use anyhow::Context;
use clap::Parser;
use tokio::sync::{mpsc, watch};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "aegis-agent",
    version,
    about = "Aegis FleetScope endpoint agent"
)]
struct Cli {
    /// Path to TOML agent configuration file
    #[arg(long)]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cfg_path = cli.config;
    let (cfg, host_meta) = tokio::task::spawn_blocking(move || {
        let cfg = AgentConfig::load(cfg_path.as_deref()).context("failed to load agent config")?;
        let host_meta = collect_host_metadata(&cfg);
        Ok::<_, anyhow::Error>((cfg, host_meta))
    })
    .await??;

    let storage = AgentStorage::new(&cfg.state_dir);
    let hostname = host_meta.hostname.clone();
    let nonce_store = NonceStore::load(storage.nonces_path())
        .await
        .context("failed to load remediation nonce store")?;

    let initial_state = ensure_enrolled(&cfg, &storage, host_meta).await?;
    let (state_tx, state_rx) = watch::channel(initial_state);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    let _renewal_handle = spawn_renewal_actor(
        cfg.clone(),
        storage,
        state_tx,
        hostname,
        shutdown_rx.clone(),
    );

    let (dispatch_txs, dispatch_rxs) = create_bounded_dispatch_channels();
    let (outbound_tx, outbound_rx) = mpsc::channel::<AgentMessage>(BOUNDED_CHANNEL_CAPACITY);
    let active_jobs = Arc::new(AtomicU32::new(0));

    let _telemetry_handle = spawn_telemetry_actor(
        cfg.clone(),
        state_rx.clone(),
        active_jobs.clone(),
        outbound_tx.clone(),
        shutdown_rx.clone(),
    );

    let _scan_handle = spawn_scan_worker_actor(
        cfg.clone(),
        dispatch_rxs.scan_rx,
        active_jobs.clone(),
        outbound_tx.clone(),
        shutdown_rx.clone(),
    );

    let _remediation_handle = spawn_remediation_worker_actor(
        cfg.clone(),
        state_rx.clone(),
        nonce_store,
        dispatch_rxs.remediation_rx,
        active_jobs,
        outbound_tx.clone(),
        shutdown_rx.clone(),
    );

    let mut cancel_rx = dispatch_rxs.cancel_rx;
    let mut cancel_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_shutdown.changed() => {
                    if *cancel_shutdown.borrow() {
                        break;
                    }
                }
                maybe_cmd = cancel_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    tracing::info!(command_id = %cmd.command_id, "received CancelCommand");
                }
            }
        }
    });

    run_control_stream_actor(
        cfg,
        state_rx,
        dispatch_txs,
        outbound_rx,
        outbound_tx,
        shutdown_rx,
    )
    .await;

    Ok(())
}
