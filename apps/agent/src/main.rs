use std::path::PathBuf;

use aegis_agent::config::AgentConfig;
use aegis_agent::control::{
    create_bounded_dispatch_channels, run_control_stream_actor, BOUNDED_CHANNEL_CAPACITY,
};
use aegis_agent::identity::{ensure_enrolled, spawn_renewal_actor};
use aegis_agent::storage::AgentStorage;
use aegis_proto::aegis::v1::{AgentMessage, HostMetadata};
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
    let cfg = AgentConfig::load(cli.config.as_deref()).context("failed to load agent config")?;
    let storage = AgentStorage::new(&cfg.state_dir);

    let hostname = cfg
        .hostname_override
        .clone()
        .unwrap_or_else(|| "aegis-host".to_string());
    let host_meta = HostMetadata {
        hostname: hostname.clone(),
        kind: cfg.host_kind.clone(),
        os_name: std::env::consts::OS.to_string(),
        os_version: String::new(),
        kernel_version: String::new(),
        arch: std::env::consts::ARCH.to_string(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        capabilities: Vec::new(),
    };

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

    let (dispatch_txs, mut dispatch_rxs) = create_bounded_dispatch_channels();
    let (outbound_tx, outbound_rx) = mpsc::channel::<AgentMessage>(BOUNDED_CHANNEL_CAPACITY);

    // Drain scan/remediation/cancel dispatch channels until Phase 4 & 6 worker actors are wired.
    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(cmd) = dispatch_rxs.scan_rx.recv() => {
                    tracing::info!(scan_job_id = %cmd.scan_job_id, "received ScanCommand (Phase 4 scanner pending)");
                }
                Some(cmd) = dispatch_rxs.remediation_rx.recv() => {
                    tracing::info!(remediation_request_id = %cmd.remediation_request_id, "received RemediationCommand (Phase 6 executor pending)");
                }
                Some(cmd) = dispatch_rxs.cancel_rx.recv() => {
                    tracing::info!(command_id = %cmd.command_id, "received CancelCommand");
                }
                else => break,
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
