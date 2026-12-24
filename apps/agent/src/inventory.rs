use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aegis_proto::aegis::v1::{agent_message, AgentMessage, Heartbeat, HostInventory, HostMetadata};
use tokio::sync::{mpsc, watch};

use crate::config::AgentConfig;
use crate::storage::PersistedAgentState;

#[derive(Debug, Clone, Copy, Default)]
pub struct CpuTimes {
    idle: u64,
    total: u64,
}

fn read_proc_cpu_times() -> Option<CpuTimes> {
    let raw = fs::read_to_string("/proc/stat").ok()?;
    parse_proc_stat_cpu_times(&raw)
}

fn parse_proc_stat_cpu_times(raw: &str) -> Option<CpuTimes> {
    let line = raw.lines().find(|l| l.starts_with("cpu "))?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return None;
    }
    let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
    let total: u64 = nums.iter().sum();
    Some(CpuTimes { idle, total })
}

fn compute_cpu_pct(prev: Option<CpuTimes>, curr: Option<CpuTimes>) -> f32 {
    match (prev, curr) {
        (Some(p), Some(c)) => {
            let total_delta = c.total.saturating_sub(p.total);
            let idle_delta = c.idle.saturating_sub(p.idle);
            if total_delta == 0 {
                0.0
            } else {
                let busy = total_delta.saturating_sub(idle_delta) as f64;
                ((busy / total_delta as f64) * 100.0).clamp(0.0, 100.0) as f32
            }
        }
        _ => 0.0,
    }
}

pub fn detect_hostname(override_name: Option<&str>) -> String {
    if let Some(name) = override_name {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(env_name) = std::env::var("HOSTNAME") {
        let trimmed = env_name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown-host".to_string()
}

pub fn parse_os_release(raw: &str) -> (String, String) {
    let mut fields = HashMap::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let cleaned = v.trim().trim_matches('"').trim_matches('\'');
            fields.insert(k.trim(), cleaned);
        }
    }
    let os_name = fields
        .get("NAME")
        .or_else(|| fields.get("ID"))
        .copied()
        .unwrap_or(std::env::consts::OS)
        .to_string();
    let os_version = fields
        .get("VERSION_ID")
        .or_else(|| fields.get("BUILD_ID"))
        .copied()
        .unwrap_or("")
        .to_string();
    (os_name, os_version)
}

pub fn read_uptime_secs() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().map(str::to_string))
        .and_then(|first| first.parse::<f64>().ok())
        .map(|secs| secs.max(0.0) as u64)
        .unwrap_or(0)
}

pub fn read_mem_total_bytes() -> u64 {
    let Ok(raw) = fs::read_to_string("/proc/meminfo") else {
        return 0;
    };
    parse_mem_total_bytes(&raw)
}

fn parse_mem_total_bytes(raw: &str) -> u64 {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            return kb.saturating_mul(1024);
        }
    }
    0
}

pub fn is_executable_on_path(bin: &Path) -> bool {
    if bin.components().count() > 1 {
        return is_executable_file(bin);
    }
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| is_executable_file(&dir.join(bin)))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn detect_capabilities(cfg: &AgentConfig) -> Vec<String> {
    let mut caps = Vec::new();
    if is_executable_on_path(&cfg.oscap_bin) {
        caps.push("oscap".to_string());
    }
    if is_executable_on_path(&cfg.trivy_bin) {
        caps.push("trivy".to_string());
    }
    caps
}

pub fn collect_host_metadata(cfg: &AgentConfig) -> HostMetadata {
    let hostname = detect_hostname(cfg.hostname_override.as_deref());
    let (os_name, os_version) = fs::read_to_string("/etc/os-release")
        .map(|raw| parse_os_release(&raw))
        .unwrap_or_else(|_| (std::env::consts::OS.to_string(), String::new()));

    let kernel_version = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    HostMetadata {
        hostname,
        kind: cfg.host_kind.clone(),
        os_name,
        os_version,
        kernel_version,
        arch: std::env::consts::ARCH.to_string(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        capabilities: detect_capabilities(cfg),
    }
}

fn count_installed_packages_native() -> u32 {
    // Arch/pacman local DB
    if let Ok(entries) = fs::read_dir("/var/lib/pacman/local") {
        let count = entries
            .filter_map(Result::ok)
            .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
            .count();
        return u32::try_from(count).unwrap_or(u32::MAX);
    }
    // Debian/Ubuntu dpkg status
    if let Ok(raw) = fs::read_to_string("/var/lib/dpkg/status") {
        let count = raw
            .lines()
            .filter(|line| line.starts_with("Package: "))
            .count();
        return u32::try_from(count).unwrap_or(u32::MAX);
    }
    0
}

pub fn collect_host_inventory(cfg: &AgentConfig) -> HostInventory {
    HostInventory {
        host: Some(collect_host_metadata(cfg)),
        packages_count: count_installed_packages_native(),
        containers_count: 0,
        k8s_summary_json: String::new(),
    }
}

/// Samples host uptime, memory, and CPU utilization (blocking `/proc` reads).
pub fn sample_heartbeat(
    agent_id: String,
    prev_cpu: Option<CpuTimes>,
    active_jobs: u32,
) -> (Heartbeat, Option<CpuTimes>) {
    let curr_cpu = read_proc_cpu_times();
    let cpu_pct = compute_cpu_pct(prev_cpu, curr_cpu);
    let hb = Heartbeat {
        agent_id,
        uptime_secs: read_uptime_secs(),
        ram_bytes: read_mem_total_bytes(),
        cpu_pct,
        active_jobs,
    };
    (hb, curr_cpu)
}

/// Spawns periodic Heartbeat and HostInventory telemetry reporting onto `ControlStream`.
pub fn spawn_telemetry_actor(
    cfg: AgentConfig,
    state_rx: watch::Receiver<PersistedAgentState>,
    active_jobs: Arc<AtomicU32>,
    outbound_tx: mpsc::Sender<AgentMessage>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut hb_interval =
            tokio::time::interval(Duration::from_secs(cfg.heartbeat_interval_secs));
        let mut inv_interval =
            tokio::time::interval(Duration::from_secs(cfg.inventory_interval_secs));
        let mut prev_cpu = tokio::task::spawn_blocking(read_proc_cpu_times)
            .await
            .unwrap_or(None);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = hb_interval.tick() => {
                    let agent_id = state_rx.borrow().identity.agent_id.to_string();
                    let jobs = active_jobs.load(Ordering::Relaxed);
                    let prev = prev_cpu;
                    match tokio::task::spawn_blocking(move || sample_heartbeat(agent_id, prev, jobs)).await {
                        Ok((hb, curr_cpu)) => {
                            prev_cpu = curr_cpu;
                            let msg = AgentMessage {
                                payload: Some(agent_message::Payload::Heartbeat(hb)),
                            };
                            if let Err(err) = outbound_tx.try_send(msg) {
                                tracing::debug!(error = %err, "dropping heartbeat tick because outbound queue is full");
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "heartbeat sampling task failed");
                        }
                    }
                }
                _ = inv_interval.tick() => {
                    let cfg_clone = cfg.clone();
                    match tokio::task::spawn_blocking(move || collect_host_inventory(&cfg_clone)).await {
                        Ok(inv) => {
                            let msg = AgentMessage {
                                payload: Some(agent_message::Payload::Inventory(inv)),
                            };
                            if let Err(err) = outbound_tx.try_send(msg) {
                                tracing::debug!(error = %err, "dropping host inventory tick because outbound queue is full");
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "host inventory sampling task failed");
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

    #[test]
    fn parses_os_release_and_meminfo_and_cpu() {
        let os_raw = r#"
NAME="Arch Linux"
ID=arch
BUILD_ID=rolling
"#;
        let (name, ver) = parse_os_release(os_raw);
        assert_eq!(name, "Arch Linux");
        assert_eq!(ver, "rolling");

        let mem_raw = "MemTotal:       16384000 kB\nMemFree:        1024000 kB\n";
        assert_eq!(parse_mem_total_bytes(mem_raw), 16_384_000 * 1024);

        let t0 = parse_proc_stat_cpu_times("cpu  100 0 100 800 0 0 0 0\n").unwrap();
        let t1 = parse_proc_stat_cpu_times("cpu  150 0 150 900 0 0 0 0\n").unwrap();
        let pct = compute_cpu_pct(Some(t0), Some(t1));
        assert!((pct - 50.0).abs() < 0.01);
    }

    #[test]
    fn collects_host_metadata_without_shell() {
        let cfg = AgentConfig {
            hostname_override: Some("test-node-01".to_string()),
            ..Default::default()
        };
        let meta = collect_host_metadata(&cfg);
        assert_eq!(meta.hostname, "test-node-01");
        assert_eq!(meta.kind, "linux_host");
        assert_eq!(meta.arch, std::env::consts::ARCH);
    }
}
