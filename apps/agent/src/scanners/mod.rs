pub mod openscap;
pub mod trivy;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use aegis_proto::aegis::v1::{agent_message, AgentMessage, ScanCommand, ScanResultChunk};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, watch};

use crate::config::AgentConfig;
use openscap::OpenScapRunner;
use trivy::TrivyRunner;

pub const SCAN_CHUNK_SIZE: usize = 65_536;

#[derive(Debug, Error)]
pub enum ScannerError {
    #[error("invalid scanner parameter: {0}")]
    InvalidInput(String),

    #[error("content checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },

    #[error("scanner I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("scanner {engine} exited with code {code:?}: {stderr}")]
    ExecutionFailed {
        engine: &'static str,
        code: Option<i32>,
        stderr: String,
    },

    #[error("outbound telemetry channel closed while streaming scan chunks")]
    ChannelClosed,
}

async fn read_up_to_chunk_size(
    file: &mut tokio::fs::File,
    buf: &mut [u8],
    path: &Path,
) -> Result<usize, ScannerError> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = file
            .read(&mut buf[filled..])
            .await
            .map_err(|source| ScannerError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Streams a scan output file in <= 64 KiB chunks with incremental SHA-256 trailer on `is_final`.
pub async fn stream_file_in_chunks(
    path: &Path,
    scan_job_id: &str,
    engine: &str,
    outbound_tx: &mpsc::Sender<AgentMessage>,
) -> Result<u32, ScannerError> {
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|source| ScannerError::Io {
            path: path.to_path_buf(),
            source,
        })?;

    let mut hasher = Sha256::new();
    let mut current = vec![0u8; SCAN_CHUNK_SIZE];
    let current_len = read_up_to_chunk_size(&mut file, &mut current, path).await?;

    if current_len == 0 {
        let sha256_total = hex::encode(hasher.finalize());
        outbound_tx
            .send(AgentMessage {
                payload: Some(agent_message::Payload::ScanChunk(ScanResultChunk {
                    scan_job_id: scan_job_id.to_string(),
                    engine: engine.to_string(),
                    seq: 0,
                    data: Vec::new(),
                    is_final: true,
                    sha256_total,
                    error: String::new(),
                })),
            })
            .await
            .map_err(|_| ScannerError::ChannelClosed)?;
        return Ok(1);
    }

    current.truncate(current_len);
    hasher.update(&current);

    let mut seq: u32 = 0;
    loop {
        let mut next = vec![0u8; SCAN_CHUNK_SIZE];
        let next_len = read_up_to_chunk_size(&mut file, &mut next, path).await?;

        if next_len == 0 {
            let sha256_total = hex::encode(hasher.finalize());
            outbound_tx
                .send(AgentMessage {
                    payload: Some(agent_message::Payload::ScanChunk(ScanResultChunk {
                        scan_job_id: scan_job_id.to_string(),
                        engine: engine.to_string(),
                        seq,
                        data: current,
                        is_final: true,
                        sha256_total,
                        error: String::new(),
                    })),
                })
                .await
                .map_err(|_| ScannerError::ChannelClosed)?;
            return Ok(seq + 1);
        }

        outbound_tx
            .send(AgentMessage {
                payload: Some(agent_message::Payload::ScanChunk(ScanResultChunk {
                    scan_job_id: scan_job_id.to_string(),
                    engine: engine.to_string(),
                    seq,
                    data: current,
                    is_final: false,
                    sha256_total: String::new(),
                    error: String::new(),
                })),
            })
            .await
            .map_err(|_| ScannerError::ChannelClosed)?;

        seq = seq.saturating_add(1);
        next.truncate(next_len);
        hasher.update(&next);
        current = next;
    }
}

pub async fn emit_scan_error_chunk(
    scan_job_id: &str,
    engine: &str,
    error_message: &str,
    outbound_tx: &mpsc::Sender<AgentMessage>,
) {
    let _ = outbound_tx
        .send(AgentMessage {
            payload: Some(agent_message::Payload::ScanChunk(ScanResultChunk {
                scan_job_id: scan_job_id.to_string(),
                engine: engine.to_string(),
                seq: 0,
                data: Vec::new(),
                is_final: true,
                sha256_total: String::new(),
                error: error_message.to_string(),
            })),
        })
        .await;
}

pub async fn execute_and_stream_scan(
    cfg: &AgentConfig,
    cmd: ScanCommand,
    outbound_tx: &mpsc::Sender<AgentMessage>,
) -> Result<(), ScannerError> {
    let work_dir = cfg.state_dir.join("scans");
    let output_path = match cmd.engine.as_str() {
        "openscap" => {
            let runner = OpenScapRunner::new(&cfg.oscap_bin, &work_dir);
            runner
                .run(
                    &cmd.scan_job_id,
                    &cmd.profile_id,
                    &cmd.content_ref,
                    &cmd.content_sha256,
                )
                .await?
        }
        "trivy" => {
            let runner = TrivyRunner::new(&cfg.trivy_bin, &work_dir);
            runner
                .run(&cmd.scan_job_id, &cmd.target_type, &cmd.content_ref)
                .await?
        }
        other => {
            return Err(ScannerError::InvalidInput(format!(
                "unsupported scan engine '{other}'"
            )));
        }
    };

    let stream_res =
        stream_file_in_chunks(&output_path, &cmd.scan_job_id, &cmd.engine, outbound_tx).await;
    let _ = tokio::fs::remove_file(&output_path).await;
    stream_res.map(|_| ())
}

/// Spawns the scanner worker actor consuming bounded `ScanCommand`s from `ControlStream`.
pub fn spawn_scan_worker_actor(
    cfg: AgentConfig,
    mut scan_rx: mpsc::Receiver<ScanCommand>,
    active_jobs: Arc<AtomicU32>,
    outbound_tx: mpsc::Sender<AgentMessage>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_cmd = scan_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    active_jobs.fetch_add(1, Ordering::Relaxed);
                    let job_id = cmd.scan_job_id.clone();
                    let engine = cmd.engine.clone();
                    if let Err(err) = execute_and_stream_scan(&cfg, cmd, &outbound_tx).await {
                        tracing::warn!(scan_job_id = %job_id, engine = %engine, error = %err, "scan execution failed");
                        emit_scan_error_chunk(&job_id, &engine, &err.to_string(), &outbound_tx).await;
                    }
                    active_jobs.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streams_large_file_in_exact_64kb_chunks_with_sha256_trailer() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("report.bin");

        let total_len = SCAN_CHUNK_SIZE * 2 + 1234;
        let payload: Vec<u8> = (0..total_len).map(|i| (i % 251) as u8).collect();
        tokio::fs::write(&file_path, &payload).await.unwrap();
        let expected_sha = hex::encode(Sha256::digest(&payload));

        let (tx, mut rx) = mpsc::channel(16);
        let chunk_count = stream_file_in_chunks(&file_path, "job-1", "openscap", &tx)
            .await
            .expect("stream file");
        assert_eq!(chunk_count, 3);

        let mut reassembled = Vec::new();
        for expected_seq in 0..3u32 {
            let msg = rx.recv().await.expect("chunk message");
            match msg.payload.unwrap() {
                agent_message::Payload::ScanChunk(c) => {
                    assert_eq!(c.seq, expected_seq);
                    assert!(c.data.len() <= SCAN_CHUNK_SIZE);
                    reassembled.extend_from_slice(&c.data);
                    if expected_seq == 2 {
                        assert!(c.is_final);
                        assert_eq!(c.sha256_total, expected_sha);
                        assert_eq!(c.data.len(), 1234);
                    } else {
                        assert!(!c.is_final);
                        assert!(c.sha256_total.is_empty());
                        assert_eq!(c.data.len(), SCAN_CHUNK_SIZE);
                    }
                }
                other => panic!("unexpected payload: {other:?}"),
            }
        }
        assert_eq!(reassembled, payload);
    }

    #[tokio::test]
    async fn streams_empty_file_as_single_final_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("empty.bin");
        tokio::fs::write(&file_path, b"").await.unwrap();

        let (tx, mut rx) = mpsc::channel(4);
        let count = stream_file_in_chunks(&file_path, "job-empty", "trivy", &tx)
            .await
            .unwrap();
        assert_eq!(count, 1);

        let msg = rx.recv().await.unwrap();
        match msg.payload.unwrap() {
            agent_message::Payload::ScanChunk(c) => {
                assert_eq!(c.seq, 0);
                assert!(c.data.is_empty());
                assert!(c.is_final);
                assert_eq!(c.sha256_total, hex::encode(Sha256::digest(b"")));
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_and_stream_scan_runs_end_to_end_and_cleans_up_temp_output() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let ds_path = dir.path().join("ssg.xml");
        std::fs::write(&ds_path, b"<Benchmark/>").unwrap();
        let ds_sha = hex::encode(Sha256::digest(b"<Benchmark/>"));

        let large_arf = vec![b'X'; SCAN_CHUNK_SIZE + 512];
        let expected_sha = hex::encode(Sha256::digest(&large_arf));
        let arf_source = dir.path().join("source-arf.bin");
        std::fs::write(&arf_source, &large_arf).unwrap();

        let oscap_bin = dir.path().join("mock-oscap.py");
        let script = format!(
            "#!/usr/bin/env python3\nimport shutil, sys\nargs = sys.argv[1:]\nout = args[args.index('--results-arf') + 1]\nshutil.copyfile('{}', out)\nsys.exit(2)\n",
            arf_source.display()
        );
        std::fs::write(&oscap_bin, script).unwrap();
        std::fs::set_permissions(&oscap_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg = AgentConfig {
            state_dir: state_dir.clone(),
            oscap_bin,
            ..Default::default()
        };

        let (tx, mut rx) = mpsc::channel(16);
        execute_and_stream_scan(
            &cfg,
            ScanCommand {
                scan_job_id: "job-stream-e2e".to_string(),
                policy_id: "pol-1".to_string(),
                engine: "openscap".to_string(),
                target_type: "host".to_string(),
                profile_id: "cis".to_string(),
                content_ref: ds_path.to_str().unwrap().to_string(),
                content_sha256: ds_sha,
            },
            &tx,
        )
        .await
        .expect("execute_and_stream_scan succeeds");

        let mut chunks = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            if let Some(agent_message::Payload::ScanChunk(c)) = msg.payload {
                chunks.push(c);
            }
        }
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].seq, 0);
        assert!(!chunks[0].is_final);
        assert_eq!(chunks[0].data.len(), SCAN_CHUNK_SIZE);
        assert_eq!(chunks[1].seq, 1);
        assert!(chunks[1].is_final);
        assert_eq!(chunks[1].data.len(), 512);
        assert_eq!(chunks[1].sha256_total, expected_sha);

        // Temp ARF output must be cleaned up after streaming
        assert!(!state_dir.join("scans/arf-job-stream-e2e.xml").exists());
    }
}
