use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::nats::ScanChunkEnvelope;

pub const MAX_CHUNK_BYTES: usize = 65_536;
pub const DEFAULT_MAX_SCAN_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_CHUNKS_PER_JOB: usize = 2048;
pub const DEFAULT_MAX_IN_FLIGHT_JOBS: usize = 256;
pub const DEFAULT_MAX_TOTAL_IN_FLIGHT_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledScan {
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub scan_job_id: Uuid,
    pub engine: String,
    pub payload: Vec<u8>,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssemblerOutcome {
    Pending,
    Completed(AssembledScan),
    Failed {
        org_id: Uuid,
        agent_id: Uuid,
        scan_job_id: Uuid,
        engine: String,
        reason: String,
    },
}

struct InFlightScan {
    org_id: Uuid,
    agent_id: Uuid,
    scan_job_id: Uuid,
    engine: String,
    chunks: BTreeMap<u32, Vec<u8>>,
    total_bytes: usize,
    final_seq: Option<u32>,
    expected_sha256: Option<String>,
    last_updated: DateTime<Utc>,
}

pub struct ChunkAssembler {
    max_payload_bytes: usize,
    max_chunks_per_job: usize,
    max_in_flight_jobs: usize,
    max_total_bytes: usize,
    total_in_flight_bytes: usize,
    in_flight: HashMap<(Uuid, Uuid, Uuid), InFlightScan>,
}

impl Default for ChunkAssembler {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_MAX_SCAN_PAYLOAD_BYTES,
            DEFAULT_MAX_CHUNKS_PER_JOB,
            DEFAULT_MAX_IN_FLIGHT_JOBS,
            DEFAULT_MAX_TOTAL_IN_FLIGHT_BYTES,
        )
    }
}

impl ChunkAssembler {
    pub fn new(max_payload_bytes: usize) -> Self {
        Self::with_limits(
            max_payload_bytes,
            DEFAULT_MAX_CHUNKS_PER_JOB,
            DEFAULT_MAX_IN_FLIGHT_JOBS,
            DEFAULT_MAX_TOTAL_IN_FLIGHT_BYTES,
        )
    }

    pub fn with_limits(
        max_payload_bytes: usize,
        max_chunks_per_job: usize,
        max_in_flight_jobs: usize,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            max_payload_bytes,
            max_chunks_per_job,
            max_in_flight_jobs,
            max_total_bytes,
            total_in_flight_bytes: 0,
            in_flight: HashMap::new(),
        }
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn total_in_flight_bytes(&self) -> usize {
        self.total_in_flight_bytes
    }

    fn remove_in_flight(&mut self, key: &(Uuid, Uuid, Uuid)) -> Option<InFlightScan> {
        if let Some(removed) = self.in_flight.remove(key) {
            self.total_in_flight_bytes = self
                .total_in_flight_bytes
                .saturating_sub(removed.total_bytes);
            Some(removed)
        } else {
            None
        }
    }

    pub fn evict_expired(&mut self, max_age: Duration) -> usize {
        let cutoff = Utc::now() - max_age;
        let before = self.in_flight.len();
        self.in_flight
            .retain(|_, state| state.last_updated >= cutoff);
        self.total_in_flight_bytes = self
            .in_flight
            .values()
            .fold(0usize, |acc, s| acc.saturating_add(s.total_bytes));
        before - self.in_flight.len()
    }

    pub fn push_chunk(&mut self, chunk: &ScanChunkEnvelope) -> AssemblerOutcome {
        let key = (chunk.org_id, chunk.agent_id, chunk.scan_job_id);

        if !chunk.error.is_empty() {
            self.remove_in_flight(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: chunk.error.clone(),
            };
        }

        let decoded = match chunk.decode_bytes() {
            Ok(bytes) => bytes,
            Err(err) => {
                self.remove_in_flight(&key);
                return AssemblerOutcome::Failed {
                    org_id: chunk.org_id,
                    agent_id: chunk.agent_id,
                    scan_job_id: chunk.scan_job_id,
                    engine: chunk.engine.clone(),
                    reason: err.to_string(),
                };
            }
        };

        if decoded.len() > MAX_CHUNK_BYTES {
            self.remove_in_flight(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: format!("scan chunk exceeds {MAX_CHUNK_BYTES} byte limit"),
            };
        }

        if !self.in_flight.contains_key(&key) && self.in_flight.len() >= self.max_in_flight_jobs {
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: format!(
                    "in-flight scan job buffer limit ({}) reached",
                    self.max_in_flight_jobs
                ),
            };
        }

        let state = self.in_flight.entry(key).or_insert_with(|| InFlightScan {
            org_id: chunk.org_id,
            agent_id: chunk.agent_id,
            scan_job_id: chunk.scan_job_id,
            engine: chunk.engine.clone(),
            chunks: BTreeMap::new(),
            total_bytes: 0,
            final_seq: None,
            expected_sha256: None,
            last_updated: Utc::now(),
        });

        state.last_updated = Utc::now();

        if state.agent_id != chunk.agent_id || state.engine != chunk.engine {
            self.remove_in_flight(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: "inconsistent agent_id or engine across scan chunks".to_string(),
            };
        }

        if !state.chunks.contains_key(&chunk.seq) && state.chunks.len() >= self.max_chunks_per_job {
            self.remove_in_flight(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: format!(
                    "scan job exceeded max chunks limit ({})",
                    self.max_chunks_per_job
                ),
            };
        }

        let new_len = decoded.len();
        let prev_len = state.chunks.get(&chunk.seq).map_or(0, Vec::len);
        let next_job_bytes = state
            .total_bytes
            .saturating_sub(prev_len)
            .saturating_add(new_len);
        let next_global_bytes = self
            .total_in_flight_bytes
            .saturating_sub(prev_len)
            .saturating_add(new_len);

        if next_job_bytes > self.max_payload_bytes {
            self.remove_in_flight(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: format!(
                    "scan payload exceeded max allowed size of {} bytes",
                    self.max_payload_bytes
                ),
            };
        }

        if next_global_bytes > self.max_total_bytes {
            self.remove_in_flight(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: format!(
                    "global scan assembler buffer limit ({} bytes) exceeded",
                    self.max_total_bytes
                ),
            };
        }

        state.chunks.insert(chunk.seq, decoded);
        state.total_bytes = next_job_bytes;
        self.total_in_flight_bytes = next_global_bytes;

        if chunk.is_final {
            state.final_seq = Some(chunk.seq);
            state.expected_sha256 = Some(chunk.sha256_total.to_ascii_lowercase());
        }

        let Some(final_seq) = state.final_seq else {
            return AssemblerOutcome::Pending;
        };

        let Some(expected_len) = usize::try_from(final_seq)
            .ok()
            .and_then(|n| n.checked_add(1))
        else {
            self.remove_in_flight(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: "final chunk sequence overflows platform usize".to_string(),
            };
        };

        if expected_len > self.max_chunks_per_job {
            self.remove_in_flight(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: format!(
                    "final chunk sequence exceeds max chunks per job ({})",
                    self.max_chunks_per_job
                ),
            };
        }

        if state.chunks.len() < expected_len {
            return AssemblerOutcome::Pending;
        }

        // Verify contiguous 0..=final_seq without any extra sequence numbers beyond final_seq.
        if state.chunks.keys().any(|&seq| seq > final_seq) {
            self.remove_in_flight(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: "received chunk sequence beyond is_final sequence".to_string(),
            };
        }

        for seq in 0..=final_seq {
            if !state.chunks.contains_key(&seq) {
                return AssemblerOutcome::Pending;
            }
        }

        let state = self.remove_in_flight(&key).expect("state present");
        let mut payload = Vec::with_capacity(state.total_bytes);
        for (_, bytes) in state.chunks {
            payload.extend_from_slice(&bytes);
        }

        let actual_sha256 = hex::encode(Sha256::digest(&payload));
        let expected_sha256 = state.expected_sha256.unwrap_or_default();

        if actual_sha256 != expected_sha256 {
            return AssemblerOutcome::Failed {
                org_id: state.org_id,
                agent_id: state.agent_id,
                scan_job_id: state.scan_job_id,
                engine: state.engine,
                reason: format!(
                    "SHA-256 trailer mismatch: expected {expected_sha256}, computed {actual_sha256}"
                ),
            };
        }

        AssemblerOutcome::Completed(AssembledScan {
            org_id: state.org_id,
            agent_id: state.agent_id,
            scan_job_id: state.scan_job_id,
            engine: state.engine,
            payload,
            sha256_hex: actual_sha256,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_chunk(
        org_id: Uuid,
        agent_id: Uuid,
        scan_job_id: Uuid,
        seq: u32,
        data: &[u8],
        is_final: bool,
        sha256_total: &str,
    ) -> ScanChunkEnvelope {
        ScanChunkEnvelope {
            org_id,
            agent_id,
            scan_job_id,
            engine: "openscap".to_string(),
            seq,
            data_b64: ScanChunkEnvelope::encode_bytes(data),
            is_final,
            sha256_total: sha256_total.to_string(),
            error: String::new(),
            received_at: Utc::now(),
        }
    }

    #[test]
    fn reassembles_out_of_order_chunks_and_verifies_sha256() {
        let mut assembler = ChunkAssembler::default();
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let job_id = Uuid::new_v4();

        let full = b"part-zero|part-one|part-two";
        let expected_hash = hex::encode(Sha256::digest(full));

        // Deliver seq 2 (final) first, then seq 0, then seq 1
        assert_eq!(
            assembler.push_chunk(&mk_chunk(
                org_id,
                agent_id,
                job_id,
                2,
                b"|part-two",
                true,
                &expected_hash,
            )),
            AssemblerOutcome::Pending
        );
        assert_eq!(
            assembler.push_chunk(&mk_chunk(
                org_id,
                agent_id,
                job_id,
                0,
                b"part-zero",
                false,
                ""
            )),
            AssemblerOutcome::Pending
        );

        let outcome = assembler.push_chunk(&mk_chunk(
            org_id,
            agent_id,
            job_id,
            1,
            b"|part-one",
            false,
            "",
        ));
        match outcome {
            AssemblerOutcome::Completed(scan) => {
                assert_eq!(scan.payload, full);
                assert_eq!(scan.sha256_hex, expected_hash);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
        assert_eq!(assembler.in_flight_count(), 0);
        assert_eq!(assembler.total_in_flight_bytes(), 0);
    }

    #[test]
    fn rejects_corrupted_chunk_sha256_mismatch() {
        let mut assembler = ChunkAssembler::default();
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let job_id = Uuid::new_v4();

        let outcome = assembler.push_chunk(&mk_chunk(
            org_id,
            agent_id,
            job_id,
            0,
            b"corrupted-bytes",
            true,
            &"0".repeat(64),
        ));

        match outcome {
            AssemblerOutcome::Failed { reason, .. } => {
                assert!(reason.contains("SHA-256 trailer mismatch"));
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(assembler.in_flight_count(), 0);
        assert_eq!(assembler.total_in_flight_bytes(), 0);
    }

    #[test]
    fn rejects_chunk_exceeding_64kb_limit() {
        let mut assembler = ChunkAssembler::default();
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let job_id = Uuid::new_v4();

        let oversized = vec![b'A'; MAX_CHUNK_BYTES + 1];
        let outcome = assembler.push_chunk(&mk_chunk(
            org_id, agent_id, job_id, 0, &oversized, false, "",
        ));
        match outcome {
            AssemblerOutcome::Failed { reason, .. } => {
                assert!(reason.contains("65536"));
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(assembler.in_flight_count(), 0);
    }

    #[test]
    fn rejects_zero_byte_seq_flood_exceeding_max_chunks_per_job() {
        let mut assembler = ChunkAssembler::with_limits(1024 * 1024, 3, 16, 1024 * 1024);
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let job_id = Uuid::new_v4();

        for seq in 0..3 {
            assert_eq!(
                assembler.push_chunk(&mk_chunk(org_id, agent_id, job_id, seq, b"", false, "")),
                AssemblerOutcome::Pending
            );
        }

        let outcome = assembler.push_chunk(&mk_chunk(org_id, agent_id, job_id, 3, b"", false, ""));
        match outcome {
            AssemblerOutcome::Failed { reason, .. } => {
                assert!(reason.contains("max chunks limit"));
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(assembler.in_flight_count(), 0);
    }

    #[test]
    fn enforces_max_in_flight_jobs_and_total_bytes_cap() {
        let mut assembler = ChunkAssembler::with_limits(1024, 16, 2, 16);
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();

        let job1 = Uuid::new_v4();
        let job2 = Uuid::new_v4();
        let job3 = Uuid::new_v4();

        assert_eq!(
            assembler.push_chunk(&mk_chunk(org_id, agent_id, job1, 0, b"12345678", false, "")),
            AssemblerOutcome::Pending
        );
        assert_eq!(
            assembler.push_chunk(&mk_chunk(org_id, agent_id, job2, 0, b"12345678", false, "")),
            AssemblerOutcome::Pending
        );
        assert_eq!(assembler.in_flight_count(), 2);
        assert_eq!(assembler.total_in_flight_bytes(), 16);

        // 3rd concurrent job rejected due to max_in_flight_jobs = 2
        let cap_outcome =
            assembler.push_chunk(&mk_chunk(org_id, agent_id, job3, 0, b"x", false, ""));
        assert!(matches!(
            cap_outcome,
            AssemblerOutcome::Failed { ref reason, .. } if reason.contains("in-flight scan job buffer limit")
        ));

        // Exceeding global max_total_bytes (16) on an existing job clears that job cleanly
        let global_outcome =
            assembler.push_chunk(&mk_chunk(org_id, agent_id, job2, 1, b"overflow", false, ""));
        assert!(matches!(
            global_outcome,
            AssemblerOutcome::Failed { ref reason, .. } if reason.contains("global scan assembler buffer limit")
        ));
        assert_eq!(assembler.in_flight_count(), 1);
        assert_eq!(assembler.total_in_flight_bytes(), 8);
    }

    #[test]
    fn isolates_in_flight_buffers_per_agent_for_same_scan_job_id() {
        let mut assembler = ChunkAssembler::default();
        let org_id = Uuid::new_v4();
        let legitimate_agent = Uuid::new_v4();
        let rogue_agent = Uuid::new_v4();
        let shared_job_id = Uuid::new_v4();

        let legit_full = b"legit-part-0|legit-part-1";
        let legit_sha = hex::encode(Sha256::digest(legit_full));

        assert_eq!(
            assembler.push_chunk(&mk_chunk(
                org_id,
                legitimate_agent,
                shared_job_id,
                0,
                b"legit-part-0",
                false,
                "",
            )),
            AssemblerOutcome::Pending
        );

        // Rogue agent in same org sends failing/colliding chunk for the same scan_job_id
        let rogue_outcome = assembler.push_chunk(&ScanChunkEnvelope {
            org_id,
            agent_id: rogue_agent,
            scan_job_id: shared_job_id,
            engine: "openscap".to_string(),
            seq: 0,
            data_b64: String::new(),
            is_final: true,
            sha256_total: String::new(),
            error: "rogue error".to_string(),
            received_at: Utc::now(),
        });
        assert!(matches!(rogue_outcome, AssemblerOutcome::Failed { .. }));

        // Legitimate agent's in-flight buffer remains intact and completes cleanly
        assert_eq!(assembler.in_flight_count(), 1);
        let legit_outcome = assembler.push_chunk(&mk_chunk(
            org_id,
            legitimate_agent,
            shared_job_id,
            1,
            b"|legit-part-1",
            true,
            &legit_sha,
        ));
        match legit_outcome {
            AssemblerOutcome::Completed(scan) => {
                assert_eq!(scan.agent_id, legitimate_agent);
                assert_eq!(scan.payload, legit_full);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
        assert_eq!(assembler.in_flight_count(), 0);
    }
}
