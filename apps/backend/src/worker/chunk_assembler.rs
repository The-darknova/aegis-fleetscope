use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::nats::ScanChunkEnvelope;

pub const DEFAULT_MAX_SCAN_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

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
    in_flight: HashMap<(Uuid, Uuid), InFlightScan>,
}

impl Default for ChunkAssembler {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SCAN_PAYLOAD_BYTES)
    }
}

impl ChunkAssembler {
    pub fn new(max_payload_bytes: usize) -> Self {
        Self {
            max_payload_bytes,
            in_flight: HashMap::new(),
        }
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn evict_expired(&mut self, max_age: Duration) -> usize {
        let cutoff = Utc::now() - max_age;
        let before = self.in_flight.len();
        self.in_flight
            .retain(|_, state| state.last_updated >= cutoff);
        before - self.in_flight.len()
    }

    pub fn push_chunk(&mut self, chunk: &ScanChunkEnvelope) -> AssemblerOutcome {
        let key = (chunk.org_id, chunk.scan_job_id);

        if !chunk.error.is_empty() {
            self.in_flight.remove(&key);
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
                self.in_flight.remove(&key);
                return AssemblerOutcome::Failed {
                    org_id: chunk.org_id,
                    agent_id: chunk.agent_id,
                    scan_job_id: chunk.scan_job_id,
                    engine: chunk.engine.clone(),
                    reason: err.to_string(),
                };
            }
        };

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
            self.in_flight.remove(&key);
            return AssemblerOutcome::Failed {
                org_id: chunk.org_id,
                agent_id: chunk.agent_id,
                scan_job_id: chunk.scan_job_id,
                engine: chunk.engine.clone(),
                reason: "inconsistent agent_id or engine across scan chunks".to_string(),
            };
        }

        if let Some(prev) = state.chunks.insert(chunk.seq, decoded) {
            state.total_bytes = state.total_bytes.saturating_sub(prev.len());
        }
        if let Some(inserted) = state.chunks.get(&chunk.seq) {
            state.total_bytes = state.total_bytes.saturating_add(inserted.len());
        }

        if state.total_bytes > self.max_payload_bytes {
            self.in_flight.remove(&key);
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

        if chunk.is_final {
            state.final_seq = Some(chunk.seq);
            state.expected_sha256 = Some(chunk.sha256_total.to_ascii_lowercase());
        }

        let Some(final_seq) = state.final_seq else {
            return AssemblerOutcome::Pending;
        };

        let expected_len = usize::try_from(final_seq).unwrap_or(usize::MAX) + 1;
        if state.chunks.len() < expected_len {
            return AssemblerOutcome::Pending;
        }

        // Verify contiguous 0..=final_seq without any extra sequence numbers beyond final_seq.
        if state.chunks.keys().any(|&seq| seq > final_seq) {
            self.in_flight.remove(&key);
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

        let state = self.in_flight.remove(&key).expect("state present");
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
    }
}
