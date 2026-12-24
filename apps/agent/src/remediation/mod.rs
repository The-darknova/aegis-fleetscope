pub mod fixers;
pub mod nonce_store;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use aegis_proto::aegis::v1::{
    agent_message, AgentMessage, CommandAck, RemediationCommand, RemediationResult,
};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::config::AgentConfig;
use crate::storage::PersistedAgentState;
use fixers::{execute_verified_remediation, FixerPaths};
use nonce_store::{NonceStore, NonceStoreError};

pub const REMEDIATION_PAYLOAD_VERSION: &[u8] = b"aegis.remediation.v1";

#[derive(Debug, Error)]
pub enum RemediationVerifyError {
    #[error("unknown signing_key_id '{0}'")]
    UnknownSigningKey(String),

    #[error("malformed public key for signing_key_id '{0}'")]
    InvalidSigningKey(String),

    #[error("canonical_payload does not match RemediationCommand fields")]
    CanonicalPayloadMismatch,

    #[error("invalid Ed25519 signature: {0}")]
    InvalidSignature(String),

    #[error("command org_id '{0}' does not match agent identity '{1}'")]
    OrgMismatch(String, Uuid),

    #[error("command agent_id '{0}' does not match agent identity '{1}'")]
    AgentMismatch(String, Uuid),

    #[error("invalid UUID field '{field}': {value}")]
    InvalidUuid { field: &'static str, value: String },

    #[error("invalid expires_at_rfc3339 timestamp '{0}'")]
    InvalidTimestamp(String),

    #[error("remediation command expired at {0}")]
    Expired(DateTime<Utc>),

    #[error("unsupported remediation kind '{0}'")]
    UnsupportedKind(String),

    #[error("invalid target_ref '{0}'")]
    InvalidTargetRef(String),

    #[error("nonce check failed: {0}")]
    Nonce(#[from] NonceStoreError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemediationKind {
    OscapRule,
    BuiltinFixer,
}

#[derive(Debug, Clone)]
pub struct VerifiedRemediationCommand {
    pub remediation_request_id: Uuid,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub kind: RemediationKind,
    pub target_ref: String,
    pub dry_run: bool,
    pub nonce: String,
    pub expires_at: DateTime<Utc>,
}

#[allow(clippy::too_many_arguments)]
pub fn build_canonical_remediation_payload(
    org_id: &str,
    agent_id: &str,
    remediation_request_id: &str,
    kind: &str,
    target_ref: &str,
    dry_run: bool,
    nonce: &str,
    expires_at_rfc3339: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(REMEDIATION_PAYLOAD_VERSION);
    out.push(0);
    out.extend_from_slice(org_id.as_bytes());
    out.push(0);
    out.extend_from_slice(agent_id.as_bytes());
    out.push(0);
    out.extend_from_slice(remediation_request_id.as_bytes());
    out.push(0);
    out.extend_from_slice(kind.as_bytes());
    out.push(0);
    out.extend_from_slice(target_ref.as_bytes());
    out.push(0);
    out.push(u8::from(dry_run));
    out.push(0);
    out.extend_from_slice(nonce.as_bytes());
    out.push(0);
    out.extend_from_slice(expires_at_rfc3339.as_bytes());
    out
}

pub fn validate_target_ref(target_ref: &str) -> Result<(), RemediationVerifyError> {
    if target_ref.is_empty()
        || target_ref.len() > 256
        || target_ref.starts_with('-')
        || target_ref.contains("..")
        || !target_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        return Err(RemediationVerifyError::InvalidTargetRef(
            target_ref.to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RemediationVerifier;

impl RemediationVerifier {
    pub async fn verify_and_record_nonce(
        &self,
        cmd: &RemediationCommand,
        state: &PersistedAgentState,
        nonce_store: &NonceStore,
        now: DateTime<Utc>,
    ) -> Result<VerifiedRemediationCommand, RemediationVerifyError> {
        // 1. Look up signing_key_id in hot-reloaded trusted remediation public keys.
        let stored_key = state
            .remediation_public_keys
            .iter()
            .find(|k| k.key_id == cmd.signing_key_id)
            .ok_or_else(|| RemediationVerifyError::UnknownSigningKey(cmd.signing_key_id.clone()))?;

        let pubkey_bytes = stored_key
            .decode_pubkey()
            .ok_or_else(|| RemediationVerifyError::InvalidSigningKey(cmd.signing_key_id.clone()))?;
        let pubkey_arr: [u8; 32] = pubkey_bytes
            .try_into()
            .map_err(|_| RemediationVerifyError::InvalidSigningKey(cmd.signing_key_id.clone()))?;
        let verifying_key = VerifyingKey::from_bytes(&pubkey_arr)
            .map_err(|_| RemediationVerifyError::InvalidSigningKey(cmd.signing_key_id.clone()))?;

        // 2. Reconstruct canonical payload locally and verify both exact match and Ed25519 signature.
        let reconstructed = build_canonical_remediation_payload(
            &cmd.org_id,
            &cmd.agent_id,
            &cmd.remediation_request_id,
            &cmd.kind,
            &cmd.target_ref,
            cmd.dry_run,
            &cmd.nonce,
            &cmd.expires_at_rfc3339,
        );
        if cmd.canonical_payload != reconstructed {
            return Err(RemediationVerifyError::CanonicalPayloadMismatch);
        }

        let sig = Signature::from_slice(&cmd.ed25519_signature)
            .map_err(|e| RemediationVerifyError::InvalidSignature(e.to_string()))?;
        verifying_key
            .verify(&reconstructed, &sig)
            .map_err(|e| RemediationVerifyError::InvalidSignature(e.to_string()))?;

        // 3. Verify org_id and agent_id match the agent's enrolled identity.
        let parsed_org_id =
            Uuid::parse_str(&cmd.org_id).map_err(|_| RemediationVerifyError::InvalidUuid {
                field: "org_id",
                value: cmd.org_id.clone(),
            })?;
        if parsed_org_id != state.identity.org_id {
            return Err(RemediationVerifyError::OrgMismatch(
                cmd.org_id.clone(),
                state.identity.org_id,
            ));
        }

        let parsed_agent_id =
            Uuid::parse_str(&cmd.agent_id).map_err(|_| RemediationVerifyError::InvalidUuid {
                field: "agent_id",
                value: cmd.agent_id.clone(),
            })?;
        if parsed_agent_id != state.identity.agent_id {
            return Err(RemediationVerifyError::AgentMismatch(
                cmd.agent_id.clone(),
                state.identity.agent_id,
            ));
        }

        let request_id = Uuid::parse_str(&cmd.remediation_request_id).map_err(|_| {
            RemediationVerifyError::InvalidUuid {
                field: "remediation_request_id",
                value: cmd.remediation_request_id.clone(),
            }
        })?;
        let nonce_uuid =
            Uuid::parse_str(&cmd.nonce).map_err(|_| RemediationVerifyError::InvalidUuid {
                field: "nonce",
                value: cmd.nonce.clone(),
            })?;
        let canonical_nonce = nonce_uuid.hyphenated().to_string();
        if cmd.nonce != canonical_nonce {
            return Err(RemediationVerifyError::InvalidUuid {
                field: "nonce",
                value: cmd.nonce.clone(),
            });
        }

        // 4. Verify strict timestamp window: now < expires_at_rfc3339.
        let expires_at = DateTime::parse_from_rfc3339(&cmd.expires_at_rfc3339)
            .map_err(|_| RemediationVerifyError::InvalidTimestamp(cmd.expires_at_rfc3339.clone()))?
            .with_timezone(&Utc);
        if now >= expires_at {
            return Err(RemediationVerifyError::Expired(expires_at));
        }

        // 5. Verify kind and strict target_ref allowlist/regex.
        let kind = match cmd.kind.as_str() {
            "oscap_rule" => RemediationKind::OscapRule,
            "builtin_fixer" => RemediationKind::BuiltinFixer,
            other => return Err(RemediationVerifyError::UnsupportedKind(other.to_string())),
        };
        validate_target_ref(&cmd.target_ref)?;

        // 6. Atomically record nonce in persisted store BEFORE execution.
        nonce_store
            .check_and_insert(&canonical_nonce, expires_at, now)
            .await?;

        Ok(VerifiedRemediationCommand {
            remediation_request_id: request_id,
            org_id: parsed_org_id,
            agent_id: parsed_agent_id,
            kind,
            target_ref: cmd.target_ref.clone(),
            dry_run: cmd.dry_run,
            nonce: canonical_nonce,
            expires_at,
        })
    }
}

pub async fn handle_remediation_command(
    cfg: &AgentConfig,
    fixer_paths: &FixerPaths,
    state: &PersistedAgentState,
    nonce_store: &NonceStore,
    cmd: RemediationCommand,
    outbound_tx: &mpsc::Sender<AgentMessage>,
) {
    let verifier = RemediationVerifier;
    let verified = match verifier
        .verify_and_record_nonce(&cmd, state, nonce_store, Utc::now())
        .await
    {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(
                remediation_request_id = %cmd.remediation_request_id,
                error = %err,
                "rejected RemediationCommand before execution"
            );
            let _ = outbound_tx
                .send(AgentMessage {
                    payload: Some(agent_message::Payload::Ack(CommandAck {
                        command_id: cmd.remediation_request_id,
                        accepted: false,
                        message: err.to_string(),
                    })),
                })
                .await;
            return;
        }
    };

    let outcome = execute_verified_remediation(cfg, fixer_paths, &verified).await;
    let result_msg = AgentMessage {
        payload: Some(agent_message::Payload::RemediationResult(
            RemediationResult {
                remediation_request_id: verified.remediation_request_id.hyphenated().to_string(),
                nonce: verified.nonce,
                dry_run: outcome.dry_run,
                exit_code: outcome.exit_code,
                changed: outcome.changed,
                output_summary: outcome.output_summary,
                output_sha256: outcome.output_sha256,
                started_at: outcome.started_at,
                completed_at: outcome.completed_at,
            },
        )),
    };

    if outbound_tx.send(result_msg).await.is_err() {
        tracing::warn!(
            remediation_request_id = %verified.remediation_request_id,
            "outbound ControlStream channel closed before RemediationResult could be sent"
        );
    }
}

/// Spawns the remediation worker actor consuming bounded `RemediationCommand`s from `ControlStream`.
pub fn spawn_remediation_worker_actor(
    cfg: AgentConfig,
    state_rx: watch::Receiver<PersistedAgentState>,
    nonce_store: NonceStore,
    mut remediation_rx: mpsc::Receiver<RemediationCommand>,
    active_jobs: Arc<AtomicU32>,
    outbound_tx: mpsc::Sender<AgentMessage>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let fixer_paths = FixerPaths::system();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_cmd = remediation_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break;
                    };
                    active_jobs.fetch_add(1, Ordering::Relaxed);
                    let state = state_rx.borrow().clone();
                    handle_remediation_command(
                        &cfg,
                        &fixer_paths,
                        &state,
                        &nonce_store,
                        cmd,
                        &outbound_tx,
                    )
                    .await;
                    active_jobs.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    use chrono::{Duration, SecondsFormat};
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    use super::*;
    use crate::storage::{PersistedIdentity, StoredSigningKey};

    struct TestEnv {
        signing_key: SigningKey,
        kid: String,
        state: PersistedAgentState,
        _dir: tempfile::TempDir,
        nonce_store: NonceStore,
        now: DateTime<Utc>,
    }

    async fn setup_test_env() -> TestEnv {
        let signing_key = SigningKey::generate(&mut OsRng);
        let kid = "rem-kid-1".to_string();
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();

        let state = PersistedAgentState {
            identity: PersistedIdentity {
                org_id,
                agent_id,
                not_after_rfc3339: "2027-01-01T00:00:00Z".to_string(),
            },
            client_cert_pem: Vec::new(),
            client_key_pem: Vec::new(),
            ca_cert_pem: Vec::new(),
            remediation_public_keys: vec![StoredSigningKey {
                key_id: kid.clone(),
                ed25519_pubkey_b64: BASE64.encode(signing_key.verifying_key().to_bytes()),
            }],
        };

        let dir = tempfile::tempdir().unwrap();
        let nonce_store = NonceStore::load(dir.path().join("nonces.json"))
            .await
            .unwrap();
        TestEnv {
            signing_key,
            kid,
            state,
            _dir: dir,
            nonce_store,
            now: Utc::now(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_cmd(
        signing_key: &SigningKey,
        kid: &str,
        org_id: Uuid,
        agent_id: Uuid,
        kind: &str,
        target_ref: &str,
        dry_run: bool,
        expires_at_rfc3339: String,
    ) -> RemediationCommand {
        let req_id = Uuid::new_v4().hyphenated().to_string();
        let nonce = Uuid::new_v4().hyphenated().to_string();
        let org_s = org_id.hyphenated().to_string();
        let agent_s = agent_id.hyphenated().to_string();

        let canonical_payload = build_canonical_remediation_payload(
            &org_s,
            &agent_s,
            &req_id,
            kind,
            target_ref,
            dry_run,
            &nonce,
            &expires_at_rfc3339,
        );
        let sig = signing_key.sign(&canonical_payload);

        RemediationCommand {
            remediation_request_id: req_id,
            org_id: org_s,
            agent_id: agent_s,
            kind: kind.to_string(),
            target_ref: target_ref.to_string(),
            dry_run,
            nonce,
            expires_at_rfc3339,
            signing_key_id: kid.to_string(),
            canonical_payload,
            ed25519_signature: sig.to_bytes().to_vec(),
        }
    }

    #[tokio::test]
    async fn verifies_valid_command_and_rejects_replay_across_reload() {
        let env = setup_test_env().await;
        let verifier = RemediationVerifier;
        let exp = (env.now + Duration::minutes(15)).to_rfc3339_opts(SecondsFormat::Millis, true);
        let cmd = sign_cmd(
            &env.signing_key,
            &env.kid,
            env.state.identity.org_id,
            env.state.identity.agent_id,
            "builtin_fixer",
            "sysctl.net_ipv4_ip_forward_disable",
            true,
            exp,
        );

        let verified = verifier
            .verify_and_record_nonce(&cmd, &env.state, &env.nonce_store, env.now)
            .await
            .expect("valid command passes");
        assert_eq!(verified.kind, RemediationKind::BuiltinFixer);
        assert!(verified.dry_run);

        // Immediate replay fails
        let err = verifier
            .verify_and_record_nonce(&cmd, &env.state, &env.nonce_store, env.now)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            RemediationVerifyError::Nonce(NonceStoreError::Replayed(_))
        ));

        // Reload NonceStore from disk and verify replay still fails
        let reloaded = NonceStore::load(env._dir.path().join("nonces.json"))
            .await
            .unwrap();
        let err2 = verifier
            .verify_and_record_nonce(&cmd, &env.state, &reloaded, env.now)
            .await
            .unwrap_err();
        assert!(matches!(
            err2,
            RemediationVerifyError::Nonce(NonceStoreError::Replayed(_))
        ));
    }

    #[tokio::test]
    async fn rejects_tampered_sig_forged_canonical_unknown_kid_wrong_identity_and_expiry() {
        let env = setup_test_env().await;
        let verifier = RemediationVerifier;
        let exp = (env.now + Duration::minutes(15)).to_rfc3339_opts(SecondsFormat::Millis, true);

        // 1. Tampered signature
        let mut bad_sig = sign_cmd(
            &env.signing_key,
            &env.kid,
            env.state.identity.org_id,
            env.state.identity.agent_id,
            "builtin_fixer",
            "aegis.dry_run_noop",
            true,
            exp.clone(),
        );
        bad_sig.ed25519_signature[0] ^= 0xff;
        assert!(matches!(
            verifier
                .verify_and_record_nonce(&bad_sig, &env.state, &env.nonce_store, env.now)
                .await
                .unwrap_err(),
            RemediationVerifyError::InvalidSignature(_)
        ));

        // 2. Forged canonical_payload (field modified after signing or payload swapped)
        let mut forged = sign_cmd(
            &env.signing_key,
            &env.kid,
            env.state.identity.org_id,
            env.state.identity.agent_id,
            "builtin_fixer",
            "aegis.dry_run_noop",
            true,
            exp.clone(),
        );
        forged.dry_run = false;
        assert!(matches!(
            verifier
                .verify_and_record_nonce(&forged, &env.state, &env.nonce_store, env.now)
                .await
                .unwrap_err(),
            RemediationVerifyError::CanonicalPayloadMismatch
        ));

        // 3. Unknown kid
        let mut bad_kid = sign_cmd(
            &env.signing_key,
            &env.kid,
            env.state.identity.org_id,
            env.state.identity.agent_id,
            "builtin_fixer",
            "aegis.dry_run_noop",
            true,
            exp.clone(),
        );
        bad_kid.signing_key_id = "unknown-kid".to_string();
        assert!(matches!(
            verifier
                .verify_and_record_nonce(&bad_kid, &env.state, &env.nonce_store, env.now)
                .await
                .unwrap_err(),
            RemediationVerifyError::UnknownSigningKey(_)
        ));

        // 4. Wrong org_id (validly signed for another org!)
        let wrong_org = sign_cmd(
            &env.signing_key,
            &env.kid,
            Uuid::new_v4(),
            env.state.identity.agent_id,
            "builtin_fixer",
            "aegis.dry_run_noop",
            true,
            exp.clone(),
        );
        assert!(matches!(
            verifier
                .verify_and_record_nonce(&wrong_org, &env.state, &env.nonce_store, env.now)
                .await
                .unwrap_err(),
            RemediationVerifyError::OrgMismatch(_, _)
        ));

        // 5. Wrong agent_id (validly signed for another agent!)
        let wrong_agent = sign_cmd(
            &env.signing_key,
            &env.kid,
            env.state.identity.org_id,
            Uuid::new_v4(),
            "builtin_fixer",
            "aegis.dry_run_noop",
            true,
            exp,
        );
        assert!(matches!(
            verifier
                .verify_and_record_nonce(&wrong_agent, &env.state, &env.nonce_store, env.now)
                .await
                .unwrap_err(),
            RemediationVerifyError::AgentMismatch(_, _)
        ));

        // 6. Expired timestamp
        let expired_ts =
            (env.now - Duration::seconds(1)).to_rfc3339_opts(SecondsFormat::Millis, true);
        let expired = sign_cmd(
            &env.signing_key,
            &env.kid,
            env.state.identity.org_id,
            env.state.identity.agent_id,
            "builtin_fixer",
            "aegis.dry_run_noop",
            true,
            expired_ts,
        );
        assert!(matches!(
            verifier
                .verify_and_record_nonce(&expired, &env.state, &env.nonce_store, env.now)
                .await
                .unwrap_err(),
            RemediationVerifyError::Expired(_)
        ));

        // 7. Unparseable timestamp
        let bad_ts = sign_cmd(
            &env.signing_key,
            &env.kid,
            env.state.identity.org_id,
            env.state.identity.agent_id,
            "builtin_fixer",
            "aegis.dry_run_noop",
            true,
            "not-a-timestamp".to_string(),
        );
        assert!(matches!(
            verifier
                .verify_and_record_nonce(&bad_ts, &env.state, &env.nonce_store, env.now)
                .await
                .unwrap_err(),
            RemediationVerifyError::InvalidTimestamp(_)
        ));
    }
}
