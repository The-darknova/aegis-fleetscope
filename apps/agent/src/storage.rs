use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use aegis_proto::aegis::v1::SigningPublicKey;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("storage I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("storage JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedIdentity {
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub not_after_rfc3339: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredSigningKey {
    pub key_id: String,
    pub ed25519_pubkey_b64: String,
}

impl StoredSigningKey {
    pub fn from_proto(k: &SigningPublicKey) -> Self {
        Self {
            key_id: k.key_id.clone(),
            ed25519_pubkey_b64: BASE64.encode(&k.ed25519_pubkey),
        }
    }

    pub fn decode_pubkey(&self) -> Option<Vec<u8>> {
        BASE64.decode(&self.ed25519_pubkey_b64).ok()
    }
}

#[derive(Debug, Clone)]
pub struct PersistedAgentState {
    pub identity: PersistedIdentity,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    pub ca_cert_pem: Vec<u8>,
    pub remediation_public_keys: Vec<StoredSigningKey>,
}

#[derive(Debug, Clone)]
pub struct AgentStorage {
    state_dir: PathBuf,
}

impl AgentStorage {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
        }
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn key_path(&self) -> PathBuf {
        self.state_dir.join("agent.key")
    }

    pub fn cert_path(&self) -> PathBuf {
        self.state_dir.join("agent.crt")
    }

    pub fn ca_cert_path(&self) -> PathBuf {
        self.state_dir.join("ca.crt")
    }

    pub fn identity_path(&self) -> PathBuf {
        self.state_dir.join("identity.json")
    }

    pub fn remediation_keys_path(&self) -> PathBuf {
        self.state_dir.join("remediation_keys.json")
    }

    pub fn nonces_path(&self) -> PathBuf {
        self.state_dir.join("executed_nonces.json")
    }

    pub fn ensure_state_dir(&self) -> Result<(), StorageError> {
        fs::create_dir_all(&self.state_dir).map_err(|source| StorageError::Io {
            path: self.state_dir.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            fs::set_permissions(&self.state_dir, fs::Permissions::from_mode(0o700)).map_err(
                |source| StorageError::Io {
                    path: self.state_dir.clone(),
                    source,
                },
            )?;
        }
        Ok(())
    }

    pub fn save_all(&self, state: &PersistedAgentState) -> Result<(), StorageError> {
        self.ensure_state_dir()?;
        atomic_write_0600(&self.key_path(), &state.client_key_pem)?;
        atomic_write_0600(&self.cert_path(), &state.client_cert_pem)?;
        atomic_write_0600(&self.ca_cert_path(), &state.ca_cert_pem)?;

        let id_bytes = serde_json::to_vec_pretty(&state.identity)?;
        atomic_write_0600(&self.identity_path(), &id_bytes)?;

        let keys_bytes = serde_json::to_vec_pretty(&state.remediation_public_keys)?;
        atomic_write_0600(&self.remediation_keys_path(), &keys_bytes)?;

        Ok(())
    }

    pub fn load_if_enrolled(&self) -> Result<Option<PersistedAgentState>, StorageError> {
        let required = [
            self.key_path(),
            self.cert_path(),
            self.ca_cert_path(),
            self.identity_path(),
        ];
        if !required.iter().all(|p| p.exists()) {
            return Ok(None);
        }

        let client_key_pem = read_bytes(&self.key_path())?;
        let client_cert_pem = read_bytes(&self.cert_path())?;
        let ca_cert_pem = read_bytes(&self.ca_cert_path())?;
        let id_bytes = read_bytes(&self.identity_path())?;
        let identity: PersistedIdentity = serde_json::from_slice(&id_bytes)?;

        let remediation_public_keys = if self.remediation_keys_path().exists() {
            let keys_bytes = read_bytes(&self.remediation_keys_path())?;
            serde_json::from_slice(&keys_bytes)?
        } else {
            Vec::new()
        };

        Ok(Some(PersistedAgentState {
            identity,
            client_cert_pem,
            client_key_pem,
            ca_cert_pem,
            remediation_public_keys,
        }))
    }
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, StorageError> {
    fs::read(path).map_err(|source| StorageError::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub fn atomic_write_0600(path: &Path, contents: &[u8]) -> Result<(), StorageError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("aegis"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = opts.open(&tmp_path).map_err(|source| StorageError::Io {
        path: tmp_path.clone(),
        source,
    })?;

    if let Err(source) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(StorageError::Io {
            path: tmp_path,
            source,
        });
    }

    #[cfg(unix)]
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        StorageError::Io {
            path: tmp_path.clone(),
            source,
        }
    })?;

    fs::rename(&tmp_path, path).map_err(|source| {
        let _ = fs::remove_file(&tmp_path);
        StorageError::Io {
            path: path.to_path_buf(),
            source,
        }
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_and_loads_state_with_strict_0700_and_0600_permissions() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let nested_state = tmp.path().join("agent-state");
        let storage = AgentStorage::new(&nested_state);

        let state = PersistedAgentState {
            identity: PersistedIdentity {
                org_id: Uuid::new_v4(),
                agent_id: Uuid::new_v4(),
                not_after_rfc3339: "2027-01-01T00:00:00Z".to_string(),
            },
            client_cert_pem: b"CERT".to_vec(),
            client_key_pem: b"KEY".to_vec(),
            ca_cert_pem: b"CA".to_vec(),
            remediation_public_keys: vec![StoredSigningKey {
                key_id: "kid-1".to_string(),
                ed25519_pubkey_b64: BASE64.encode(b"pubkey32byteslong000000000000000"),
            }],
        };

        storage.save_all(&state).expect("save_all");

        #[cfg(unix)]
        {
            let dir_mode = fs::metadata(&nested_state).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);

            for file in [
                storage.key_path(),
                storage.cert_path(),
                storage.ca_cert_path(),
                storage.identity_path(),
                storage.remediation_keys_path(),
            ] {
                let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "unexpected permissions for {}", file.display());
            }
        }

        let loaded = storage
            .load_if_enrolled()
            .expect("load")
            .expect("state present");
        assert_eq!(loaded.identity, state.identity);
        assert_eq!(loaded.client_key_pem, state.client_key_pem);
        assert_eq!(loaded.client_cert_pem, state.client_cert_pem);
        assert_eq!(loaded.ca_cert_pem, state.ca_cert_pem);
        assert_eq!(
            loaded.remediation_public_keys,
            state.remediation_public_keys
        );
    }
}
