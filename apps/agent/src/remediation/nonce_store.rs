use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::Mutex;

use crate::storage::{atomic_write_0600, StorageError};

const MAX_ACTIVE_NONCES: usize = 10_000;

#[derive(Debug, Error)]
pub enum NonceStoreError {
    #[error("replayed remediation nonce: {0}")]
    Replayed(String),

    #[error("nonce store capacity exceeded")]
    CapacityExceeded,

    #[error("nonce store storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("nonce store JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("nonce store I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("nonce store task failed: {0}")]
    Join(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct NonceFile {
    entries: HashMap<String, DateTime<Utc>>,
}

#[derive(Debug)]
struct NonceStoreInner {
    path: PathBuf,
    entries: HashMap<String, DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct NonceStore {
    inner: Arc<Mutex<NonceStoreInner>>,
}

impl NonceStore {
    pub async fn load(path: impl Into<PathBuf>) -> Result<Self, NonceStoreError> {
        let path = path.into();
        let path_clone = path.clone();
        let entries = tokio::task::spawn_blocking(move || load_entries_sync(&path_clone))
            .await
            .map_err(|e| NonceStoreError::Join(e.to_string()))??;

        Ok(Self {
            inner: Arc::new(Mutex::new(NonceStoreInner { path, entries })),
        })
    }

    pub async fn check_and_insert(
        &self,
        nonce: &str,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Result<(), NonceStoreError> {
        let mut guard = self.inner.clone().lock_owned().await;
        let nonce_owned = nonce.to_string();

        tokio::task::spawn_blocking(move || {
            if guard.entries.contains_key(&nonce_owned) {
                return Err(NonceStoreError::Replayed(nonce_owned));
            }

            // Prune entries whose command window has already expired so state stays bounded.
            guard.entries.retain(|_, exp| *exp > now);

            if guard.entries.len() >= MAX_ACTIVE_NONCES {
                return Err(NonceStoreError::CapacityExceeded);
            }

            let mut next_entries = guard.entries.clone();
            next_entries.insert(nonce_owned, expires_at);

            let serialized = serde_json::to_vec_pretty(&NonceFile {
                entries: next_entries.clone(),
            })?;

            if let Some(parent) = guard.path.parent() {
                if !parent.exists() {
                    fs::create_dir_all(parent).map_err(|source| NonceStoreError::Io {
                        path: parent.to_path_buf(),
                        source,
                    })?;
                }
            }

            atomic_write_0600(&guard.path, &serialized)?;
            guard.entries = next_entries;
            Ok(())
        })
        .await
        .map_err(|e| NonceStoreError::Join(e.to_string()))?
    }
}

fn load_entries_sync(path: &Path) -> Result<HashMap<String, DateTime<Utc>>, NonceStoreError> {
    if !path.exists() {
        return Ok(HashMap::new());
    }
    let bytes = fs::read(path).map_err(|source| NonceStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if bytes.is_empty() {
        return Ok(HashMap::new());
    }
    let parsed: NonceFile = serde_json::from_slice(&bytes)?;
    Ok(parsed.entries)
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use uuid::Uuid;

    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn persists_nonces_with_0600_perms_and_rejects_replay_across_reload() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("nonces.json");
        let now = Utc::now();
        let exp = now + Duration::minutes(15);
        let nonce = Uuid::new_v4().hyphenated().to_string();

        let store = NonceStore::load(&path).await.unwrap();
        store
            .check_and_insert(&nonce, exp, now)
            .await
            .expect("first insert succeeds");

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Immediate replay rejected
        let err = store.check_and_insert(&nonce, exp, now).await.unwrap_err();
        assert!(matches!(err, NonceStoreError::Replayed(_)));

        // Reload from disk and verify replay is still rejected
        let reloaded = NonceStore::load(&path).await.unwrap();
        let reload_err = reloaded
            .check_and_insert(&nonce, exp, now)
            .await
            .unwrap_err();
        assert!(matches!(reload_err, NonceStoreError::Replayed(_)));
    }
}
