use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::BackendError;

/// Hashes a plaintext password using Argon2id inside `tokio::task::spawn_blocking`.
pub async fn hash_password(password: String) -> Result<String, BackendError> {
    if password.len() < 8 {
        return Err(BackendError::BadRequest(
            "password must be at least 8 characters".to_string(),
        ));
    }

    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default());
        argon2
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| BackendError::Crypto(format!("Argon2id hashing failed: {e}")))
    })
    .await
    .map_err(|e| BackendError::Internal(format!("password hashing task panicked: {e}")))?
}

/// Verifies a plaintext password against a PHC Argon2id hash inside `tokio::task::spawn_blocking`.
pub async fn verify_password(password: String, phc_hash: String) -> Result<bool, BackendError> {
    tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&phc_hash)
            .map_err(|e| BackendError::Crypto(format!("invalid PHC password hash: {e}")))?;
        let argon2 = Argon2::default();
        Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
    })
    .await
    .map_err(|e| BackendError::Internal(format!("password verify task panicked: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_and_verifies_argon2id_passwords() {
        let hash = hash_password("correct-horse-battery-staple".to_string())
            .await
            .expect("hash password");
        assert!(hash.starts_with("$argon2id$"));

        assert!(
            verify_password("correct-horse-battery-staple".to_string(), hash.clone())
                .await
                .unwrap()
        );
        assert!(!verify_password("wrong-password".to_string(), hash)
            .await
            .unwrap());

        assert!(hash_password("short".to_string()).await.is_err());
    }
}
