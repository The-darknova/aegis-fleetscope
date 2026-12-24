use aegis_database::OrgRole;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::BackendError;

pub const ACCESS_TOKEN_TTL_SECS: i64 = 15 * 60;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessClaims {
    pub sub: Uuid,
    pub org_id: Uuid,
    pub role: OrgRole,
    pub host_groups: Vec<Uuid>,
    pub exp: i64,
    pub iat: i64,
    pub jti: Uuid,
}

#[derive(Clone)]
pub struct JwtManager {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl JwtManager {
    pub fn from_ed_pem(
        private_pkcs8_pem: &[u8],
        public_spki_pem: &[u8],
    ) -> Result<Self, BackendError> {
        let encoding_key = EncodingKey::from_ed_pem(private_pkcs8_pem)
            .map_err(|e| BackendError::Crypto(format!("invalid Ed25519 JWT private key: {e}")))?;
        let decoding_key = DecodingKey::from_ed_pem(public_spki_pem)
            .map_err(|e| BackendError::Crypto(format!("invalid Ed25519 JWT public key: {e}")))?;
        Ok(Self {
            encoding_key,
            decoding_key,
        })
    }

    pub fn issue_access_token(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        role: OrgRole,
        host_groups: Vec<Uuid>,
    ) -> Result<(String, AccessClaims), BackendError> {
        self.issue_access_token_with_ttl(
            user_id,
            org_id,
            role,
            host_groups,
            Duration::seconds(ACCESS_TOKEN_TTL_SECS),
        )
    }

    pub fn issue_access_token_with_ttl(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        role: OrgRole,
        host_groups: Vec<Uuid>,
        ttl: Duration,
    ) -> Result<(String, AccessClaims), BackendError> {
        let now = Utc::now();
        let exp = now + ttl;
        let claims = AccessClaims {
            sub: user_id,
            org_id,
            role,
            host_groups,
            exp: exp.timestamp(),
            iat: now.timestamp(),
            jti: Uuid::new_v4(),
        };

        let header = Header::new(Algorithm::EdDSA);
        let token = encode(&header, &claims, &self.encoding_key)
            .map_err(|e| BackendError::Crypto(format!("failed to sign EdDSA JWT: {e}")))?;
        Ok((token, claims))
    }

    pub fn verify_access_token(&self, token: &str) -> Result<AccessClaims, BackendError> {
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.validate_exp = true;
        validation.leeway = 5;

        let data = decode::<AccessClaims>(token, &self.decoding_key, &validation)
            .map_err(|e| BackendError::Unauthorized(format!("invalid or expired JWT: {e}")))?;
        Ok(data.claims)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    use super::*;

    fn test_jwt_manager() -> JwtManager {
        let sk = SigningKey::generate(&mut OsRng);
        let priv_pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap();
        let pub_pem = sk
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        JwtManager::from_ed_pem(priv_pem.as_bytes(), pub_pem.as_bytes()).unwrap()
    }

    #[test]
    fn signs_and_verifies_eddsa_15m_jwt_and_rejects_expired_or_tampered() {
        let jwt = test_jwt_manager();
        let user_id = Uuid::new_v4();
        let org_id = Uuid::new_v4();
        let hg = Uuid::new_v4();

        let (token, claims) = jwt
            .issue_access_token(user_id, org_id, OrgRole::Admin, vec![hg])
            .expect("issue JWT");
        assert_eq!(claims.exp - claims.iat, ACCESS_TOKEN_TTL_SECS);

        let decoded = jwt.verify_access_token(&token).expect("verify valid JWT");
        assert_eq!(decoded, claims);

        // Tampered token rejected
        let tampered = format!("{token}x");
        assert!(matches!(
            jwt.verify_access_token(&tampered),
            Err(BackendError::Unauthorized(_))
        ));

        // Expired token rejected
        let (expired_tok, _) = jwt
            .issue_access_token_with_ttl(
                user_id,
                org_id,
                OrgRole::Auditor,
                vec![],
                Duration::seconds(-30),
            )
            .unwrap();
        assert!(matches!(
            jwt.verify_access_token(&expired_tok),
            Err(BackendError::Unauthorized(_))
        ));
    }
}
