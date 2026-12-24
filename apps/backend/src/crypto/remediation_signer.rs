use std::collections::HashMap;

use aegis_proto::aegis::v1::SigningPublicKey;
use chrono::{DateTime, SecondsFormat, Utc};
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::BackendError;

pub const REMEDIATION_PAYLOAD_VERSION: &[u8] = b"aegis.remediation.v1";

#[derive(Debug, Clone)]
pub struct CanonicalRemediationPayload {
    pub org_id: String,
    pub agent_id: String,
    pub request_id: String,
    pub kind: String,
    pub target_ref: String,
    pub dry_run: bool,
    pub nonce: String,
    pub expires_at_rfc3339: String,
}

impl CanonicalRemediationPayload {
    #[allow(clippy::too_many_arguments)]
    pub fn from_typed(
        org_id: Uuid,
        agent_id: Uuid,
        request_id: Uuid,
        kind: impl Into<String>,
        target_ref: impl Into<String>,
        dry_run: bool,
        nonce: Uuid,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            org_id: org_id.hyphenated().to_string(),
            agent_id: agent_id.hyphenated().to_string(),
            request_id: request_id.hyphenated().to_string(),
            kind: kind.into(),
            target_ref: target_ref.into(),
            dry_run,
            nonce: nonce.hyphenated().to_string(),
            expires_at_rfc3339: expires_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(REMEDIATION_PAYLOAD_VERSION);
        out.push(0);
        out.extend_from_slice(self.org_id.as_bytes());
        out.push(0);
        out.extend_from_slice(self.agent_id.as_bytes());
        out.push(0);
        out.extend_from_slice(self.request_id.as_bytes());
        out.push(0);
        out.extend_from_slice(self.kind.as_bytes());
        out.push(0);
        out.extend_from_slice(self.target_ref.as_bytes());
        out.push(0);
        out.push(u8::from(self.dry_run));
        out.push(0);
        out.extend_from_slice(self.nonce.as_bytes());
        out.push(0);
        out.extend_from_slice(self.expires_at_rfc3339.as_bytes());
        out
    }

    pub fn sha256_digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
}

#[derive(Debug, Clone)]
pub struct SignedRemediation {
    pub signing_key_id: String,
    pub canonical_payload: Vec<u8>,
    pub payload_digest: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Clone)]
pub struct RemediationSigner {
    active_kid: String,
    active_signing_key: SigningKey,
    trusted_keys: HashMap<String, VerifyingKey>,
}

impl RemediationSigner {
    pub fn from_pkcs8_pem(active_kid: impl Into<String>, pem: &str) -> Result<Self, BackendError> {
        let active_kid = active_kid.into();
        if active_kid.trim().is_empty() {
            return Err(BackendError::Crypto(
                "remediation signing key id (kid) cannot be empty".to_string(),
            ));
        }

        let signing_key = SigningKey::from_pkcs8_pem(pem).map_err(|e| {
            BackendError::Crypto(format!("invalid Ed25519 remediation signing key PEM: {e}"))
        })?;
        let verifying_key = signing_key.verifying_key();

        let mut trusted_keys = HashMap::new();
        trusted_keys.insert(active_kid.clone(), verifying_key);

        Ok(Self {
            active_kid,
            active_signing_key: signing_key,
            trusted_keys,
        })
    }

    pub fn add_trusted_public_key_pem(
        &mut self,
        kid: impl Into<String>,
        pem: &str,
    ) -> Result<(), BackendError> {
        let kid = kid.into();
        let vk = VerifyingKey::from_public_key_pem(pem).map_err(|e| {
            BackendError::Crypto(format!("invalid Ed25519 public key PEM for {kid}: {e}"))
        })?;
        self.trusted_keys.insert(kid, vk);
        Ok(())
    }

    pub fn add_trusted_public_key(&mut self, kid: impl Into<String>, key: VerifyingKey) {
        self.trusted_keys.insert(kid.into(), key);
    }

    pub fn active_kid(&self) -> &str {
        &self.active_kid
    }

    pub fn public_keys_proto(&self) -> Vec<SigningPublicKey> {
        let mut keys: Vec<SigningPublicKey> = self
            .trusted_keys
            .iter()
            .map(|(kid, vk)| SigningPublicKey {
                key_id: kid.clone(),
                ed25519_pubkey: vk.to_bytes().to_vec(),
            })
            .collect();
        keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        keys
    }

    pub fn sign(&self, payload: &CanonicalRemediationPayload) -> SignedRemediation {
        let canonical_payload = payload.encode();
        let payload_digest: [u8; 32] = Sha256::digest(&canonical_payload).into();
        let sig: Signature = self.active_signing_key.sign(&canonical_payload);

        SignedRemediation {
            signing_key_id: self.active_kid.clone(),
            canonical_payload,
            payload_digest,
            signature: sig.to_bytes().to_vec(),
        }
    }

    pub fn verify(
        &self,
        kid: &str,
        canonical_payload: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(), BackendError> {
        let vk = self
            .trusted_keys
            .get(kid)
            .ok_or_else(|| BackendError::Unauthorized(format!("unknown signing kid: {kid}")))?;

        let sig = Signature::from_slice(signature_bytes)
            .map_err(|e| BackendError::Unauthorized(format!("malformed Ed25519 signature: {e}")))?;

        vk.verify(canonical_payload, &sig).map_err(|_| {
            BackendError::Unauthorized("invalid Ed25519 remediation signature".to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use rand::rngs::OsRng;

    use super::*;

    fn test_pem_pair() -> (String, VerifyingKey) {
        let sk = SigningKey::generate(&mut OsRng);
        let vk = sk.verifying_key();
        let pem = sk
            .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
            .expect("encode pkcs8 pem")
            .to_string();
        (pem, vk)
    }

    #[test]
    fn signs_verifies_and_supports_kid_rotation() {
        let (pem_v1, _vk_v1) = test_pem_pair();
        let (pem_v2, _vk_v2) = test_pem_pair();

        let signer_v1 = RemediationSigner::from_pkcs8_pem("rem-v1", &pem_v1).unwrap();
        let mut signer_v2 = RemediationSigner::from_pkcs8_pem("rem-v2", &pem_v2).unwrap();
        signer_v2.add_trusted_public_key("rem-v1", signer_v1.trusted_keys["rem-v1"]);

        let payload = CanonicalRemediationPayload::from_typed(
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            "builtin_fixer",
            "sysctl.net_ipv4_ip_forward_disable",
            true,
            Uuid::new_v4(),
            Utc::now() + chrono::Duration::minutes(15),
        );

        let signed_v1 = signer_v1.sign(&payload);
        assert_eq!(signed_v1.signing_key_id, "rem-v1");
        assert_eq!(signed_v1.signature.len(), 64);

        // Rotated signer_v2 still verifies rem-v1 via kid lookup
        signer_v2
            .verify(
                &signed_v1.signing_key_id,
                &signed_v1.canonical_payload,
                &signed_v1.signature,
            )
            .expect("rotated verifier accepts rem-v1");

        // Unknown kid rejected
        let unknown_err = signer_v2
            .verify(
                "unknown-kid",
                &signed_v1.canonical_payload,
                &signed_v1.signature,
            )
            .unwrap_err();
        assert!(matches!(unknown_err, BackendError::Unauthorized(_)));

        // Tampered canonical payload rejected
        let mut tampered = signed_v1.canonical_payload.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let tamper_err = signer_v2
            .verify(&signed_v1.signing_key_id, &tampered, &signed_v1.signature)
            .unwrap_err();
        assert!(matches!(tamper_err, BackendError::Unauthorized(_)));

        // Proto export includes both v1 and v2 keys sorted by kid
        let protos = signer_v2.public_keys_proto();
        assert_eq!(protos.len(), 2);
        assert_eq!(protos[0].key_id, "rem-v1");
        assert_eq!(protos[1].key_id, "rem-v2");
    }

    #[test]
    fn canonical_payload_encoding_is_exact_and_deterministic() {
        let org_id = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let agent_id = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let req_id = Uuid::parse_str("33333333-3333-3333-3333-333333333333").unwrap();
        let nonce = Uuid::parse_str("44444444-4444-4444-4444-444444444444").unwrap();
        let expires_at = DateTime::parse_from_rfc3339("2026-12-24T08:15:30.123Z")
            .unwrap()
            .with_timezone(&Utc);

        let p_dry = CanonicalRemediationPayload::from_typed(
            org_id,
            agent_id,
            req_id,
            "oscap_rule",
            "xccdf_org.ssgproject.content_rule_accounts_tmout",
            true,
            nonce,
            expires_at,
        );
        let p_apply = CanonicalRemediationPayload::from_typed(
            org_id,
            agent_id,
            req_id,
            "oscap_rule",
            "xccdf_org.ssgproject.content_rule_accounts_tmout",
            false,
            nonce,
            expires_at,
        );

        let mut expected = Vec::new();
        expected.extend_from_slice(b"aegis.remediation.v1\0");
        expected.extend_from_slice(b"11111111-1111-1111-1111-111111111111\0");
        expected.extend_from_slice(b"22222222-2222-2222-2222-222222222222\0");
        expected.extend_from_slice(b"33333333-3333-3333-3333-333333333333\0");
        expected.extend_from_slice(b"oscap_rule\0");
        expected.extend_from_slice(b"xccdf_org.ssgproject.content_rule_accounts_tmout\0");
        expected.push(1);
        expected.push(0);
        expected.extend_from_slice(b"44444444-4444-4444-4444-444444444444\0");
        expected.extend_from_slice(b"2026-12-24T08:15:30.123Z");

        assert_eq!(p_dry.encode(), expected);
        assert_eq!(p_dry.encode(), p_dry.encode());
        assert_ne!(p_dry.encode(), p_apply.encode());
        assert_eq!(
            p_dry.sha256_digest(),
            <[u8; 32]>::from(Sha256::digest(&expected))
        );
    }
}
