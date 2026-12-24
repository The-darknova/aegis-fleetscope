use std::sync::Arc;

use aegis_proto::build_spiffe_uri;
use async_trait::async_trait;
use chrono::{Duration, Utc};
use rand::RngCore;
use rcgen::{
    Certificate, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, Ia5String,
    IsCa, KeyPair, KeyUsagePurpose, SanType, SerialNumber, SubjectPublicKeyInfo,
};
use sha2::{Digest, Sha256};
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer;

use crate::error::BackendError;
use crate::pki::{CertificateIssuer, CertificateRequest, IssuedCertificate};

#[derive(Clone)]
pub struct InternalCaIssuer {
    ca_cert_pem: Vec<u8>,
    ca_key_pem: Arc<String>,
}

impl InternalCaIssuer {
    pub fn from_pem(ca_cert_pem: Vec<u8>, ca_key_pem: String) -> Result<Self, BackendError> {
        let ca_cert_str = std::str::from_utf8(&ca_cert_pem)
            .map_err(|e| BackendError::Pki(format!("CA cert is not valid UTF-8 PEM: {e}")))?;

        // Validate CA cert and key pair eagerly at startup.
        let ca_key = KeyPair::from_pem(&ca_key_pem)
            .map_err(|e| BackendError::Pki(format!("invalid CA private key PEM: {e}")))?;
        let ca_params = CertificateParams::from_ca_cert_pem(ca_cert_str)
            .map_err(|e| BackendError::Pki(format!("invalid CA certificate PEM: {e}")))?;
        let _ca_cert: Certificate = ca_params
            .self_signed(&ca_key)
            .map_err(|e| BackendError::Pki(format!("failed to load CA certificate: {e}")))?;

        Ok(Self {
            ca_cert_pem,
            ca_key_pem: Arc::new(ca_key_pem),
        })
    }
}

#[async_trait]
impl CertificateIssuer for InternalCaIssuer {
    async fn issue_agent_cert(
        &self,
        req: CertificateRequest,
    ) -> Result<IssuedCertificate, BackendError> {
        let ca_cert_pem = self.ca_cert_pem.clone();
        let ca_key_pem = Arc::clone(&self.ca_key_pem);

        tokio::task::spawn_blocking(move || sign_csr_blocking(&ca_cert_pem, &ca_key_pem, req))
            .await
            .map_err(|e| BackendError::Internal(format!("CSR signing task failed: {e}")))?
    }

    fn ca_cert_pem(&self) -> &[u8] {
        &self.ca_cert_pem
    }

    fn issuer_kind(&self) -> &'static str {
        "internal_ca"
    }
}

/// Validates a PKCS#10 CSR proof-of-possession signature and extracts its SPKI DER bytes.
pub fn verify_csr_and_extract_spki(csr_pem: &[u8]) -> Result<Vec<u8>, BackendError> {
    let (_, pem) = parse_x509_pem(csr_pem)
        .map_err(|e| BackendError::Pki(format!("invalid CSR PEM encoding: {e}")))?;
    if pem.label != "CERTIFICATE REQUEST" {
        return Err(BackendError::Pki(format!(
            "expected CERTIFICATE REQUEST PEM block, got {}",
            pem.label
        )));
    }

    let (_, csr) = X509CertificationRequest::from_der(&pem.contents)
        .map_err(|e| BackendError::Pki(format!("invalid PKCS#10 CSR DER: {e}")))?;

    csr.verify_signature()
        .map_err(|e| BackendError::Pki(format!("CSR proof-of-possession failed: {e}")))?;

    Ok(csr.certification_request_info.subject_pki.raw.to_vec())
}

fn sign_csr_blocking(
    ca_cert_pem: &[u8],
    ca_key_pem: &str,
    req: CertificateRequest,
) -> Result<IssuedCertificate, BackendError> {
    // Verify CSR self-signature PoP first and extract ONLY its public key.
    // All CSR-requested Subject fields, SANs, and X.509 extensions are ignored and stripped.
    let spki_der = verify_csr_and_extract_spki(&req.csr_pem)?;
    let subject_pubkey = SubjectPublicKeyInfo::from_der(&spki_der)
        .map_err(|e| BackendError::Pki(format!("unsupported CSR public key: {e}")))?;

    let ca_cert_str = std::str::from_utf8(ca_cert_pem)
        .map_err(|e| BackendError::Pki(format!("CA cert is not valid UTF-8: {e}")))?;
    let ca_key = KeyPair::from_pem(ca_key_pem)
        .map_err(|e| BackendError::Pki(format!("failed to parse CA key: {e}")))?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_cert_str)
        .map_err(|e| BackendError::Pki(format!("failed to parse CA cert params: {e}")))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|e| BackendError::Pki(format!("failed to reconstruct CA cert: {e}")))?;

    let now = Utc::now();
    let not_before = now - Duration::seconds(60);
    let not_after = now + req.ttl;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::OrganizationName, "Aegis FleetScope");
    dn.push(DnType::CommonName, format!("agent-{}", req.agent_id));
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

    let spiffe_uri = build_spiffe_uri(req.org_id, req.agent_id);
    let ia5_uri = Ia5String::try_from(spiffe_uri.as_str())
        .map_err(|e| BackendError::Pki(format!("invalid SPIFFE URI IA5 string: {e}")))?;
    params.subject_alt_names = vec![SanType::URI(ia5_uri)];

    let mut serial_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut serial_bytes);
    // Clear top bit to guarantee positive ASN.1 INTEGER serial.
    serial_bytes[0] &= 0x7F;
    if serial_bytes.iter().all(|&b| b == 0) {
        serial_bytes[15] = 1;
    }
    params.serial_number = Some(SerialNumber::from_slice(&serial_bytes));
    params.not_before = time::OffsetDateTime::from_unix_timestamp(not_before.timestamp())
        .map_err(|e| BackendError::Pki(format!("invalid not_before timestamp: {e}")))?;
    params.not_after = time::OffsetDateTime::from_unix_timestamp(not_after.timestamp())
        .map_err(|e| BackendError::Pki(format!("invalid not_after timestamp: {e}")))?;

    let leaf_cert = params
        .signed_by(&subject_pubkey, &ca_cert, &ca_key)
        .map_err(|e| BackendError::Pki(format!("failed to sign leaf certificate: {e}")))?;

    let leaf_der = leaf_cert.der().to_vec();
    let leaf_pem = leaf_cert.pem().into_bytes();
    let fingerprint_sha256: [u8; 32] = Sha256::digest(&leaf_der).into();
    let serial_hex = hex::encode(serial_bytes);

    Ok(IssuedCertificate {
        cert_pem: leaf_pem,
        ca_cert_pem: ca_cert_pem.to_vec(),
        serial_hex,
        fingerprint_sha256,
        not_before,
        not_after,
    })
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
    use uuid::Uuid;
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::*;

    use super::*;
    use crate::pki::spiffe::parse_agent_client_cert_der;

    fn test_ca() -> (Vec<u8>, String) {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Aegis Test CA");
        let ca_key = KeyPair::generate().expect("generate CA key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
        (ca_cert.pem().into_bytes(), ca_key.serialize_pem())
    }

    #[tokio::test]
    async fn issues_leaf_cert_and_strips_spoofed_csr_sans() {
        let (ca_pem, ca_key_pem) = test_ca();
        let issuer = InternalCaIssuer::from_pem(ca_pem, ca_key_pem).expect("load CA");

        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let victim_org = Uuid::new_v4();

        // Agent creates a CSR attempting to spoof another org SPIFFE URI + DNS SAN + CN
        let mut csr_params = CertificateParams::new(vec!["evil.example.com".to_string()]).unwrap();
        csr_params
            .distinguished_name
            .push(DnType::CommonName, "evil-spoofed-cn");
        let spoofed_uri =
            Ia5String::try_from(build_spiffe_uri(victim_org, Uuid::new_v4())).unwrap();
        csr_params.subject_alt_names.push(SanType::URI(spoofed_uri));
        let agent_key = KeyPair::generate().expect("agent key");
        let csr = csr_params.serialize_request(&agent_key).expect("build CSR");

        let issued = issuer
            .issue_agent_cert(CertificateRequest {
                org_id,
                agent_id,
                csr_pem: csr.pem().unwrap().into_bytes(),
                ttl: Duration::days(7),
            })
            .await
            .expect("issue leaf cert");

        let (_, pem) = parse_x509_pem(&issued.cert_pem).expect("parse leaf PEM");
        let (_, x509) = X509Certificate::from_der(&pem.contents).expect("parse leaf DER");

        // Must NOT be a CA
        assert!(!x509.is_ca());

        // Must contain ONLY the server-assigned SPIFFE URI SAN, never evil.example.com or victim_org
        let san = x509.subject_alternative_name().unwrap().unwrap();
        assert_eq!(san.value.general_names.len(), 1);
        match &san.value.general_names[0] {
            GeneralName::URI(uri) => {
                assert_eq!(*uri, build_spiffe_uri(org_id, agent_id));
            }
            other => panic!("unexpected SAN type: {other:?}"),
        }

        // Strict SPIFFE parser succeeds and matches assigned org_id & agent_id
        let parsed = parse_agent_client_cert_der(&pem.contents).expect("parse SPIFFE client cert");
        assert_eq!(parsed.identity.org_id, org_id);
        assert_eq!(parsed.identity.agent_id, agent_id);
    }

    #[tokio::test]
    async fn rejects_tampered_csr_signature() {
        let (ca_pem, ca_key_pem) = test_ca();
        let issuer = InternalCaIssuer::from_pem(ca_pem, ca_key_pem).expect("load CA");

        let csr_params = CertificateParams::default();
        let agent_key = KeyPair::generate().expect("agent key");
        let csr = csr_params.serialize_request(&agent_key).expect("build CSR");
        let mut der = csr.der().to_vec();
        // Flip a byte inside the signature at the tail of the CSR
        let last = der.len() - 5;
        der[last] ^= 0xFF;

        let tampered_pem = encode_csr_pem(&der);
        let err = issuer
            .issue_agent_cert(CertificateRequest {
                org_id: Uuid::new_v4(),
                agent_id: Uuid::new_v4(),
                csr_pem: tampered_pem.into_bytes(),
                ttl: Duration::days(7),
            })
            .await
            .expect_err("tampered CSR must be rejected");

        assert!(matches!(err, BackendError::Pki(_)));
    }

    fn encode_csr_pem(der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in der.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            b64.push(TABLE[((n >> 18) & 63) as usize] as char);
            b64.push(TABLE[((n >> 12) & 63) as usize] as char);
            b64.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        format!("-----BEGIN CERTIFICATE REQUEST-----\n{b64}\n-----END CERTIFICATE REQUEST-----\n")
    }

    #[test]
    fn rejects_cert_with_multiple_or_invalid_spiffe_sans() {
        let (ca_pem, ca_key_pem) = test_ca();
        let ca_key = KeyPair::from_pem(&ca_key_pem).unwrap();
        let ca_params =
            CertificateParams::from_ca_cert_pem(std::str::from_utf8(&ca_pem).unwrap()).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params = CertificateParams::default();
        leaf_params.subject_alt_names = vec![SanType::URI(
            Ia5String::try_from("spiffe://aegis.local/org/bad/agent/bad").unwrap(),
        )];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let err =
            parse_agent_client_cert_der(leaf.der()).expect_err("invalid SPIFFE UUID rejected");
        assert!(matches!(err, BackendError::Unauthorized(_)));
    }
}
