use aegis_proto::{parse_spiffe_uri, SpiffeIdentity};
use chrono::{DateTime, TimeZone, Utc};
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

use crate::error::BackendError;

#[derive(Debug, Clone)]
pub struct ParsedClientCert {
    pub identity: SpiffeIdentity,
    pub serial_hex: String,
    pub fingerprint_sha256: [u8; 32],
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// Parses a DER-encoded X.509 leaf certificate and enforces strict Aegis SPIFFE SAN binding.
pub fn parse_agent_client_cert_der(cert_der: &[u8]) -> Result<ParsedClientCert, BackendError> {
    let (_, cert) = X509Certificate::from_der(cert_der).map_err(|e| {
        BackendError::Unauthorized(format!("invalid client X.509 certificate: {e}"))
    })?;

    if !cert.validity().is_valid() {
        return Err(BackendError::Unauthorized(
            "client certificate is expired or not yet valid".to_string(),
        ));
    }

    let san = cert
        .subject_alternative_name()
        .map_err(|e| BackendError::Unauthorized(format!("invalid SAN extension: {e}")))?
        .ok_or_else(|| {
            BackendError::Unauthorized("client certificate missing SAN extension".to_string())
        })?;

    let mut spiffe_identities = Vec::new();
    for name in &san.value.general_names {
        if let GeneralName::URI(uri) = name {
            if uri.starts_with("spiffe://") {
                let parsed = parse_spiffe_uri(uri).map_err(|e| {
                    BackendError::Unauthorized(format!("invalid SPIFFE SAN URI: {e}"))
                })?;
                spiffe_identities.push(parsed);
            }
        }
    }

    if spiffe_identities.len() != 1 {
        return Err(BackendError::Unauthorized(format!(
            "client certificate must contain exactly 1 SPIFFE SAN URI, found {}",
            spiffe_identities.len()
        )));
    }

    let not_before = Utc
        .timestamp_opt(cert.validity().not_before.timestamp(), 0)
        .single()
        .ok_or_else(|| BackendError::Unauthorized("invalid certificate notBefore".to_string()))?;
    let not_after = Utc
        .timestamp_opt(cert.validity().not_after.timestamp(), 0)
        .single()
        .ok_or_else(|| BackendError::Unauthorized("invalid certificate notAfter".to_string()))?;

    let digest: [u8; 32] = Sha256::digest(cert_der).into();
    let serial_hex = hex::encode(cert.raw_serial());

    Ok(ParsedClientCert {
        identity: spiffe_identities[0],
        serial_hex,
        fingerprint_sha256: digest,
        not_before,
        not_after,
    })
}
