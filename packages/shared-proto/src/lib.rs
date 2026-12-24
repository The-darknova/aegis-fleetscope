//! Shared Protobuf contracts and SPIFFE URI helpers for Aegis FleetScope.

use std::fmt;
use std::str::FromStr;

use thiserror::Error;
use uuid::Uuid;

pub mod aegis {
    pub mod v1 {
        tonic::include_proto!("aegis.v1");
    }
}

pub const SPIFFE_TRUST_DOMAIN: &str = "aegis.local";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SpiffeError {
    #[error("SPIFFE URI must start with spiffe://{SPIFFE_TRUST_DOMAIN}/")]
    InvalidPrefix,

    #[error("SPIFFE URI must match spiffe://{SPIFFE_TRUST_DOMAIN}/org/<uuid>/agent/<uuid>")]
    InvalidFormat,

    #[error("invalid UUID in SPIFFE URI: {0}")]
    InvalidUuid(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpiffeIdentity {
    pub org_id: Uuid,
    pub agent_id: Uuid,
}

impl SpiffeIdentity {
    pub const fn new(org_id: Uuid, agent_id: Uuid) -> Self {
        Self { org_id, agent_id }
    }

    pub fn to_uri(&self) -> String {
        build_spiffe_uri(self.org_id, self.agent_id)
    }

    pub fn parse(uri: &str) -> Result<Self, SpiffeError> {
        parse_spiffe_uri(uri)
    }
}

impl fmt::Display for SpiffeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "spiffe://{}/org/{}/agent/{}",
            SPIFFE_TRUST_DOMAIN, self.org_id, self.agent_id
        )
    }
}

impl FromStr for SpiffeIdentity {
    type Err = SpiffeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_spiffe_uri(s)
    }
}

/// Builds a canonical SPIFFE URI for an enrolled Aegis agent.
pub fn build_spiffe_uri(org_id: Uuid, agent_id: Uuid) -> String {
    format!("spiffe://{SPIFFE_TRUST_DOMAIN}/org/{org_id}/agent/{agent_id}")
}

/// Parses and strictly validates an Aegis agent SPIFFE URI.
pub fn parse_spiffe_uri(uri: &str) -> Result<SpiffeIdentity, SpiffeError> {
    let prefix = format!("spiffe://{SPIFFE_TRUST_DOMAIN}/");
    let rest = uri
        .strip_prefix(&prefix)
        .ok_or(SpiffeError::InvalidPrefix)?;

    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 4 || parts[0] != "org" || parts[2] != "agent" {
        return Err(SpiffeError::InvalidFormat);
    }

    let org_id =
        Uuid::parse_str(parts[1]).map_err(|_| SpiffeError::InvalidUuid(parts[1].to_string()))?;
    let agent_id =
        Uuid::parse_str(parts[3]).map_err(|_| SpiffeError::InvalidUuid(parts[3].to_string()))?;

    Ok(SpiffeIdentity { org_id, agent_id })
}

#[cfg(test)]
mod tests {
    use prost::Message;

    use super::*;
    use crate::aegis::v1::{
        agent_message, server_message, AgentMessage, EnrollRequest, Heartbeat, HostMetadata,
        ScanCommand, ServerMessage,
    };

    #[test]
    fn spiffe_uri_roundtrip_and_validation() {
        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let uri = build_spiffe_uri(org_id, agent_id);
        let parsed = parse_spiffe_uri(&uri).expect("valid SPIFFE URI");

        assert_eq!(parsed, SpiffeIdentity::new(org_id, agent_id));
        assert_eq!(parsed.to_string(), uri);
        assert_eq!(SpiffeIdentity::from_str(&uri).unwrap(), parsed);
    }

    #[test]
    fn spiffe_uri_rejects_invalid_inputs() {
        let valid_uuid = "00000000-0000-0000-0000-000000000001";

        assert_eq!(
            parse_spiffe_uri("https://aegis.local/org/a/agent/b"),
            Err(SpiffeError::InvalidPrefix)
        );
        assert_eq!(
            parse_spiffe_uri(&format!(
                "spiffe://other.domain/org/{valid_uuid}/agent/{valid_uuid}"
            )),
            Err(SpiffeError::InvalidPrefix)
        );
        assert_eq!(
            parse_spiffe_uri(&format!(
                "spiffe://aegis.local/org/{valid_uuid}/agent/{valid_uuid}/extra"
            )),
            Err(SpiffeError::InvalidFormat)
        );
        assert_eq!(
            parse_spiffe_uri(&format!(
                "spiffe://aegis.local/tenant/{valid_uuid}/agent/{valid_uuid}"
            )),
            Err(SpiffeError::InvalidFormat)
        );
        assert!(matches!(
            parse_spiffe_uri(&format!(
                "spiffe://aegis.local/org/not-a-uuid/agent/{valid_uuid}"
            )),
            Err(SpiffeError::InvalidUuid(_))
        ));
        assert!(matches!(
            parse_spiffe_uri(&format!("spiffe://aegis.local/org/{valid_uuid}/agent/bad")),
            Err(SpiffeError::InvalidUuid(_))
        ));
    }

    #[test]
    fn proto_messages_serialize_roundtrip() {
        let enroll = EnrollRequest {
            enrollment_token: "join-secret".to_string(),
            csr_pem: b"-----BEGIN CERTIFICATE REQUEST-----\n".to_vec(),
            host: Some(HostMetadata {
                hostname: "node-01".to_string(),
                kind: "linux_host".to_string(),
                os_name: "Arch Linux".to_string(),
                os_version: "rolling".to_string(),
                kernel_version: "6.12.0".to_string(),
                arch: "x86_64".to_string(),
                agent_version: "0.1.0".to_string(),
                capabilities: vec!["oscap".to_string(), "trivy".to_string()],
            }),
        };
        let encoded = enroll.encode_to_vec();
        let decoded = EnrollRequest::decode(encoded.as_slice()).expect("decode EnrollRequest");
        assert_eq!(decoded, enroll);

        let agent_msg = AgentMessage {
            payload: Some(agent_message::Payload::Heartbeat(Heartbeat {
                agent_id: "00000000-0000-0000-0000-000000000002".to_string(),
                uptime_secs: 120,
                ram_bytes: 1_073_741_824,
                cpu_pct: 12.5,
                active_jobs: 1,
            })),
        };
        let agent_bytes = agent_msg.encode_to_vec();
        assert_eq!(
            AgentMessage::decode(agent_bytes.as_slice()).unwrap(),
            agent_msg
        );

        let server_msg = ServerMessage {
            payload: Some(server_message::Payload::Scan(ScanCommand {
                scan_job_id: "job-1".to_string(),
                policy_id: "pol-1".to_string(),
                engine: "openscap".to_string(),
                target_type: "host".to_string(),
                profile_id: "xccdf_org.ssgproject.content_profile_cis".to_string(),
                content_ref: "/usr/share/xml/scap/ssg/content/ssg-fedora-ds.xml".to_string(),
                content_sha256: "abc123".to_string(),
            })),
        };
        let server_bytes = server_msg.encode_to_vec();
        assert_eq!(
            ServerMessage::decode(server_bytes.as_slice()).unwrap(),
            server_msg
        );
    }
}
