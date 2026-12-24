use aegis_database::repos::fleet::{record_renewed_certificate, RenewedAgentCert};
use aegis_database::TenantContext;
use aegis_proto::aegis::v1::{RenewCertificateRequest, RenewCertificateResponse};
use chrono::{Duration, SecondsFormat};
use tonic::{Request, Response, Status};

use crate::grpc::{extract_verified_agent, AgentGrpcService};
use crate::pki::CertificateRequest;

pub async fn handle_renew(
    svc: &AgentGrpcService,
    request: Request<RenewCertificateRequest>,
) -> Result<Response<RenewCertificateResponse>, Status> {
    let peer = extract_verified_agent(&request)?;
    let req = request.into_inner();

    if req.csr_pem.is_empty() {
        return Err(Status::invalid_argument("csr_pem is required"));
    }

    let ttl = Duration::days(i64::from(svc.agent_cert_ttl_days));
    let issued = svc
        .issuer
        .issue_agent_cert(CertificateRequest {
            org_id: peer.org_id,
            agent_id: peer.agent_id,
            csr_pem: req.csr_pem,
            ttl,
        })
        .await
        .map_err(Status::from)?;

    let ctx = TenantContext::for_agent(peer.org_id, peer.agent_id);
    let cert_record = RenewedAgentCert {
        org_id: peer.org_id,
        agent_id: peer.agent_id,
        presenting_serial_hex: &peer.serial_hex,
        cert_serial_hex: &issued.serial_hex,
        cert_fingerprint_sha256: &issued.fingerprint_sha256,
        issuer_kind: svc.issuer.issuer_kind(),
        not_before: issued.not_before,
        not_after: issued.not_after,
    };

    record_renewed_certificate(&svc.pool, &ctx, &cert_record)
        .await
        .map_err(|e| match e {
            aegis_database::DatabaseError::Forbidden(msg) => Status::permission_denied(msg),
            other => {
                tracing::error!(
                    org_id = %peer.org_id,
                    agent_id = %peer.agent_id,
                    error = %other,
                    "failed to persist renewed agent certificate"
                );
                Status::internal("failed to record renewed certificate")
            }
        })?;

    Ok(Response::new(RenewCertificateResponse {
        client_cert_pem: issued.cert_pem,
        ca_cert_pem: issued.ca_cert_pem,
        remediation_public_keys: svc.remediation_signer.public_keys_proto(),
        not_after_rfc3339: issued.not_after.to_rfc3339_opts(SecondsFormat::Secs, true),
    }))
}
