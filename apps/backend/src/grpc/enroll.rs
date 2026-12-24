use aegis_database::repos::fleet::{
    consume_enrollment_token, register_enrolled_agent, NewEnrolledAgent,
};
use aegis_database::TenantContext;
use aegis_proto::aegis::v1::{EnrollRequest, EnrollResponse};
use chrono::{Duration, SecondsFormat};
use sha2::{Digest, Sha256};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::grpc::AgentGrpcService;
use crate::pki::internal_ca::verify_csr_and_extract_spki;
use crate::pki::CertificateRequest;

const ALLOWED_HOST_KINDS: [&str; 3] = ["linux_host", "container_host", "k8s_node"];

pub async fn handle_enroll(
    svc: &AgentGrpcService,
    request: Request<EnrollRequest>,
) -> Result<Response<EnrollResponse>, Status> {
    let req = request.into_inner();

    if req.enrollment_token.trim().is_empty() {
        return Err(Status::invalid_argument("enrollment_token is required"));
    }
    if req.csr_pem.is_empty() {
        return Err(Status::invalid_argument("csr_pem is required"));
    }

    let host = req
        .host
        .ok_or_else(|| Status::invalid_argument("host metadata is required"))?;
    if host.hostname.trim().is_empty() {
        return Err(Status::invalid_argument("host.hostname is required"));
    }
    if !ALLOWED_HOST_KINDS.contains(&host.kind.as_str()) {
        return Err(Status::invalid_argument(format!(
            "unsupported host.kind '{}'",
            host.kind
        )));
    }

    // Verify CSR proof-of-possession BEFORE consuming the single-use token.
    let csr_for_pop = req.csr_pem.clone();
    tokio::task::spawn_blocking(move || verify_csr_and_extract_spki(&csr_for_pop))
        .await
        .map_err(|e| Status::internal(format!("CSR validation task failed: {e}")))?
        .map_err(Status::from)?;

    let token_hash: [u8; 32] = Sha256::digest(req.enrollment_token.as_bytes()).into();
    let consumed = consume_enrollment_token(&svc.pool, &token_hash)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "enrollment token lookup failed");
            Status::internal("enrollment lookup failed")
        })?
        .ok_or_else(|| {
            Status::unauthenticated("invalid, expired, or exhausted enrollment token")
        })?;

    let agent_id = Uuid::new_v4();
    let ttl = Duration::days(i64::from(svc.agent_cert_ttl_days));
    let issued = svc
        .issuer
        .issue_agent_cert(CertificateRequest {
            org_id: consumed.org_id,
            agent_id,
            csr_pem: req.csr_pem,
            ttl,
        })
        .await
        .map_err(Status::from)?;

    let ctx = TenantContext::for_agent(consumed.org_id, agent_id);
    let new_agent = NewEnrolledAgent {
        agent_id,
        org_id: consumed.org_id,
        host_group_id: consumed.host_group_id,
        hostname: &host.hostname,
        kind: &host.kind,
        os_name: &host.os_name,
        os_version: &host.os_version,
        kernel_version: &host.kernel_version,
        arch: &host.arch,
        agent_version: &host.agent_version,
        capabilities: &host.capabilities,
        cert_serial_hex: &issued.serial_hex,
        cert_fingerprint_sha256: &issued.fingerprint_sha256,
        issuer_kind: svc.issuer.issuer_kind(),
        not_before: issued.not_before,
        not_after: issued.not_after,
        token_id: consumed.token_id,
    };

    register_enrolled_agent(&svc.pool, &ctx, &new_agent)
        .await
        .map_err(|e| {
            tracing::error!(
                org_id = %consumed.org_id,
                agent_id = %agent_id,
                error = %e,
                "failed to persist enrolled agent"
            );
            Status::internal("failed to persist enrolled agent")
        })?;

    Ok(Response::new(EnrollResponse {
        agent_id: agent_id.to_string(),
        org_id: consumed.org_id.to_string(),
        client_cert_pem: issued.cert_pem,
        ca_cert_pem: issued.ca_cert_pem,
        remediation_public_keys: svc.remediation_signer.public_keys_proto(),
        not_after_rfc3339: issued.not_after.to_rfc3339_opts(SecondsFormat::Secs, true),
    }))
}
