use std::sync::Arc;

use aegis_database::repos::remediations::{
    approve_remediation_request, create_remediation_request, list_remediations,
    mark_remediation_dispatched, reject_remediation_request, RemediationExecutionRow,
    RemediationRequestRow, RemediationRequestWithExecutionsRow, RemediationsFilter,
    SignedApprovalMaterials,
};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use uuid::Uuid;

use crate::auth::extractors::RequireRole;
use crate::auth::rbac::{Admin, Auditor, Operator};
use crate::crypto::remediation_signer::{CanonicalRemediationPayload, RemediationSigner};
use crate::error::BackendError;
use crate::http::dto::{
    ApproveRemediationRequest, CreateRemediationRequest, PaginatedRemediationsResponse,
    RejectRemediationRequest, RemediationExecutionResponse, RemediationRequestResponse,
    RemediationsQuery,
};
use crate::http::routes::auth::validate_dto;
use crate::http::AppState;
use crate::nats::{ControlCommand, ControlCommandEnvelope, RemediationEventPayload};

#[allow(clippy::too_many_arguments)]
pub fn sign_remediation_approval(
    signer: &RemediationSigner,
    org_id: Uuid,
    agent_id: Uuid,
    request_id: Uuid,
    kind: &str,
    target_ref: &str,
    dry_run: bool,
    nonce: Uuid,
    expires_at: DateTime<Utc>,
) -> SignedApprovalMaterials {
    let canonical = CanonicalRemediationPayload::from_typed(
        org_id, agent_id, request_id, kind, target_ref, dry_run, nonce, expires_at,
    );
    let signed = signer.sign(&canonical);
    SignedApprovalMaterials {
        payload_digest: signed.payload_digest.to_vec(),
        signature: signed.signature,
        signing_key_id: signed.signing_key_id,
        canonical_payload: signed.canonical_payload,
    }
}

impl From<RemediationExecutionRow> for RemediationExecutionResponse {
    fn from(e: RemediationExecutionRow) -> Self {
        Self {
            id: e.id,
            org_id: e.org_id,
            remediation_request_id: e.remediation_request_id,
            agent_id: e.agent_id,
            dry_run: e.dry_run,
            exit_code: e.exit_code,
            changed: e.changed,
            output_summary: e.output_summary,
            output_sha256: e.output_sha256,
            started_at: e.started_at,
            completed_at: e.completed_at,
        }
    }
}

impl From<RemediationRequestRow> for RemediationRequestResponse {
    fn from(r: RemediationRequestRow) -> Self {
        Self {
            id: r.id,
            org_id: r.org_id,
            agent_id: r.agent_id,
            host_group_id: r.host_group_id,
            kind: r.kind,
            target_ref: r.target_ref,
            dry_run: r.dry_run,
            status: r.status,
            requested_by: r.requested_by,
            approved_by: r.approved_by,
            approved_at: r.approved_at,
            rejection_reason: r.rejection_reason,
            signing_key_id: r.signing_key_id,
            nonce: r.nonce,
            expires_at: r.expires_at,
            created_at: r.created_at,
            executions: Vec::new(),
        }
    }
}

impl From<RemediationRequestWithExecutionsRow> for RemediationRequestResponse {
    fn from(item: RemediationRequestWithExecutionsRow) -> Self {
        let mut resp: Self = item.request.into();
        resp.executions = item.executions.into_iter().map(Into::into).collect();
        resp
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/remediations",
    security(("bearer_auth" = [])),
    params(RemediationsQuery),
    responses(
        (status = 200, description = "Paginated remediation requests and executions", body = PaginatedRemediationsResponse),
        (status = 422, description = "Validation error")
    )
)]
pub async fn get_remediations(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
    Query(query): Query<RemediationsQuery>,
) -> Result<Json<PaginatedRemediationsResponse>, BackendError> {
    validate_dto(&query)?;
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);

    let (items, total) = list_remediations(
        &state.pool,
        auth.tenant(),
        &RemediationsFilter {
            status: query.status.as_deref(),
            agent_id: query.agent_id,
            limit,
            offset,
        },
    )
    .await?;

    Ok(Json(PaginatedRemediationsResponse {
        items: items.into_iter().map(Into::into).collect(),
        total,
        limit,
        offset,
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/remediations",
    security(("bearer_auth" = [])),
    request_body = CreateRemediationRequest,
    responses(
        (status = 201, description = "Remediation request created", body = RemediationRequestResponse),
        (status = 403, description = "Operator role and host group scope required"),
        (status = 404, description = "Agent not found"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_remediation(
    auth: RequireRole<Operator>,
    State(state): State<AppState>,
    Json(body): Json<CreateRemediationRequest>,
) -> Result<(StatusCode, Json<RemediationRequestResponse>), BackendError> {
    validate_dto(&body)?;

    let request_id = Uuid::new_v4();
    let nonce = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::minutes(15);
    let payload_digest = CanonicalRemediationPayload::from_typed(
        auth.tenant().org_id,
        body.agent_id,
        request_id,
        &body.kind,
        &body.target_ref,
        body.dry_run,
        nonce,
        expires_at,
    )
    .sha256_digest();

    let created = create_remediation_request(
        &state.pool,
        auth.tenant(),
        request_id,
        body.agent_id,
        &body.kind,
        &body.target_ref,
        body.dry_run,
        nonce,
        expires_at,
        &payload_digest,
    )
    .await?;

    if let Some(publisher) = &state.nats_publisher {
        let _ = publisher
            .publish_remediation_event(
                created.org_id,
                &RemediationEventPayload {
                    event_id: Uuid::new_v4(),
                    event_type: "remediation.updated".to_string(),
                    org_id: created.org_id,
                    agent_id: created.agent_id,
                    host_group_id: created.host_group_id,
                    resource_id: created.id,
                    status: created.status.clone(),
                    occurred_at: Utc::now(),
                },
            )
            .await;
    }

    Ok((StatusCode::CREATED, Json(created.into())))
}

#[utoipa::path(
    post,
    path = "/api/v1/remediations/{id}/approve",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Remediation request ID")),
    request_body(content = Option<ApproveRemediationRequest>, content_type = "application/json"),
    responses(
        (status = 200, description = "Remediation request approved and signed", body = RemediationRequestResponse),
        (status = 403, description = "Admin role, host group scope, or two-person review policy failed"),
        (status = 404, description = "Remediation request not found"),
        (status = 409, description = "Remediation request is not pending approval"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_approve_remediation(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    body: Option<Json<ApproveRemediationRequest>>,
) -> Result<Json<RemediationRequestResponse>, BackendError> {
    if let Some(Json(ref payload)) = body {
        validate_dto(payload)?;
    }
    let ttl_minutes = body.and_then(|Json(b)| b.ttl_minutes).unwrap_or(15);

    let signer = Arc::clone(&state.remediation_signer);
    let mut approved = approve_remediation_request(
        &state.pool,
        auth.tenant(),
        id,
        ttl_minutes,
        move |org_id, agent_id, req_id, kind, target_ref, dry_run, nonce, expires_at| {
            sign_remediation_approval(
                &signer, org_id, agent_id, req_id, kind, target_ref, dry_run, nonce, expires_at,
            )
        },
    )
    .await?
    .ok_or_else(|| BackendError::NotFound(format!("remediation request {id} not found")))?;

    if let Some(dispatcher) = &state.control_dispatcher {
        let env = ControlCommandEnvelope {
            org_id: approved.request.org_id,
            agent_id: approved.request.agent_id,
            command: ControlCommand::Remediation {
                remediation_request_id: approved.request.id,
                remediation_kind: approved.request.kind.clone(),
                target_ref: approved.request.target_ref.clone(),
                dry_run: approved.request.dry_run,
                nonce: approved.request.nonce,
                expires_at_rfc3339: approved
                    .request
                    .expires_at
                    .to_rfc3339_opts(SecondsFormat::Millis, true),
                signing_key_id: approved.signing_key_id.clone(),
                canonical_payload: approved.canonical_payload.clone(),
                ed25519_signature: approved.signature.clone(),
            },
        };
        match dispatcher.dispatch(&env).await {
            Ok(()) => {
                mark_remediation_dispatched(&state.pool, auth.tenant(), approved.request.id)
                    .await?;
                approved.request.status = "dispatched".to_string();
            }
            Err(err) => {
                tracing::warn!(
                    org_id = %approved.request.org_id,
                    agent_id = %approved.request.agent_id,
                    remediation_request_id = %approved.request.id,
                    error = %err,
                    "failed immediate NATS dispatch after remediation approval; leaving status='approved' for outbox sweeper"
                );
            }
        }
    }

    if let Some(publisher) = &state.nats_publisher {
        let _ = publisher
            .publish_remediation_event(
                approved.request.org_id,
                &RemediationEventPayload {
                    event_id: Uuid::new_v4(),
                    event_type: "remediation.updated".to_string(),
                    org_id: approved.request.org_id,
                    agent_id: approved.request.agent_id,
                    host_group_id: approved.request.host_group_id,
                    resource_id: approved.request.id,
                    status: approved.request.status.clone(),
                    occurred_at: Utc::now(),
                },
            )
            .await;
    }

    Ok(Json(approved.request.into()))
}

#[utoipa::path(
    post,
    path = "/api/v1/remediations/{id}/reject",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Remediation request ID")),
    request_body = RejectRemediationRequest,
    responses(
        (status = 200, description = "Remediation request rejected", body = RemediationRequestResponse),
        (status = 403, description = "Admin role and host group scope required"),
        (status = 404, description = "Remediation request not found"),
        (status = 409, description = "Remediation request is not pending approval"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_reject_remediation(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<RejectRemediationRequest>,
) -> Result<Json<RemediationRequestResponse>, BackendError> {
    validate_dto(&body)?;

    let rejected = reject_remediation_request(&state.pool, auth.tenant(), id, &body.reason)
        .await?
        .ok_or_else(|| BackendError::NotFound(format!("remediation request {id} not found")))?;

    if let Some(publisher) = &state.nats_publisher {
        let _ = publisher
            .publish_remediation_event(
                rejected.org_id,
                &RemediationEventPayload {
                    event_id: Uuid::new_v4(),
                    event_type: "remediation.updated".to_string(),
                    org_id: rejected.org_id,
                    agent_id: rejected.agent_id,
                    host_group_id: rejected.host_group_id,
                    resource_id: rejected.id,
                    status: rejected.status.clone(),
                    occurred_at: Utc::now(),
                },
            )
            .await;
    }

    Ok(Json(rejected.into()))
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use sha2::{Digest, Sha256};

    use super::*;

    #[test]
    fn sign_remediation_approval_produces_verifiable_signature_and_digest() {
        let sk = SigningKey::generate(&mut OsRng);
        let pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap();
        let signer = RemediationSigner::from_pkcs8_pem("kid-test-1", &pem).unwrap();

        let org_id = Uuid::new_v4();
        let agent_id = Uuid::new_v4();
        let req_id = Uuid::new_v4();
        let nonce = Uuid::new_v4();
        let expires_at = Utc::now() + Duration::minutes(15);

        let materials = sign_remediation_approval(
            &signer,
            org_id,
            agent_id,
            req_id,
            "builtin_fixer",
            "sysctl.net_ipv4_ip_forward_disable",
            true,
            nonce,
            expires_at,
        );

        assert_eq!(materials.signing_key_id, "kid-test-1");
        assert_eq!(materials.signature.len(), 64);
        assert_eq!(
            materials.payload_digest,
            Sha256::digest(&materials.canonical_payload).to_vec()
        );
        signer
            .verify(
                &materials.signing_key_id,
                &materials.canonical_payload,
                &materials.signature,
            )
            .expect("signature verifies against canonical payload");
    }
}
