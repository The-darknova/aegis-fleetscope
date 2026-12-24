use std::sync::Arc;

use aegis_database::repos::remediations::{
    approve_remediation_request, create_remediation_request, list_remediations,
    reject_remediation_request, RemediationExecutionRow, RemediationRequestRow,
    RemediationRequestWithExecutionsRow, RemediationsFilter, SignedApprovalMaterials,
};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{Duration, Utc};
use uuid::Uuid;

use crate::auth::extractors::RequireRole;
use crate::auth::rbac::{Admin, Auditor, Operator};
use crate::crypto::remediation_signer::CanonicalRemediationPayload;
use crate::error::BackendError;
use crate::http::dto::{
    ApproveRemediationRequest, CreateRemediationRequest, PaginatedRemediationsResponse,
    RejectRemediationRequest, RemediationExecutionResponse, RemediationRequestResponse,
    RemediationsQuery,
};
use crate::http::routes::auth::validate_dto;
use crate::http::AppState;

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
    let approved = approve_remediation_request(
        &state.pool,
        auth.tenant(),
        id,
        ttl_minutes,
        move |org_id, agent_id, req_id, kind, target_ref, dry_run, nonce, expires_at| {
            let canonical = CanonicalRemediationPayload::from_typed(
                org_id, agent_id, req_id, kind, target_ref, dry_run, nonce, expires_at,
            );
            let signed = signer.sign(&canonical);
            SignedApprovalMaterials {
                payload_digest: signed.payload_digest.to_vec(),
                signature: signed.signature,
                signing_key_id: signed.signing_key_id,
                canonical_payload: signed.canonical_payload,
            }
        },
    )
    .await?
    .ok_or_else(|| BackendError::NotFound(format!("remediation request {id} not found")))?;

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

    Ok(Json(rejected.into()))
}
