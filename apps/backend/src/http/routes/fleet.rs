use aegis_database::repos::fleet::{
    create_enrollment_token, get_agent_detail, list_agents, list_enrollment_tokens,
    reassign_agent_host_group, revoke_agent, revoke_enrollment_token, AgentCertificateRow,
    AgentDetailRow, AgentSummaryRow, EnrollmentTokenRow,
};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::extractors::RequireRole;
use crate::auth::rbac::{Admin, Auditor, Operator};
use crate::error::BackendError;
use crate::http::dto::{
    AgentCertificateResponse, AgentDetailResponse, AgentSummaryResponse, AgentsQuery,
    CreateEnrollmentTokenRequest, CreatedEnrollmentTokenResponse, EnrollmentTokenListResponse,
    EnrollmentTokenResponse, PaginatedAgentsResponse, ReassignHostGroupRequest, RevokeAgentRequest,
};
use crate::http::routes::auth::validate_dto;
use crate::http::AppState;

impl From<EnrollmentTokenRow> for EnrollmentTokenResponse {
    fn from(t: EnrollmentTokenRow) -> Self {
        Self {
            id: t.id,
            org_id: t.org_id,
            host_group_id: t.host_group_id,
            label: t.label,
            max_uses: t.max_uses,
            used_count: t.used_count,
            expires_at: t.expires_at,
            revoked_at: t.revoked_at,
            created_by: t.created_by,
            created_at: t.created_at,
        }
    }
}

impl From<AgentSummaryRow> for AgentSummaryResponse {
    fn from(a: AgentSummaryRow) -> Self {
        Self {
            id: a.id,
            org_id: a.org_id,
            host_group_id: a.host_group_id,
            hostname: a.hostname,
            kind: a.kind,
            os_name: a.os_name,
            os_version: a.os_version,
            kernel_version: a.kernel_version,
            arch: a.arch,
            agent_version: a.agent_version,
            capabilities: a.capabilities,
            status: a.status,
            last_seen_at: a.last_seen_at,
            compliance_score: a.compliance_score,
            vuln_critical_count: a.vuln_critical_count,
            vuln_high_count: a.vuln_high_count,
            created_at: a.created_at,
            updated_at: a.updated_at,
        }
    }
}

impl From<AgentCertificateRow> for AgentCertificateResponse {
    fn from(c: AgentCertificateRow) -> Self {
        Self {
            id: c.id,
            serial_hex: c.serial_hex,
            issuer_kind: c.issuer_kind,
            not_before: c.not_before,
            not_after: c.not_after,
            revoked_at: c.revoked_at,
            revocation_reason: c.revocation_reason,
            created_at: c.created_at,
        }
    }
}

impl From<AgentDetailRow> for AgentDetailResponse {
    fn from(d: AgentDetailRow) -> Self {
        Self {
            agent: d.agent.into(),
            inventory: d.inventory,
            certificates: d.certificates.into_iter().map(Into::into).collect(),
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/enrollment-tokens",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Enrollment tokens", body = EnrollmentTokenListResponse),
        (status = 403, description = "Admin role required")
    )
)]
pub async fn get_enrollment_tokens(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
) -> Result<Json<EnrollmentTokenListResponse>, BackendError> {
    let rows = list_enrollment_tokens(&state.pool, auth.tenant()).await?;
    Ok(Json(EnrollmentTokenListResponse {
        items: rows.into_iter().map(Into::into).collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/enrollment-tokens",
    security(("bearer_auth" = [])),
    request_body = CreateEnrollmentTokenRequest,
    responses(
        (status = 201, description = "Enrollment token minted (plaintext shown once)", body = CreatedEnrollmentTokenResponse),
        (status = 403, description = "Admin role required"),
        (status = 404, description = "Host group not found"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_enrollment_token(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Json(body): Json<CreateEnrollmentTokenRequest>,
) -> Result<(StatusCode, Json<CreatedEnrollmentTokenResponse>), BackendError> {
    validate_dto(&body)?;

    let mut raw = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let plaintext = format!("aegis_enr_{}", URL_SAFE_NO_PAD.encode(raw));
    let token_hash = Sha256::digest(plaintext.as_bytes()).to_vec();
    let expires_at = Utc::now() + Duration::hours(body.expires_in_hours);

    let row = create_enrollment_token(
        &state.pool,
        auth.tenant(),
        body.host_group_id,
        &body.label,
        &token_hash,
        body.max_uses,
        expires_at,
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(CreatedEnrollmentTokenResponse {
            token: row.into(),
            plaintext_token: plaintext,
        }),
    ))
}

#[utoipa::path(
    delete,
    path = "/api/v1/enrollment-tokens/{id}",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Enrollment token ID")),
    responses(
        (status = 204, description = "Enrollment token revoked"),
        (status = 403, description = "Admin role required"),
        (status = 404, description = "Enrollment token not found")
    )
)]
pub async fn delete_enrollment_token(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, BackendError> {
    let revoked = revoke_enrollment_token(&state.pool, auth.tenant(), id).await?;
    if !revoked {
        return Err(BackendError::NotFound(format!(
            "enrollment token {id} not found"
        )));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/api/v1/agents",
    security(("bearer_auth" = [])),
    params(AgentsQuery),
    responses(
        (status = 200, description = "Paginated agent fleet list", body = PaginatedAgentsResponse),
        (status = 422, description = "Validation error")
    )
)]
pub async fn get_agents(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
    Query(query): Query<AgentsQuery>,
) -> Result<Json<PaginatedAgentsResponse>, BackendError> {
    validate_dto(&query)?;
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);

    let (items, total) = list_agents(
        &state.pool,
        auth.tenant(),
        query.status.as_deref(),
        query.host_group_id,
        query.search.as_deref(),
        limit,
        offset,
    )
    .await?;

    Ok(Json(PaginatedAgentsResponse {
        items: items.into_iter().map(Into::into).collect(),
        total,
        limit,
        offset,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/agents/{id}",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Agent ID")),
    responses(
        (status = 200, description = "Agent detail, inventory, and certificates", body = AgentDetailResponse),
        (status = 403, description = "Outside host group scope"),
        (status = 404, description = "Agent not found")
    )
)]
pub async fn get_agent_by_id(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<AgentDetailResponse>, BackendError> {
    let detail = get_agent_detail(&state.pool, auth.tenant(), id)
        .await?
        .ok_or_else(|| BackendError::NotFound(format!("agent {id} not found")))?;
    Ok(Json(detail.into()))
}

#[utoipa::path(
    patch,
    path = "/api/v1/agents/{id}/host-group",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Agent ID")),
    request_body = ReassignHostGroupRequest,
    responses(
        (status = 200, description = "Agent host group reassigned", body = AgentSummaryResponse),
        (status = 403, description = "Operator role and host group scope required"),
        (status = 404, description = "Agent or host group not found")
    )
)]
pub async fn patch_agent_host_group(
    auth: RequireRole<Operator>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<ReassignHostGroupRequest>,
) -> Result<Json<AgentSummaryResponse>, BackendError> {
    validate_dto(&body)?;
    let updated = reassign_agent_host_group(&state.pool, auth.tenant(), id, body.host_group_id)
        .await?
        .ok_or_else(|| BackendError::NotFound(format!("agent {id} not found")))?;
    Ok(Json(updated.into()))
}

#[utoipa::path(
    post,
    path = "/api/v1/agents/{id}/revoke",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Agent ID")),
    request_body = RevokeAgentRequest,
    responses(
        (status = 204, description = "Agent and certificates revoked"),
        (status = 403, description = "Admin role required"),
        (status = 404, description = "Agent not found"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_revoke_agent(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<RevokeAgentRequest>,
) -> Result<StatusCode, BackendError> {
    validate_dto(&body)?;
    let revoked_group = revoke_agent(&state.pool, auth.tenant(), id, &body.reason)
        .await?
        .ok_or_else(|| BackendError::NotFound(format!("agent {id} not found")))?;

    if let Some(publisher) = &state.nats_publisher {
        publisher
            .publish_agent_revoked(auth.tenant().org_id, id, revoked_group)
            .await?;
    }

    Ok(StatusCode::NO_CONTENT)
}
