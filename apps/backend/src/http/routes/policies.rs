use aegis_database::repos::policies::{
    create_policy, delete_policy, list_policies, update_policy, NewPolicy, PolicyRow, UpdatePolicy,
};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

use crate::auth::extractors::RequireRole;
use crate::auth::rbac::{Admin, Auditor};
use crate::error::BackendError;
use crate::http::dto::{
    CreatePolicyRequest, PolicyListResponse, PolicyResponse, UpdatePolicyRequest,
};
use crate::http::routes::auth::validate_dto;
use crate::http::AppState;

impl From<PolicyRow> for PolicyResponse {
    fn from(p: PolicyRow) -> Self {
        Self {
            id: p.id,
            org_id: p.org_id,
            name: p.name,
            engine: p.engine,
            target_type: p.target_type,
            profile_id: p.profile_id,
            content_ref: p.content_ref,
            content_sha256: p.content_sha256,
            schedule_cron: p.schedule_cron,
            host_group_ids: p.host_group_ids,
            is_enabled: p.is_enabled,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/policies",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Scan policies", body = PolicyListResponse)
    )
)]
pub async fn get_policies(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
) -> Result<Json<PolicyListResponse>, BackendError> {
    let rows = list_policies(&state.pool, auth.tenant()).await?;
    Ok(Json(PolicyListResponse {
        items: rows.into_iter().map(Into::into).collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/policies",
    security(("bearer_auth" = [])),
    request_body = CreatePolicyRequest,
    responses(
        (status = 201, description = "Policy created", body = PolicyResponse),
        (status = 403, description = "Admin role required"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_policy(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Json(body): Json<CreatePolicyRequest>,
) -> Result<(StatusCode, Json<PolicyResponse>), BackendError> {
    validate_dto(&body)?;
    let created = create_policy(
        &state.pool,
        auth.tenant(),
        &NewPolicy {
            name: &body.name,
            engine: &body.engine,
            target_type: &body.target_type,
            profile_id: &body.profile_id,
            content_ref: &body.content_ref,
            content_sha256: body.content_sha256.as_deref(),
            schedule_cron: body.schedule_cron.as_deref(),
            host_group_ids: &body.host_group_ids,
            is_enabled: body.is_enabled,
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(created.into())))
}

#[utoipa::path(
    patch,
    path = "/api/v1/policies/{id}",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Policy ID")),
    request_body = UpdatePolicyRequest,
    responses(
        (status = 200, description = "Policy updated", body = PolicyResponse),
        (status = 403, description = "Admin role required"),
        (status = 404, description = "Policy not found"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn patch_policy(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdatePolicyRequest>,
) -> Result<Json<PolicyResponse>, BackendError> {
    validate_dto(&body)?;
    let updated = update_policy(
        &state.pool,
        auth.tenant(),
        id,
        &UpdatePolicy {
            name: body.name.as_deref(),
            profile_id: body.profile_id.as_deref(),
            content_ref: body.content_ref.as_deref(),
            content_sha256: body.content_sha256.as_deref(),
            schedule_cron: body.schedule_cron.as_deref(),
            host_group_ids: body.host_group_ids.as_deref(),
            is_enabled: body.is_enabled,
        },
    )
    .await?
    .ok_or_else(|| BackendError::NotFound(format!("policy {id} not found")))?;
    Ok(Json(updated.into()))
}

#[utoipa::path(
    delete,
    path = "/api/v1/policies/{id}",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Policy ID")),
    responses(
        (status = 204, description = "Policy deleted"),
        (status = 403, description = "Admin role required"),
        (status = 404, description = "Policy not found")
    )
)]
pub async fn delete_policy_handler(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, BackendError> {
    let deleted = delete_policy(&state.pool, auth.tenant(), id).await?;
    if !deleted {
        return Err(BackendError::NotFound(format!("policy {id} not found")));
    }
    Ok(StatusCode::NO_CONTENT)
}
