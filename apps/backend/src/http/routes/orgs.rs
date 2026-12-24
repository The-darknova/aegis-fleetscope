use std::str::FromStr;

use aegis_database::repos::orgs::{
    create_host_group, delete_host_group, get_current_org, get_org_member, invite_org_member,
    list_host_groups, list_org_members, update_current_org, update_org_member, HostGroupRow,
    OrgMemberRow, OrganizationRow,
};
use aegis_database::OrgRole;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

use crate::auth::extractors::RequireRole;
use crate::auth::oidc::validate_oidc_org_config;
use crate::auth::rbac::{ensure_can_manage_member_role, Admin, Auditor, Owner};
use crate::crypto::password::hash_password;
use crate::error::BackendError;
use crate::http::dto::{
    CreateHostGroupRequest, HostGroupListResponse, HostGroupResponse, InviteMemberRequest,
    OrgMemberListResponse, OrgMemberResponse, OrganizationResponse, UpdateMemberRequest,
    UpdateOrganizationRequest,
};
use crate::http::routes::auth::validate_dto;
use crate::http::AppState;

impl From<OrganizationRow> for OrganizationResponse {
    fn from(o: OrganizationRow) -> Self {
        Self {
            id: o.id,
            slug: o.slug,
            name: o.name,
            require_two_person_remediation: o.require_two_person_remediation,
            oidc_configured: o.oidc_config.is_some(),
            created_at: o.created_at,
            updated_at: o.updated_at,
        }
    }
}

impl From<OrgMemberRow> for OrgMemberResponse {
    fn from(m: OrgMemberRow) -> Self {
        Self {
            id: m.id,
            org_id: m.org_id,
            user_id: m.user_id,
            email: m.email,
            display_name: m.display_name,
            role: m.role,
            allowed_host_group_ids: m.allowed_host_group_ids,
            created_at: m.created_at,
        }
    }
}

impl From<HostGroupRow> for HostGroupResponse {
    fn from(hg: HostGroupRow) -> Self {
        Self {
            id: hg.id,
            org_id: hg.org_id,
            name: hg.name,
            description: hg.description,
            tags: hg.tags,
            created_at: hg.created_at,
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/current",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Current organization settings", body = OrganizationResponse),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "Organization not found")
    )
)]
pub async fn get_org_current(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
) -> Result<Json<OrganizationResponse>, BackendError> {
    let org = get_current_org(&state.pool, auth.tenant())
        .await?
        .ok_or_else(|| BackendError::NotFound("organization not found".to_string()))?;
    Ok(Json(org.into()))
}

#[utoipa::path(
    patch,
    path = "/api/v1/orgs/current",
    security(("bearer_auth" = [])),
    request_body = UpdateOrganizationRequest,
    responses(
        (status = 200, description = "Organization updated", body = OrganizationResponse),
        (status = 403, description = "Owner role required"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn patch_org_current(
    auth: RequireRole<Owner>,
    State(state): State<AppState>,
    Json(body): Json<UpdateOrganizationRequest>,
) -> Result<Json<OrganizationResponse>, BackendError> {
    validate_dto(&body)?;
    if let Some(ref oidc_raw) = body.oidc_config {
        validate_oidc_org_config(oidc_raw)?;
    }
    let updated = update_current_org(
        &state.pool,
        auth.tenant(),
        body.name.as_deref(),
        body.require_two_person_remediation,
        body.oidc_config,
    )
    .await?;
    Ok(Json(updated.into()))
}

#[utoipa::path(
    get,
    path = "/api/v1/orgs/members",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Organization members", body = OrgMemberListResponse),
        (status = 403, description = "Admin role required")
    )
)]
pub async fn get_org_members(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
) -> Result<Json<OrgMemberListResponse>, BackendError> {
    let rows = list_org_members(&state.pool, auth.tenant()).await?;
    Ok(Json(OrgMemberListResponse {
        items: rows.into_iter().map(Into::into).collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/orgs/members",
    security(("bearer_auth" = [])),
    request_body = InviteMemberRequest,
    responses(
        (status = 201, description = "Member invited", body = OrgMemberResponse),
        (status = 403, description = "Insufficient permissions"),
        (status = 409, description = "Member already exists"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_invite_member(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Json(body): Json<InviteMemberRequest>,
) -> Result<(StatusCode, Json<OrgMemberResponse>), BackendError> {
    validate_dto(&body)?;
    let requested_role = OrgRole::from_str(&body.role)
        .map_err(|_| BackendError::Validation(format!("invalid role '{}'", body.role)))?;
    let actor_role = auth.tenant().role;
    ensure_can_manage_member_role(actor_role, None, requested_role)?;

    let password_hash = match body.initial_password {
        Some(pw) => Some(hash_password(pw).await?),
        None => None,
    };

    let created = invite_org_member(
        &state.pool,
        auth.tenant(),
        &body.email,
        &body.display_name,
        password_hash.as_deref(),
        requested_role,
        &body.allowed_host_group_ids,
    )
    .await?;

    Ok((StatusCode::CREATED, Json(created.into())))
}

#[utoipa::path(
    patch,
    path = "/api/v1/orgs/members/{id}",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Membership ID")),
    request_body = UpdateMemberRequest,
    responses(
        (status = 200, description = "Member updated", body = OrgMemberResponse),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Membership not found"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn patch_org_member(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateMemberRequest>,
) -> Result<Json<OrgMemberResponse>, BackendError> {
    validate_dto(&body)?;

    let existing = get_org_member(&state.pool, auth.tenant(), id)
        .await?
        .ok_or_else(|| BackendError::NotFound(format!("membership {id} not found")))?;
    let existing_role = OrgRole::from_str(&existing.role)
        .map_err(|_| BackendError::Internal("corrupt membership role in database".to_string()))?;

    let requested_role = match body.role.as_deref() {
        Some(r) => Some(
            OrgRole::from_str(r)
                .map_err(|_| BackendError::Validation(format!("invalid role '{r}'")))?,
        ),
        None => None,
    };

    let actor_role = auth.tenant().role;
    ensure_can_manage_member_role(
        actor_role,
        Some(existing_role),
        requested_role.unwrap_or(existing_role),
    )?;

    let updated = update_org_member(
        &state.pool,
        auth.tenant(),
        id,
        requested_role,
        body.allowed_host_group_ids,
    )
    .await?
    .ok_or_else(|| BackendError::NotFound(format!("membership {id} not found")))?;

    Ok(Json(updated.into()))
}

#[utoipa::path(
    get,
    path = "/api/v1/host-groups",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Host groups visible to caller", body = HostGroupListResponse)
    )
)]
pub async fn get_host_groups(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
) -> Result<Json<HostGroupListResponse>, BackendError> {
    let all_groups = list_host_groups(&state.pool, auth.tenant()).await?;
    let allowed = &auth.tenant().allowed_host_group_ids;
    let items = all_groups
        .into_iter()
        .filter(|hg| allowed.is_empty() || allowed.contains(&hg.id))
        .map(Into::into)
        .collect();
    Ok(Json(HostGroupListResponse { items }))
}

#[utoipa::path(
    post,
    path = "/api/v1/host-groups",
    security(("bearer_auth" = [])),
    request_body = CreateHostGroupRequest,
    responses(
        (status = 201, description = "Host group created", body = HostGroupResponse),
        (status = 403, description = "Admin role required"),
        (status = 409, description = "Host group name already exists"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_host_group(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Json(body): Json<CreateHostGroupRequest>,
) -> Result<(StatusCode, Json<HostGroupResponse>), BackendError> {
    validate_dto(&body)?;
    let created = create_host_group(
        &state.pool,
        auth.tenant(),
        &body.name,
        &body.description,
        body.tags,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(created.into())))
}

#[utoipa::path(
    delete,
    path = "/api/v1/host-groups/{id}",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Host group ID")),
    responses(
        (status = 204, description = "Host group deleted"),
        (status = 403, description = "Admin role required or non-empty host group"),
        (status = 404, description = "Host group not found")
    )
)]
pub async fn delete_host_group_handler(
    auth: RequireRole<Admin>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, BackendError> {
    let deleted = delete_host_group(&state.pool, auth.tenant(), id).await?;
    if !deleted {
        return Err(BackendError::NotFound(format!("host group {id} not found")));
    }
    Ok(StatusCode::NO_CONTENT)
}
