use aegis_database::repos::audit::{list_audit_logs, AuditLogRow};
use aegis_database::OrgRole;
use axum::extract::{Query, State};
use axum::Json;

use crate::auth::extractors::RequireRole;
use crate::auth::rbac::Auditor;
use crate::error::BackendError;
use crate::http::dto::{AuditLogDto, AuditLogsQuery, PaginatedAuditLogsResponse};
use crate::http::routes::auth::validate_dto;
use crate::http::AppState;

impl From<AuditLogRow> for AuditLogDto {
    fn from(a: AuditLogRow) -> Self {
        Self {
            id: a.id,
            org_id: a.org_id,
            occurred_at: a.occurred_at,
            actor_type: a.actor_type,
            actor_id: a.actor_id,
            action: a.action,
            resource_type: a.resource_type,
            resource_id: a.resource_id,
            outcome: a.outcome,
            ip_address: a.ip_address,
            metadata: a.metadata,
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/audit-logs",
    security(("bearer_auth" = [])),
    params(AuditLogsQuery),
    responses(
        (status = 200, description = "Paginated organization audit logs", body = PaginatedAuditLogsResponse),
        (status = 403, description = "Operator role is not permitted to view org-wide audit logs"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn get_audit_logs(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
    Query(query): Query<AuditLogsQuery>,
) -> Result<Json<PaginatedAuditLogsResponse>, BackendError> {
    if auth.tenant().role == OrgRole::Operator {
        return Err(BackendError::Forbidden(
            "operator role is not permitted to view organization-wide audit logs".to_string(),
        ));
    }
    validate_dto(&query)?;
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);

    let (items, total) = list_audit_logs(
        &state.pool,
        auth.tenant(),
        query.action.as_deref(),
        query.outcome.as_deref(),
        limit,
        offset,
    )
    .await?;

    Ok(Json(PaginatedAuditLogsResponse {
        items: items.into_iter().map(Into::into).collect(),
        total,
        limit,
        offset,
    }))
}
