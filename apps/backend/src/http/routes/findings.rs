use aegis_database::repos::scans::{
    list_compliance_findings, list_vulnerability_findings, ComplianceFindingRow,
    ComplianceFindingsFilter, VulnerabilityFindingRow, VulnerabilityFindingsFilter,
};
use axum::extract::{Query, State};
use axum::Json;

use crate::auth::extractors::RequireRole;
use crate::auth::rbac::Auditor;
use crate::error::BackendError;
use crate::http::dto::{
    ComplianceFindingDto, ComplianceFindingsQuery, PaginatedComplianceFindingsResponse,
    PaginatedVulnerabilityFindingsResponse, VulnerabilityFindingDto, VulnerabilityFindingsQuery,
};
use crate::http::routes::auth::validate_dto;
use crate::http::AppState;

impl From<ComplianceFindingRow> for ComplianceFindingDto {
    fn from(f: ComplianceFindingRow) -> Self {
        Self {
            id: f.id,
            scan_result_id: f.scan_result_id,
            scanned_at: f.scanned_at,
            agent_id: f.agent_id,
            policy_id: f.policy_id,
            rule_id: f.rule_id,
            title: f.title,
            severity: f.severity,
            result: f.result,
            drift_state: f.drift_state,
            remediation_available: f.remediation_available,
            fixer_id: f.fixer_id,
        }
    }
}

impl From<VulnerabilityFindingRow> for VulnerabilityFindingDto {
    fn from(f: VulnerabilityFindingRow) -> Self {
        Self {
            id: f.id,
            scan_result_id: f.scan_result_id,
            scanned_at: f.scanned_at,
            agent_id: f.agent_id,
            vuln_id: f.vuln_id,
            finding_kind: f.finding_kind,
            target: f.target,
            package_name: f.package_name,
            installed_version: f.installed_version,
            fixed_version: f.fixed_version,
            severity: f.severity,
            title: f.title,
            drift_state: f.drift_state,
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/findings/compliance",
    security(("bearer_auth" = [])),
    params(ComplianceFindingsQuery),
    responses(
        (status = 200, description = "Paginated compliance findings", body = PaginatedComplianceFindingsResponse),
        (status = 422, description = "Validation error")
    )
)]
pub async fn get_compliance_findings(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
    Query(query): Query<ComplianceFindingsQuery>,
) -> Result<Json<PaginatedComplianceFindingsResponse>, BackendError> {
    validate_dto(&query)?;
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);

    let (items, total) = list_compliance_findings(
        &state.pool,
        auth.tenant(),
        &ComplianceFindingsFilter {
            agent_id: query.agent_id,
            scan_result_id: query.scan_result_id,
            result: query.result.as_deref(),
            severity: query.severity.as_deref(),
            drift_state: query.drift_state.as_deref(),
            limit,
            offset,
        },
    )
    .await?;

    Ok(Json(PaginatedComplianceFindingsResponse {
        items: items.into_iter().map(Into::into).collect(),
        total,
        limit,
        offset,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/findings/vulnerabilities",
    security(("bearer_auth" = [])),
    params(VulnerabilityFindingsQuery),
    responses(
        (status = 200, description = "Paginated vulnerability findings", body = PaginatedVulnerabilityFindingsResponse),
        (status = 422, description = "Validation error")
    )
)]
pub async fn get_vulnerability_findings(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
    Query(query): Query<VulnerabilityFindingsQuery>,
) -> Result<Json<PaginatedVulnerabilityFindingsResponse>, BackendError> {
    validate_dto(&query)?;
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);

    let (items, total) = list_vulnerability_findings(
        &state.pool,
        auth.tenant(),
        &VulnerabilityFindingsFilter {
            agent_id: query.agent_id,
            scan_result_id: query.scan_result_id,
            severity: query.severity.as_deref(),
            finding_kind: query.finding_kind.as_deref(),
            drift_state: query.drift_state.as_deref(),
            limit,
            offset,
        },
    )
    .await?;

    Ok(Json(PaginatedVulnerabilityFindingsResponse {
        items: items.into_iter().map(Into::into).collect(),
        total,
        limit,
        offset,
    }))
}
