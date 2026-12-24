use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi};

use crate::error::ApiErrorBody;
use crate::http::dto::{
    AgentCertificateResponse, AgentDetailResponse, AgentSummaryResponse, ApproveRemediationRequest,
    AuditLogDto, AuthMeResponse, AuthTokenResponse, ComplianceFindingDto,
    ComplianceHistoryPointDto, ComplianceHistoryResponse, CreateEnrollmentTokenRequest,
    CreateHostGroupRequest, CreatePolicyRequest, CreateRemediationRequest, CreateScanRequest,
    CreatedEnrollmentTokenResponse, EnrollmentTokenListResponse, EnrollmentTokenResponse,
    HealthResponse, HostGroupListResponse, HostGroupResponse, InviteMemberRequest,
    LocalLoginRequest, LogoutRequest, OidcStartResponse, OrgMemberListResponse, OrgMemberResponse,
    OrganizationResponse, PaginatedAgentsResponse, PaginatedAuditLogsResponse,
    PaginatedComplianceFindingsResponse, PaginatedRemediationsResponse, PaginatedScansResponse,
    PaginatedVulnerabilityFindingsResponse, PolicyListResponse, PolicyResponse,
    ReassignHostGroupRequest, RefreshTokenRequest, RejectRemediationRequest,
    RemediationExecutionResponse, RemediationRequestResponse, RevokeAgentRequest,
    ScanDetailResponse, ScanJobResponse, ScanResultResponse, UpdateMemberRequest,
    UpdateOrganizationRequest, UpdatePolicyRequest, VulnerabilityFindingDto,
};

struct BearerSecurityAddon;

impl Modify for BearerSecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer_auth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Aegis FleetScope API",
        version = "3.0.0",
        description = "Control plane API for fleet compliance, vulnerability scanning, and signed remediation."
    ),
    modifiers(&BearerSecurityAddon),
    paths(
        crate::http::routes::health::get_health,
        crate::http::routes::auth::post_login,
        crate::http::routes::auth::post_refresh,
        crate::http::routes::auth::post_logout,
        crate::http::routes::auth::get_oidc_start,
        crate::http::routes::auth::get_oidc_callback,
        crate::http::routes::auth::get_auth_me,
        crate::http::routes::orgs::get_org_current,
        crate::http::routes::orgs::patch_org_current,
        crate::http::routes::orgs::get_org_members,
        crate::http::routes::orgs::post_invite_member,
        crate::http::routes::orgs::patch_org_member,
        crate::http::routes::orgs::get_host_groups,
        crate::http::routes::orgs::post_host_group,
        crate::http::routes::orgs::delete_host_group_handler,
        crate::http::routes::fleet::get_enrollment_tokens,
        crate::http::routes::fleet::post_enrollment_token,
        crate::http::routes::fleet::delete_enrollment_token,
        crate::http::routes::fleet::get_agents,
        crate::http::routes::fleet::get_agent_by_id,
        crate::http::routes::fleet::patch_agent_host_group,
        crate::http::routes::fleet::post_revoke_agent,
        crate::http::routes::policies::get_policies,
        crate::http::routes::policies::post_policy,
        crate::http::routes::policies::patch_policy,
        crate::http::routes::policies::delete_policy_handler,
        crate::http::routes::scans::post_scan,
        crate::http::routes::scans::get_scans,
        crate::http::routes::scans::get_scan_by_id,
        crate::http::routes::scans::get_compliance_history,
        crate::http::routes::findings::get_compliance_findings,
        crate::http::routes::findings::get_vulnerability_findings,
        crate::http::routes::remediations::get_remediations,
        crate::http::routes::remediations::post_remediation,
        crate::http::routes::remediations::post_approve_remediation,
        crate::http::routes::remediations::post_reject_remediation,
        crate::http::routes::audit::get_audit_logs,
        crate::http::sse::get_events_stream,
    ),
    components(schemas(
        ApiErrorBody,
        HealthResponse,
        LocalLoginRequest,
        RefreshTokenRequest,
        LogoutRequest,
        AuthTokenResponse,
        AuthMeResponse,
        OidcStartResponse,
        OrganizationResponse,
        UpdateOrganizationRequest,
        OrgMemberResponse,
        OrgMemberListResponse,
        InviteMemberRequest,
        UpdateMemberRequest,
        HostGroupResponse,
        HostGroupListResponse,
        CreateHostGroupRequest,
        EnrollmentTokenResponse,
        EnrollmentTokenListResponse,
        CreateEnrollmentTokenRequest,
        CreatedEnrollmentTokenResponse,
        AgentSummaryResponse,
        PaginatedAgentsResponse,
        AgentCertificateResponse,
        AgentDetailResponse,
        ReassignHostGroupRequest,
        RevokeAgentRequest,
        PolicyResponse,
        PolicyListResponse,
        CreatePolicyRequest,
        UpdatePolicyRequest,
        CreateScanRequest,
        ScanJobResponse,
        PaginatedScansResponse,
        ScanResultResponse,
        ScanDetailResponse,
        ComplianceHistoryPointDto,
        ComplianceHistoryResponse,
        ComplianceFindingDto,
        PaginatedComplianceFindingsResponse,
        VulnerabilityFindingDto,
        PaginatedVulnerabilityFindingsResponse,
        CreateRemediationRequest,
        ApproveRemediationRequest,
        RejectRemediationRequest,
        RemediationExecutionResponse,
        RemediationRequestResponse,
        PaginatedRemediationsResponse,
        AuditLogDto,
        PaginatedAuditLogsResponse,
    ))
)]
pub struct ApiDoc;
