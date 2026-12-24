use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use validator::{Validate, ValidationError};

fn validate_role(role: &str) -> Result<(), ValidationError> {
    match role {
        "owner" | "admin" | "operator" | "auditor" => Ok(()),
        _ => Err(ValidationError::new("invalid_role")),
    }
}

fn validate_engine(engine: &str) -> Result<(), ValidationError> {
    match engine {
        "openscap" | "trivy" => Ok(()),
        _ => Err(ValidationError::new("invalid_engine")),
    }
}

fn validate_target_type(target_type: &str) -> Result<(), ValidationError> {
    match target_type {
        "host" | "filesystem" | "image" | "kubernetes" => Ok(()),
        _ => Err(ValidationError::new("invalid_target_type")),
    }
}

fn validate_remediation_kind(kind: &str) -> Result<(), ValidationError> {
    match kind {
        "oscap_rule" | "builtin_fixer" => Ok(()),
        _ => Err(ValidationError::new("invalid_remediation_kind")),
    }
}

fn validate_target_ref(target_ref: &str) -> Result<(), ValidationError> {
    if target_ref.is_empty()
        || target_ref.len() > 256
        || target_ref.starts_with('-')
        || target_ref.contains("..")
        || !target_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        return Err(ValidationError::new("invalid_target_ref"));
    }
    Ok(())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub database_ok: bool,
    pub nats_ok: bool,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct LocalLoginRequest {
    #[validate(email, length(max = 320))]
    pub email: String,
    #[validate(length(min = 1, max = 256))]
    pub password: String,
    #[validate(length(min = 1, max = 128))]
    pub org_slug: Option<String>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct RefreshTokenRequest {
    #[validate(length(min = 16, max = 512))]
    pub refresh_token: String,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct LogoutRequest {
    #[validate(length(min = 16, max = 512))]
    pub refresh_token: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in_secs: i64,
    pub refresh_token: String,
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub role: String,
    pub host_groups: Vec<Uuid>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuthMeResponse {
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub org_id: Uuid,
    pub role: String,
    pub host_groups: Vec<Uuid>,
}

#[derive(Debug, Deserialize, Validate, IntoParams, ToSchema)]
pub struct OidcStartQuery {
    #[validate(length(min = 1, max = 128))]
    pub org_slug: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OidcStartResponse {
    pub authorization_url: String,
    pub state: String,
}

#[derive(Debug, Deserialize, Validate, IntoParams, ToSchema)]
pub struct OidcCallbackQuery {
    #[validate(length(min = 1, max = 2048))]
    pub code: String,
    #[validate(length(min = 1, max = 512))]
    pub state: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OrganizationResponse {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub require_two_person_remediation: bool,
    pub oidc_configured: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct UpdateOrganizationRequest {
    #[validate(length(min = 1, max = 200))]
    pub name: Option<String>,
    pub require_two_person_remediation: Option<bool>,
    pub oidc_config: Option<Value>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OrgMemberResponse {
    pub id: Uuid,
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub allowed_host_group_ids: Vec<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OrgMemberListResponse {
    pub items: Vec<OrgMemberResponse>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct InviteMemberRequest {
    #[validate(email, length(max = 320))]
    pub email: String,
    #[validate(length(min = 1, max = 200))]
    pub display_name: String,
    #[validate(custom(function = "validate_role"))]
    pub role: String,
    #[serde(default)]
    pub allowed_host_group_ids: Vec<Uuid>,
    #[validate(length(min = 12, max = 256))]
    pub initial_password: Option<String>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct UpdateMemberRequest {
    #[validate(custom(function = "validate_role"))]
    pub role: Option<String>,
    pub allowed_host_group_ids: Option<Vec<Uuid>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HostGroupResponse {
    pub id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    pub description: String,
    pub tags: Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HostGroupListResponse {
    pub items: Vec<HostGroupResponse>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct CreateHostGroupRequest {
    #[validate(length(min = 1, max = 128))]
    pub name: String,
    #[validate(length(max = 1024))]
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_json_object")]
    pub tags: Value,
}

fn default_json_object() -> Value {
    Value::Object(Default::default())
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EnrollmentTokenResponse {
    pub id: Uuid,
    pub org_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub label: String,
    pub max_uses: i32,
    pub used_count: i32,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EnrollmentTokenListResponse {
    pub items: Vec<EnrollmentTokenResponse>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct CreateEnrollmentTokenRequest {
    #[validate(length(min = 1, max = 128))]
    pub label: String,
    pub host_group_id: Option<Uuid>,
    #[validate(range(min = 1, max = 10000))]
    pub max_uses: i32,
    #[validate(range(min = 1, max = 8760))]
    pub expires_in_hours: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct CreatedEnrollmentTokenResponse {
    pub token: EnrollmentTokenResponse,
    pub plaintext_token: String,
}

#[derive(Debug, Deserialize, Validate, IntoParams, ToSchema)]
pub struct AgentsQuery {
    #[validate(length(min = 1, max = 32))]
    pub status: Option<String>,
    pub host_group_id: Option<Uuid>,
    #[validate(length(min = 1, max = 128))]
    pub search: Option<String>,
    #[validate(range(min = 1, max = 200))]
    pub limit: Option<i64>,
    #[validate(range(min = 0, max = 100_000))]
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentSummaryResponse {
    pub id: Uuid,
    pub org_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub hostname: String,
    pub kind: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub arch: String,
    pub agent_version: String,
    pub capabilities: Vec<String>,
    pub status: String,
    pub last_seen_at: Option<DateTime<Utc>>,
    pub compliance_score: Option<f32>,
    pub vuln_critical_count: i32,
    pub vuln_high_count: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginatedAgentsResponse {
    pub items: Vec<AgentSummaryResponse>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentCertificateResponse {
    pub id: Uuid,
    pub serial_hex: String,
    pub issuer_kind: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revocation_reason: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AgentDetailResponse {
    pub agent: AgentSummaryResponse,
    pub inventory: Value,
    pub certificates: Vec<AgentCertificateResponse>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct ReassignHostGroupRequest {
    pub host_group_id: Option<Uuid>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct RevokeAgentRequest {
    #[validate(length(min = 1, max = 512))]
    pub reason: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyResponse {
    pub id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    pub engine: String,
    pub target_type: String,
    pub profile_id: String,
    pub content_ref: String,
    pub content_sha256: Option<String>,
    pub schedule_cron: Option<String>,
    pub host_group_ids: Vec<Uuid>,
    pub is_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyListResponse {
    pub items: Vec<PolicyResponse>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct CreatePolicyRequest {
    #[validate(length(min = 1, max = 200))]
    pub name: String,
    #[validate(custom(function = "validate_engine"))]
    pub engine: String,
    #[validate(custom(function = "validate_target_type"))]
    pub target_type: String,
    #[validate(length(min = 1, max = 256))]
    pub profile_id: String,
    #[validate(length(min = 1, max = 1024))]
    pub content_ref: String,
    #[validate(length(equal = 64))]
    pub content_sha256: Option<String>,
    #[validate(length(min = 1, max = 128))]
    pub schedule_cron: Option<String>,
    #[serde(default)]
    pub host_group_ids: Vec<Uuid>,
    #[serde(default = "default_true")]
    pub is_enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct UpdatePolicyRequest {
    #[validate(length(min = 1, max = 200))]
    pub name: Option<String>,
    #[validate(length(min = 1, max = 256))]
    pub profile_id: Option<String>,
    #[validate(length(min = 1, max = 1024))]
    pub content_ref: Option<String>,
    #[validate(length(equal = 64))]
    pub content_sha256: Option<String>,
    #[validate(length(min = 1, max = 128))]
    pub schedule_cron: Option<String>,
    pub host_group_ids: Option<Vec<Uuid>>,
    pub is_enabled: Option<bool>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct CreateScanRequest {
    pub agent_id: Uuid,
    pub policy_id: Uuid,
}

#[derive(Debug, Deserialize, Validate, IntoParams, ToSchema)]
pub struct ScansQuery {
    pub agent_id: Option<Uuid>,
    #[validate(length(min = 1, max = 32))]
    pub status: Option<String>,
    #[validate(custom(function = "validate_engine"))]
    pub engine: Option<String>,
    #[validate(range(min = 1, max = 200))]
    pub limit: Option<i64>,
    #[validate(range(min = 0, max = 100_000))]
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanJobResponse {
    pub id: Uuid,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub policy_id: Uuid,
    pub engine: String,
    pub status: String,
    pub triggered_by: Option<Uuid>,
    pub error_message: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginatedScansResponse {
    pub items: Vec<ScanJobResponse>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanResultResponse {
    pub id: Uuid,
    pub scanned_at: DateTime<Utc>,
    pub scan_job_id: Uuid,
    pub agent_id: Uuid,
    pub policy_id: Uuid,
    pub engine: String,
    pub score: Option<f32>,
    pub previous_score: Option<f32>,
    pub score_delta: Option<f32>,
    pub passed_count: i32,
    pub failed_count: i32,
    pub critical_count: i32,
    pub high_count: i32,
    pub medium_count: i32,
    pub low_count: i32,
    pub drift_new_failures: i32,
    pub drift_resolved: i32,
    pub payload_sha256: String,
    pub summary: Value,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanDetailResponse {
    pub job: ScanJobResponse,
    pub result: Option<ScanResultResponse>,
}

#[derive(Debug, Deserialize, Validate, IntoParams, ToSchema)]
pub struct ComplianceHistoryQuery {
    pub agent_id: Option<Uuid>,
    pub policy_id: Option<Uuid>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    #[validate(range(min = 1, max = 500))]
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ComplianceHistoryPointDto {
    pub scan_result_id: Uuid,
    pub scanned_at: DateTime<Utc>,
    pub agent_id: Uuid,
    pub policy_id: Uuid,
    pub score: Option<f32>,
    pub score_delta: Option<f32>,
    pub passed_count: i32,
    pub failed_count: i32,
    pub drift_new_failures: i32,
    pub drift_resolved: i32,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ComplianceHistoryResponse {
    pub items: Vec<ComplianceHistoryPointDto>,
}

#[derive(Debug, Deserialize, Validate, IntoParams, ToSchema)]
pub struct ComplianceFindingsQuery {
    pub agent_id: Option<Uuid>,
    pub scan_result_id: Option<Uuid>,
    #[validate(length(min = 1, max = 32))]
    pub result: Option<String>,
    #[validate(length(min = 1, max = 32))]
    pub severity: Option<String>,
    #[validate(length(min = 1, max = 32))]
    pub drift_state: Option<String>,
    #[validate(range(min = 1, max = 200))]
    pub limit: Option<i64>,
    #[validate(range(min = 0, max = 100_000))]
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ComplianceFindingDto {
    pub id: Uuid,
    pub scan_result_id: Uuid,
    pub scanned_at: DateTime<Utc>,
    pub agent_id: Uuid,
    pub policy_id: Uuid,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub result: String,
    pub drift_state: String,
    pub remediation_available: bool,
    pub fixer_id: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginatedComplianceFindingsResponse {
    pub items: Vec<ComplianceFindingDto>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Deserialize, Validate, IntoParams, ToSchema)]
pub struct VulnerabilityFindingsQuery {
    pub agent_id: Option<Uuid>,
    pub scan_result_id: Option<Uuid>,
    #[validate(length(min = 1, max = 32))]
    pub severity: Option<String>,
    #[validate(length(min = 1, max = 32))]
    pub finding_kind: Option<String>,
    #[validate(length(min = 1, max = 32))]
    pub drift_state: Option<String>,
    #[validate(range(min = 1, max = 200))]
    pub limit: Option<i64>,
    #[validate(range(min = 0, max = 100_000))]
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct VulnerabilityFindingDto {
    pub id: Uuid,
    pub scan_result_id: Uuid,
    pub scanned_at: DateTime<Utc>,
    pub agent_id: Uuid,
    pub vuln_id: String,
    pub finding_kind: String,
    pub target: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub severity: String,
    pub title: String,
    pub drift_state: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginatedVulnerabilityFindingsResponse {
    pub items: Vec<VulnerabilityFindingDto>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Deserialize, Validate, IntoParams, ToSchema)]
pub struct AuditLogsQuery {
    #[validate(length(min = 1, max = 128))]
    pub action: Option<String>,
    #[validate(length(min = 1, max = 32))]
    pub outcome: Option<String>,
    #[validate(range(min = 1, max = 200))]
    pub limit: Option<i64>,
    #[validate(range(min = 0, max = 100_000))]
    pub offset: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuditLogDto {
    pub id: Uuid,
    pub org_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub actor_type: String,
    pub actor_id: Option<Uuid>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub outcome: String,
    pub ip_address: Option<String>,
    pub metadata: Value,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginatedAuditLogsResponse {
    pub items: Vec<AuditLogDto>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Deserialize, Validate, IntoParams, ToSchema)]
pub struct RemediationsQuery {
    #[validate(length(min = 1, max = 32))]
    pub status: Option<String>,
    pub agent_id: Option<Uuid>,
    #[validate(range(min = 1, max = 200))]
    pub limit: Option<i64>,
    #[validate(range(min = 0, max = 100_000))]
    pub offset: Option<i64>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct CreateRemediationRequest {
    pub agent_id: Uuid,
    #[validate(custom(function = "validate_remediation_kind"))]
    pub kind: String,
    #[validate(length(min = 1, max = 256), custom(function = "validate_target_ref"))]
    pub target_ref: String,
    #[serde(default = "default_true")]
    pub dry_run: bool,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct ApproveRemediationRequest {
    #[validate(range(min = 1, max = 60))]
    pub ttl_minutes: Option<i64>,
}

#[derive(Debug, Deserialize, Validate, ToSchema)]
pub struct RejectRemediationRequest {
    #[validate(length(min = 1, max = 512))]
    pub reason: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RemediationExecutionResponse {
    pub id: Uuid,
    pub org_id: Uuid,
    pub remediation_request_id: Uuid,
    pub agent_id: Uuid,
    pub dry_run: bool,
    pub exit_code: i32,
    pub changed: bool,
    pub output_summary: String,
    pub output_sha256: String,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RemediationRequestResponse {
    pub id: Uuid,
    pub org_id: Uuid,
    pub agent_id: Uuid,
    pub host_group_id: Option<Uuid>,
    pub kind: String,
    pub target_ref: String,
    pub dry_run: bool,
    pub status: String,
    pub requested_by: Uuid,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    pub rejection_reason: Option<String>,
    pub signing_key_id: Option<String>,
    pub nonce: Uuid,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub executions: Vec<RemediationExecutionResponse>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginatedRemediationsResponse {
    pub items: Vec<RemediationRequestResponse>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}
