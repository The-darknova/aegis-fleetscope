use aegis_database::repos::scans::{
    create_scan_job, get_scan_detail, list_compliance_history, list_scan_jobs,
    ComplianceHistoryPoint, CreatedScanJob, ScanDetailRow, ScanJobListRow, ScanResultSummaryRow,
};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use uuid::Uuid;

use crate::auth::extractors::RequireRole;
use crate::auth::rbac::{Auditor, Operator};
use crate::error::BackendError;
use crate::http::dto::{
    ComplianceHistoryPointDto, ComplianceHistoryQuery, ComplianceHistoryResponse,
    CreateScanRequest, PaginatedScansResponse, ScanDetailResponse, ScanJobResponse,
    ScanResultResponse, ScansQuery,
};
use crate::http::routes::auth::validate_dto;
use crate::http::AppState;
use crate::nats::{ControlCommand, ControlCommandEnvelope, ScanEventPayload};

impl From<CreatedScanJob> for ScanJobResponse {
    fn from(j: CreatedScanJob) -> Self {
        Self {
            id: j.id,
            org_id: j.org_id,
            agent_id: j.agent_id,
            policy_id: j.policy_id,
            engine: j.engine,
            status: j.status,
            triggered_by: j.triggered_by,
            error_message: None,
            started_at: None,
            completed_at: None,
            created_at: j.created_at,
        }
    }
}

impl From<ScanJobListRow> for ScanJobResponse {
    fn from(j: ScanJobListRow) -> Self {
        Self {
            id: j.id,
            org_id: j.org_id,
            agent_id: j.agent_id,
            policy_id: j.policy_id,
            engine: j.engine,
            status: j.status,
            triggered_by: j.triggered_by,
            error_message: j.error_message,
            started_at: j.started_at,
            completed_at: j.completed_at,
            created_at: j.created_at,
        }
    }
}

impl From<ScanResultSummaryRow> for ScanResultResponse {
    fn from(r: ScanResultSummaryRow) -> Self {
        Self {
            id: r.id,
            scanned_at: r.scanned_at,
            scan_job_id: r.scan_job_id,
            agent_id: r.agent_id,
            policy_id: r.policy_id,
            engine: r.engine,
            score: r.score,
            previous_score: r.previous_score,
            score_delta: r.score_delta,
            passed_count: r.passed_count,
            failed_count: r.failed_count,
            critical_count: r.critical_count,
            high_count: r.high_count,
            medium_count: r.medium_count,
            low_count: r.low_count,
            drift_new_failures: r.drift_new_failures,
            drift_resolved: r.drift_resolved,
            payload_sha256: r.payload_sha256,
            summary: r.summary,
        }
    }
}

impl From<ScanDetailRow> for ScanDetailResponse {
    fn from(d: ScanDetailRow) -> Self {
        Self {
            job: d.job.into(),
            result: d.result.map(Into::into),
        }
    }
}

impl From<ComplianceHistoryPoint> for ComplianceHistoryPointDto {
    fn from(p: ComplianceHistoryPoint) -> Self {
        Self {
            scan_result_id: p.scan_result_id,
            scanned_at: p.scanned_at,
            agent_id: p.agent_id,
            policy_id: p.policy_id,
            score: p.score,
            score_delta: p.score_delta,
            passed_count: p.passed_count,
            failed_count: p.failed_count,
            drift_new_failures: p.drift_new_failures,
            drift_resolved: p.drift_resolved,
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/scans",
    security(("bearer_auth" = [])),
    request_body = CreateScanRequest,
    responses(
        (status = 202, description = "Scan job queued and dispatched", body = ScanJobResponse),
        (status = 403, description = "Operator role and host group scope required"),
        (status = 404, description = "Agent or policy not found"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_scan(
    auth: RequireRole<Operator>,
    State(state): State<AppState>,
    Json(body): Json<CreateScanRequest>,
) -> Result<(StatusCode, Json<ScanJobResponse>), BackendError> {
    validate_dto(&body)?;

    let created =
        create_scan_job(&state.pool, auth.tenant(), body.agent_id, body.policy_id).await?;

    if let Some(dispatcher) = &state.control_dispatcher {
        let env = ControlCommandEnvelope {
            org_id: created.org_id,
            agent_id: created.agent_id,
            command: ControlCommand::Scan {
                scan_job_id: created.id,
                policy_id: created.policy_id,
                engine: created.engine.clone(),
                target_type: created.target_type.clone(),
                profile_id: created.profile_id.clone(),
                content_ref: created.content_ref.clone(),
                content_sha256: created.content_sha256.clone(),
            },
        };
        dispatcher.dispatch(&env).await?;
    }

    if let Some(publisher) = &state.nats_publisher {
        let _ = publisher
            .publish_scan_event(
                created.org_id,
                &ScanEventPayload {
                    event_id: Uuid::new_v4(),
                    event_type: "scan.status_changed".to_string(),
                    org_id: created.org_id,
                    agent_id: created.agent_id,
                    host_group_id: created.host_group_id,
                    resource_id: created.id,
                    status: "queued".to_string(),
                    occurred_at: Utc::now(),
                },
            )
            .await;
    }

    Ok((StatusCode::ACCEPTED, Json(created.into())))
}

#[utoipa::path(
    get,
    path = "/api/v1/scans",
    security(("bearer_auth" = [])),
    params(ScansQuery),
    responses(
        (status = 200, description = "Paginated scan jobs", body = PaginatedScansResponse),
        (status = 422, description = "Validation error")
    )
)]
pub async fn get_scans(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
    Query(query): Query<ScansQuery>,
) -> Result<Json<PaginatedScansResponse>, BackendError> {
    validate_dto(&query)?;
    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);

    let (items, total) = list_scan_jobs(
        &state.pool,
        auth.tenant(),
        query.agent_id,
        query.status.as_deref(),
        query.engine.as_deref(),
        limit,
        offset,
    )
    .await?;

    Ok(Json(PaginatedScansResponse {
        items: items.into_iter().map(Into::into).collect(),
        total,
        limit,
        offset,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/scans/{id}",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Scan job ID")),
    responses(
        (status = 200, description = "Scan job and normalized summary", body = ScanDetailResponse),
        (status = 403, description = "Outside host group scope"),
        (status = 404, description = "Scan job not found")
    )
)]
pub async fn get_scan_by_id(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanDetailResponse>, BackendError> {
    let detail = get_scan_detail(&state.pool, auth.tenant(), id)
        .await?
        .ok_or_else(|| BackendError::NotFound(format!("scan job {id} not found")))?;
    Ok(Json(detail.into()))
}

#[utoipa::path(
    get,
    path = "/api/v1/compliance/history",
    security(("bearer_auth" = [])),
    params(ComplianceHistoryQuery),
    responses(
        (status = 200, description = "TimescaleDB compliance time-series", body = ComplianceHistoryResponse),
        (status = 422, description = "Validation error")
    )
)]
pub async fn get_compliance_history(
    auth: RequireRole<Auditor>,
    State(state): State<AppState>,
    Query(query): Query<ComplianceHistoryQuery>,
) -> Result<Json<ComplianceHistoryResponse>, BackendError> {
    validate_dto(&query)?;
    let limit = query.limit.unwrap_or(100);
    let points = list_compliance_history(
        &state.pool,
        auth.tenant(),
        query.agent_id,
        query.policy_id,
        query.from,
        query.to,
        limit,
    )
    .await?;

    Ok(Json(ComplianceHistoryResponse {
        items: points.into_iter().map(Into::into).collect(),
    }))
}
