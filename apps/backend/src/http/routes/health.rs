use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;

use crate::http::dto::HealthResponse;
use crate::http::AppState;

#[utoipa::path(
    get,
    path = "/api/v1/health",
    responses(
        (status = 200, description = "Service is healthy", body = HealthResponse),
        (status = 503, description = "Service dependency unhealthy", body = HealthResponse)
    )
)]
pub async fn get_health(State(state): State<AppState>) -> (StatusCode, Json<HealthResponse>) {
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();

    let nats_ok = match &state.nats_client {
        Some(client) => client.connection_state() == async_nats::connection::State::Connected,
        None => true,
    };

    let healthy = db_ok && nats_ok;
    let status = if healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    (
        status,
        Json(HealthResponse {
            status: if healthy { "ok" } else { "degraded" }.to_string(),
            database_ok: db_ok,
            nats_ok,
        }),
    )
}
