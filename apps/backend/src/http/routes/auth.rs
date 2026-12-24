use aegis_database::repos::auth::lookup_user_by_id;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use validator::Validate;

use crate::auth::extractors::AuthSession;
use crate::auth::local::{login_local, logout_session, refresh_session, IssuedSessionTokens};
use crate::auth::oidc::{complete_oidc_login, start_oidc_login};
use crate::error::BackendError;
use crate::http::dto::{
    AuthMeResponse, AuthTokenResponse, LocalLoginRequest, LogoutRequest, OidcCallbackQuery,
    OidcStartQuery, OidcStartResponse, RefreshTokenRequest,
};
use crate::http::AppState;

impl From<IssuedSessionTokens> for AuthTokenResponse {
    fn from(t: IssuedSessionTokens) -> Self {
        Self {
            access_token: t.access_token,
            token_type: "Bearer".to_string(),
            expires_in_secs: t.expires_in_secs,
            refresh_token: t.refresh_token,
            user_id: t.user_id,
            org_id: t.org_id,
            role: t.role.as_str().to_string(),
            host_groups: t.host_groups,
        }
    }
}

pub fn validate_dto<T: Validate>(dto: &T) -> Result<(), BackendError> {
    dto.validate()
        .map_err(|e| BackendError::Validation(e.to_string()))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    request_body = LocalLoginRequest,
    responses(
        (status = 200, description = "Local login succeeded", body = AuthTokenResponse),
        (status = 401, description = "Invalid credentials"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_login(
    State(state): State<AppState>,
    Json(body): Json<LocalLoginRequest>,
) -> Result<Json<AuthTokenResponse>, BackendError> {
    validate_dto(&body)?;
    let tokens = login_local(
        &state.pool,
        &state.jwt,
        &body.email,
        &body.password,
        body.org_slug.as_deref(),
    )
    .await?;
    Ok(Json(tokens.into()))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/refresh",
    request_body = RefreshTokenRequest,
    responses(
        (status = 200, description = "Rotated session tokens", body = AuthTokenResponse),
        (status = 401, description = "Invalid, expired, or reused refresh token"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn post_refresh(
    State(state): State<AppState>,
    Json(body): Json<RefreshTokenRequest>,
) -> Result<Json<AuthTokenResponse>, BackendError> {
    validate_dto(&body)?;
    let tokens = refresh_session(&state.pool, &state.jwt, &body.refresh_token).await?;
    Ok(Json(tokens.into()))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    security(("bearer_auth" = [])),
    request_body = LogoutRequest,
    responses(
        (status = 204, description = "Refresh family revoked"),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn post_logout(
    auth: AuthSession,
    State(state): State<AppState>,
    Json(body): Json<LogoutRequest>,
) -> Result<StatusCode, BackendError> {
    validate_dto(&body)?;
    logout_session(
        &state.pool,
        auth.user_id,
        auth.tenant.org_id,
        &body.refresh_token,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/me",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Authenticated session profile", body = AuthMeResponse),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn get_auth_me(
    auth: AuthSession,
    State(state): State<AppState>,
) -> Result<Json<AuthMeResponse>, BackendError> {
    let user = lookup_user_by_id(&state.pool, auth.user_id)
        .await?
        .ok_or_else(|| BackendError::Unauthorized("authenticated user not found".to_string()))?;

    let role = auth.tenant.role.as_str().to_string();

    Ok(Json(AuthMeResponse {
        user_id: auth.user_id,
        email: user.email,
        display_name: user.display_name,
        org_id: auth.tenant.org_id,
        role,
        host_groups: auth.tenant.allowed_host_group_ids,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/oidc/start",
    params(("org_slug" = String, Query, description = "Organization slug")),
    responses(
        (status = 200, description = "OIDC PKCE authorization URL", body = OidcStartResponse),
        (status = 400, description = "OIDC discovery or configuration error"),
        (status = 404, description = "Organization not found"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn get_oidc_start(
    State(state): State<AppState>,
    Query(query): Query<OidcStartQuery>,
) -> Result<Json<OidcStartResponse>, BackendError> {
    validate_dto(&query)?;
    let (authorization_url, csrf_state) = start_oidc_login(
        &state.pool,
        &state.oidc_states,
        &query.org_slug,
        &state.oidc_redirect_url,
    )
    .await?;
    Ok(Json(OidcStartResponse {
        authorization_url,
        state: csrf_state,
    }))
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/oidc/callback",
    params(
        ("code" = String, Query, description = "Authorization code"),
        ("state" = String, Query, description = "PKCE CSRF state")
    ),
    responses(
        (status = 200, description = "OIDC login succeeded", body = AuthTokenResponse),
        (status = 401, description = "Invalid state, PKCE, or ID token"),
        (status = 403, description = "Claims do not map to any org role"),
        (status = 422, description = "Validation error")
    )
)]
pub async fn get_oidc_callback(
    State(state): State<AppState>,
    Query(query): Query<OidcCallbackQuery>,
) -> Result<Json<AuthTokenResponse>, BackendError> {
    validate_dto(&query)?;
    let tokens = complete_oidc_login(
        &state.pool,
        &state.jwt,
        &state.oidc_states,
        &query.code,
        &query.state,
    )
    .await?;
    Ok(Json(tokens.into()))
}
