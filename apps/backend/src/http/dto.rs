use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;
use validator::Validate;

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

#[derive(Debug, Deserialize, ToSchema)]
pub struct OidcStartQuery {
    pub org_slug: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OidcStartResponse {
    pub authorization_url: String,
    pub state: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct OidcCallbackQuery {
    pub code: String,
    pub state: String,
}
