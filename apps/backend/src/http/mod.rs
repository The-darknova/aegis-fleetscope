pub mod dto;
pub mod routes;

use std::sync::Arc;

use aegis_database::PgPool;

use crate::auth::oidc::OidcStateStore;
use crate::crypto::jwt::JwtManager;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub jwt: Arc<JwtManager>,
    pub oidc_states: OidcStateStore,
    pub oidc_redirect_url: String,
}
