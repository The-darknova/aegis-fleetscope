use std::marker::PhantomData;

use aegis_database::TenantContext;
use axum::extract::{FromRef, FromRequestParts};
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::http::request::Parts;
use uuid::Uuid;

use crate::auth::rbac::{ensure_host_group_access, ensure_role, RoleRequirement};
use crate::error::BackendError;
use crate::http::AppState;

#[derive(Debug, Clone)]
pub struct AuthSession {
    pub user_id: Uuid,
    pub tenant: TenantContext,
    pub jti: Uuid,
}

impl AuthSession {
    pub fn ensure_host_group(&self, host_group_id: Option<Uuid>) -> Result<(), BackendError> {
        ensure_host_group_access(&self.tenant, host_group_id)
    }
}

fn extract_bearer_or_cookie_token(parts: &Parts) -> Option<String> {
    if let Some(auth_val) = parts.headers.get(AUTHORIZATION) {
        if let Ok(s) = auth_val.to_str() {
            if let Some(token) = s
                .strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
            {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }

    if let Some(cookie_val) = parts.headers.get(COOKIE) {
        if let Ok(raw) = cookie_val.to_str() {
            for part in raw.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    if k.trim() == "aegis_access_token" && !v.trim().is_empty() {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
    }

    None
}

impl<S> FromRequestParts<S> for AuthSession
where
    S: Send + Sync,
    AppState: FromRef<S>,
{
    type Rejection = BackendError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let app_state = AppState::from_ref(state);
        let token = extract_bearer_or_cookie_token(parts)
            .ok_or_else(|| BackendError::Unauthorized("missing bearer access token".to_string()))?;

        let claims = app_state.jwt.verify_access_token(&token)?;
        let tenant =
            TenantContext::for_user(claims.org_id, claims.sub, claims.role, claims.host_groups);

        Ok(AuthSession {
            user_id: claims.sub,
            tenant,
            jti: claims.jti,
        })
    }
}

#[derive(Debug, Clone)]
pub struct RequireRole<R: RoleRequirement> {
    pub session: AuthSession,
    _marker: PhantomData<R>,
}

impl<R: RoleRequirement> RequireRole<R> {
    pub fn tenant(&self) -> &TenantContext {
        &self.session.tenant
    }

    pub fn user_id(&self) -> Uuid {
        self.session.user_id
    }

    pub fn ensure_host_group(&self, host_group_id: Option<Uuid>) -> Result<(), BackendError> {
        self.session.ensure_host_group(host_group_id)
    }
}

impl<S, R> FromRequestParts<S> for RequireRole<R>
where
    S: Send + Sync,
    AppState: FromRef<S>,
    R: RoleRequirement,
{
    type Rejection = BackendError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let session = AuthSession::from_request_parts(parts, state).await?;
        ensure_role(session.tenant.role, R::MIN_ROLE)?;
        Ok(Self {
            session,
            _marker: PhantomData,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aegis_database::{app_pool, OrgRole};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use axum::Router;
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use tower::ServiceExt;

    use super::*;
    use crate::auth::oidc::OidcStateStore;
    use crate::auth::rbac::{Admin, Auditor, Operator, Owner};
    use crate::crypto::jwt::JwtManager;
    use crate::crypto::remediation_signer::RemediationSigner;
    use crate::http::sse::SseEventHub;

    async fn dummy_state() -> AppState {
        let sk = SigningKey::generate(&mut OsRng);
        let priv_pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap();
        let pub_pem = sk
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .unwrap();
        let jwt =
            Arc::new(JwtManager::from_ed_pem(priv_pem.as_bytes(), pub_pem.as_bytes()).unwrap());
        let rem_sk = SigningKey::generate(&mut OsRng);
        let rem_priv_pem = rem_sk.to_pkcs8_pem(LineEnding::LF).unwrap();
        let remediation_signer =
            Arc::new(RemediationSigner::from_pkcs8_pem("test-kid-v1", &rem_priv_pem).unwrap());
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://aegis_app:x@127.0.0.1:5432/aegis_fleetscope")
            .expect("lazy pool");
        let _ = app_pool;
        AppState {
            pool,
            jwt,
            remediation_signer,
            oidc_states: OidcStateStore::new(),
            oidc_redirect_url: "https://localhost/cb".to_string(),
            nats_client: None,
            nats_publisher: None,
            control_dispatcher: None,
            sse_hub: SseEventHub::new(),
        }
    }

    #[tokio::test]
    async fn require_role_extractors_enforce_exact_rbac_and_host_group_scope() {
        let state = dummy_state().await;
        let org_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let allowed_hg = Uuid::new_v4();
        let forbidden_hg = Uuid::new_v4();

        let app = Router::new()
            .route(
                "/auditor",
                get(|_: RequireRole<Auditor>| async { StatusCode::OK }),
            )
            .route(
                "/operator",
                get(|_: RequireRole<Operator>| async { StatusCode::OK }),
            )
            .route(
                "/admin",
                get(|_: RequireRole<Admin>| async { StatusCode::OK }),
            )
            .route(
                "/owner",
                get(|_: RequireRole<Owner>| async { StatusCode::OK }),
            )
            .route(
                "/scoped/{hg}",
                get(
                    |auth: RequireRole<Operator>,
                     axum::extract::Path(hg): axum::extract::Path<Uuid>| async move {
                        auth.ensure_host_group(Some(hg))?;
                        Ok::<_, BackendError>(StatusCode::OK)
                    },
                ),
            )
            .with_state(state.clone());

        // Missing token -> 401
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/auditor")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Operator token
        let (op_tok, _) = state
            .jwt
            .issue_access_token(user_id, org_id, OrgRole::Operator, vec![allowed_hg])
            .unwrap();

        let ok_op = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/operator")
                    .header(AUTHORIZATION, format!("Bearer {op_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_op.status(), StatusCode::OK);

        let deny_admin = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin")
                    .header(AUTHORIZATION, format!("Bearer {op_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny_admin.status(), StatusCode::FORBIDDEN);

        // Host group scope check
        let ok_hg = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/scoped/{allowed_hg}"))
                    .header(AUTHORIZATION, format!("Bearer {op_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_hg.status(), StatusCode::OK);

        let deny_hg = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/scoped/{forbidden_hg}"))
                    .header(AUTHORIZATION, format!("Bearer {op_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deny_hg.status(), StatusCode::FORBIDDEN);

        // Owner allowed everywhere
        let (owner_tok, _) = state
            .jwt
            .issue_access_token(user_id, org_id, OrgRole::Owner, vec![])
            .unwrap();
        let ok_owner = app
            .oneshot(
                Request::builder()
                    .uri("/owner")
                    .header(AUTHORIZATION, format!("Bearer {owner_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_owner.status(), StatusCode::OK);
    }
}
