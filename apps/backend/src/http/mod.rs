pub mod dto;
pub mod openapi;
pub mod routes;
pub mod sse;

use std::sync::Arc;

use aegis_database::PgPool;
use axum::routing::{delete, get, patch, post};
use axum::Router;
use tower_http::trace::TraceLayer;

use crate::auth::oidc::OidcStateStore;
use crate::crypto::jwt::JwtManager;
use crate::crypto::remediation_signer::RemediationSigner;
use crate::http::sse::SseEventHub;
use crate::nats::{NatsControlDispatcher, NatsPublisher};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub jwt: Arc<JwtManager>,
    pub remediation_signer: Arc<RemediationSigner>,
    pub oidc_states: OidcStateStore,
    pub oidc_redirect_url: String,
    pub nats_client: Option<async_nats::Client>,
    pub nats_publisher: Option<NatsPublisher>,
    pub control_dispatcher: Option<NatsControlDispatcher>,
    pub sse_hub: SseEventHub,
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(routes::health::get_health))
        .route("/api/v1/auth/login", post(routes::auth::post_login))
        .route("/api/v1/auth/refresh", post(routes::auth::post_refresh))
        .route("/api/v1/auth/logout", post(routes::auth::post_logout))
        .route("/api/v1/auth/oidc/start", get(routes::auth::get_oidc_start))
        .route(
            "/api/v1/auth/oidc/callback",
            get(routes::auth::get_oidc_callback),
        )
        .route("/api/v1/auth/me", get(routes::auth::get_auth_me))
        .route(
            "/api/v1/orgs/current",
            get(routes::orgs::get_org_current).patch(routes::orgs::patch_org_current),
        )
        .route(
            "/api/v1/orgs/members",
            get(routes::orgs::get_org_members).post(routes::orgs::post_invite_member),
        )
        .route(
            "/api/v1/orgs/members/{id}",
            patch(routes::orgs::patch_org_member),
        )
        .route(
            "/api/v1/host-groups",
            get(routes::orgs::get_host_groups).post(routes::orgs::post_host_group),
        )
        .route(
            "/api/v1/host-groups/{id}",
            delete(routes::orgs::delete_host_group_handler),
        )
        .route(
            "/api/v1/enrollment-tokens",
            get(routes::fleet::get_enrollment_tokens).post(routes::fleet::post_enrollment_token),
        )
        .route(
            "/api/v1/enrollment-tokens/{id}",
            delete(routes::fleet::delete_enrollment_token),
        )
        .route("/api/v1/agents", get(routes::fleet::get_agents))
        .route(
            "/api/v1/agents/{id}",
            get(routes::fleet::get_agent_by_id).patch(routes::fleet::patch_agent_host_group),
        )
        .route(
            "/api/v1/agents/{id}/revoke",
            post(routes::fleet::post_revoke_agent),
        )
        .route(
            "/api/v1/policies",
            get(routes::policies::get_policies).post(routes::policies::post_policy),
        )
        .route(
            "/api/v1/policies/{id}",
            patch(routes::policies::patch_policy).delete(routes::policies::delete_policy_handler),
        )
        .route(
            "/api/v1/scans",
            get(routes::scans::get_scans).post(routes::scans::post_scan),
        )
        .route("/api/v1/scans/{id}", get(routes::scans::get_scan_by_id))
        .route(
            "/api/v1/compliance/history",
            get(routes::scans::get_compliance_history),
        )
        .route(
            "/api/v1/findings/compliance",
            get(routes::findings::get_compliance_findings),
        )
        .route(
            "/api/v1/findings/vulnerabilities",
            get(routes::findings::get_vulnerability_findings),
        )
        .route(
            "/api/v1/remediations",
            get(routes::remediations::get_remediations)
                .post(routes::remediations::post_remediation),
        )
        .route(
            "/api/v1/remediations/{id}/approve",
            post(routes::remediations::post_approve_remediation),
        )
        .route(
            "/api/v1/remediations/{id}/reject",
            post(routes::remediations::post_reject_remediation),
        )
        .route("/api/v1/audit-logs", get(routes::audit::get_audit_logs))
        .route("/api/v1/events/stream", get(sse::get_events_stream))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use aegis_database::OrgRole;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::spki::EncodePublicKey;
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use tower::ServiceExt;
    use utoipa::OpenApi;
    use uuid::Uuid;

    use super::*;
    use crate::http::openapi::ApiDoc;

    fn test_state() -> AppState {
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

    #[test]
    fn openapi_spec_contains_all_phase5_rest_paths() {
        let doc = ApiDoc::openapi();
        let expected_paths = [
            "/api/v1/health",
            "/api/v1/auth/login",
            "/api/v1/auth/refresh",
            "/api/v1/auth/logout",
            "/api/v1/auth/oidc/start",
            "/api/v1/auth/oidc/callback",
            "/api/v1/auth/me",
            "/api/v1/orgs/current",
            "/api/v1/orgs/members",
            "/api/v1/orgs/members/{id}",
            "/api/v1/host-groups",
            "/api/v1/host-groups/{id}",
            "/api/v1/enrollment-tokens",
            "/api/v1/enrollment-tokens/{id}",
            "/api/v1/agents",
            "/api/v1/agents/{id}",
            "/api/v1/agents/{id}/revoke",
            "/api/v1/policies",
            "/api/v1/policies/{id}",
            "/api/v1/scans",
            "/api/v1/scans/{id}",
            "/api/v1/compliance/history",
            "/api/v1/findings/compliance",
            "/api/v1/findings/vulnerabilities",
            "/api/v1/remediations",
            "/api/v1/remediations/{id}/approve",
            "/api/v1/remediations/{id}/reject",
            "/api/v1/audit-logs",
            "/api/v1/events/stream",
        ];
        for path in expected_paths {
            assert!(
                doc.paths.paths.contains_key(path),
                "missing OpenAPI path {path}"
            );
        }
    }

    #[tokio::test]
    async fn invalid_dto_returns_422_and_unauthenticated_returns_401() {
        let state = test_state();
        let (token, _) = state
            .jwt
            .issue_access_token(Uuid::new_v4(), Uuid::new_v4(), OrgRole::Admin, vec![])
            .unwrap();
        let app = build_router(state);

        let unauth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/agents")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        let invalid_policy_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/policies")
                    .header("authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"name":"p1","engine":"invalid_engine","target_type":"host","profile_id":"x","content_ref":"/tmp/a"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            invalid_policy_resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let empty_oidc_start_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/start?org_slug=")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            empty_oidc_start_resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let empty_oidc_cb_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/auth/oidc/callback?code=&state=")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            empty_oidc_cb_resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let state2 = test_state();
        let (operator_token, _) = state2
            .jwt
            .issue_access_token(Uuid::new_v4(), Uuid::new_v4(), OrgRole::Operator, vec![])
            .unwrap();
        let (owner_token, _) = state2
            .jwt
            .issue_access_token(Uuid::new_v4(), Uuid::new_v4(), OrgRole::Owner, vec![])
            .unwrap();
        let app2 = build_router(state2);

        let operator_audit_resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/v1/audit-logs")
                    .header("authorization", format!("Bearer {operator_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(operator_audit_resp.status(), StatusCode::FORBIDDEN);

        let invalid_oidc_cfg_resp = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/v1/orgs/current")
                    .header("authorization", format!("Bearer {owner_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"oidc_config":{"issuer_url":"not-a-url","client_id":""}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            invalid_oidc_cfg_resp.status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );

        let invalid_rem_kind = app2
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/remediations")
                    .header("authorization", format!("Bearer {operator_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        r#"{{"agent_id":"{}","kind":"shell","target_ref":"aegis.dry_run_noop","dry_run":true}}"#,
                        Uuid::new_v4()
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid_rem_kind.status(), StatusCode::UNPROCESSABLE_ENTITY);

        for bad_ref in ["-flag", "../etc/passwd", "foo;rm -rf /", "has space", ""] {
            let invalid_ref_resp = app2
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/remediations")
                        .header("authorization", format!("Bearer {operator_token}"))
                        .header("content-type", "application/json")
                        .body(Body::from(format!(
                            r#"{{"agent_id":"{}","kind":"builtin_fixer","target_ref":"{bad_ref}","dry_run":true}}"#,
                            Uuid::new_v4()
                        )))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                invalid_ref_resp.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "expected 422 for bad target_ref '{bad_ref}'"
            );
        }

        let operator_approve_resp = app2
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/remediations/{}/approve", Uuid::new_v4()))
                    .header("authorization", format!("Bearer {operator_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(operator_approve_resp.status(), StatusCode::FORBIDDEN);
    }
}
