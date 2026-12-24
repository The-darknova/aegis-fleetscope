use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

use aegis_database::repos::auth::{
    lookup_org_oidc_config, lookup_user_for_login, upsert_oidc_user_and_membership,
};
use aegis_database::repos::fleet::{insert_audit_log, NewAuditLog};
use aegis_database::{ActorType, OrgRole, PgPool, TenantContext};
use chrono::{DateTime, Duration, Utc};
use openidconnect::core::{
    CoreAuthenticationFlow, CoreClient, CoreGenderClaim, CoreJweContentEncryptionAlgorithm,
    CoreJwsSigningAlgorithm, CoreProviderMetadata,
};
use openidconnect::{
    AdditionalClaims, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IdTokenClaims,
    IssuerUrl, Nonce, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::auth::local::{issue_session_for_membership, IssuedSessionTokens};
use crate::crypto::jwt::JwtManager;
use crate::error::BackendError;

const MAX_PENDING_OIDC_STATES: usize = 4096;
const OIDC_STATE_TTL_MINS: i64 = 10;

fn default_groups_claim() -> String {
    "groups".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcOrgConfig {
    pub issuer_url: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub redirect_url: Option<String>,
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    #[serde(default)]
    pub role_map: HashMap<String, String>,
    #[serde(default)]
    pub default_role: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicClaims {
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}

impl AdditionalClaims for DynamicClaims {}

type AegisIdTokenClaims = IdTokenClaims<DynamicClaims, CoreGenderClaim>;

#[derive(Debug, Clone)]
pub struct PendingOidcAuth {
    pub org_id: Uuid,
    pub org_slug: String,
    pub config: OidcOrgConfig,
    pub pkce_verifier: String,
    pub nonce: String,
    pub redirect_url: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Default)]
pub struct OidcStateStore {
    inner: Arc<RwLock<HashMap<String, PendingOidcAuth>>>,
}

impl OidcStateStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn insert(
        &self,
        state: String,
        pending: PendingOidcAuth,
    ) -> Result<(), BackendError> {
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        guard.retain(|_, v| v.expires_at > now);
        if guard.len() >= MAX_PENDING_OIDC_STATES {
            return Err(BackendError::Conflict(
                "too many pending OIDC login flows".to_string(),
            ));
        }
        guard.insert(state, pending);
        Ok(())
    }

    pub async fn take(&self, state: &str) -> Result<PendingOidcAuth, BackendError> {
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        let entry = guard.remove(state).ok_or_else(|| {
            BackendError::Unauthorized("unknown or already used OIDC state".to_string())
        })?;
        if entry.expires_at <= now {
            return Err(BackendError::Unauthorized(
                "OIDC authorization state expired".to_string(),
            ));
        }
        Ok(entry)
    }
}

pub fn build_oidc_http_client() -> Result<openidconnect::reqwest::Client, BackendError> {
    openidconnect::reqwest::ClientBuilder::new()
        .redirect(openidconnect::reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| BackendError::Internal(format!("failed to build OIDC HTTP client: {e}")))
}

pub fn extract_claim_groups(
    extra: &HashMap<String, serde_json::Value>,
    claim_name: &str,
) -> Vec<String> {
    let Some(val) = extra.get(claim_name) else {
        return Vec::new();
    };
    match val {
        serde_json::Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect(),
        serde_json::Value::String(s) => s
            .split([',', ' '])
            .filter(|part| !part.trim().is_empty())
            .map(|part| part.trim().to_string())
            .collect(),
        _ => Vec::new(),
    }
}

pub fn map_oidc_role(
    cfg: &OidcOrgConfig,
    claim_groups: &[String],
) -> Result<OrgRole, BackendError> {
    let mut best: Option<OrgRole> = None;
    for group in claim_groups {
        if let Some(mapped) = cfg.role_map.get(group) {
            if let Ok(role) = OrgRole::from_str(mapped) {
                best = Some(match best {
                    Some(prev) if prev.rank() >= role.rank() => prev,
                    _ => role,
                });
            }
        }
    }

    if let Some(role) = best {
        return Ok(role);
    }

    if let Some(ref default_str) = cfg.default_role {
        if let Ok(role) = OrgRole::from_str(default_str) {
            return Ok(role);
        }
    }

    Err(BackendError::Forbidden(
        "OIDC identity claims do not map to an authorized organization role".to_string(),
    ))
}

pub async fn start_oidc_login(
    pool: &PgPool,
    state_store: &OidcStateStore,
    org_slug: &str,
    default_redirect_url: &str,
) -> Result<(String, String), BackendError> {
    let org = lookup_org_oidc_config(pool, org_slug)
        .await?
        .ok_or_else(|| BackendError::NotFound(format!("organization '{org_slug}' not found")))?;

    let raw_cfg = org.oidc_config.ok_or_else(|| {
        BackendError::BadRequest(format!("OIDC is not configured for '{org_slug}'"))
    })?;
    let oidc_cfg: OidcOrgConfig = serde_json::from_value(raw_cfg)
        .map_err(|e| BackendError::BadRequest(format!("invalid organization oidc_config: {e}")))?;

    let redirect_url = oidc_cfg
        .redirect_url
        .clone()
        .unwrap_or_else(|| default_redirect_url.to_string());

    let http_client = build_oidc_http_client()?;
    let issuer = IssuerUrl::new(oidc_cfg.issuer_url.clone())
        .map_err(|e| BackendError::BadRequest(format!("invalid OIDC issuer_url: {e}")))?;

    let metadata = CoreProviderMetadata::discover_async(issuer, &http_client)
        .await
        .map_err(|e| BackendError::BadRequest(format!("OIDC discovery failed: {e}")))?;

    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(oidc_cfg.client_id.clone()),
        oidc_cfg.client_secret.clone().map(ClientSecret::new),
    )
    .set_redirect_uri(
        RedirectUrl::new(redirect_url.clone())
            .map_err(|e| BackendError::BadRequest(format!("invalid OIDC redirect_url: {e}")))?,
    );

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let mut auth_req = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(pkce_challenge);

    if oidc_cfg.scopes.is_empty() {
        auth_req = auth_req
            .add_scope(Scope::new("email".to_string()))
            .add_scope(Scope::new("profile".to_string()));
    } else {
        for s in &oidc_cfg.scopes {
            if s != "openid" {
                auth_req = auth_req.add_scope(Scope::new(s.clone()));
            }
        }
    }

    let (auth_url, csrf_state, nonce) = auth_req.url();
    let state_secret = csrf_state.secret().clone();

    state_store
        .insert(
            state_secret.clone(),
            PendingOidcAuth {
                org_id: org.org_id,
                org_slug: org.org_slug,
                config: oidc_cfg,
                pkce_verifier: pkce_verifier.secret().clone(),
                nonce: nonce.secret().clone(),
                redirect_url,
                expires_at: Utc::now() + Duration::minutes(OIDC_STATE_TTL_MINS),
            },
        )
        .await?;

    Ok((auth_url.to_string(), state_secret))
}

pub fn validate_oidc_org_config(raw: &serde_json::Value) -> Result<OidcOrgConfig, BackendError> {
    let cfg: OidcOrgConfig = serde_json::from_value(raw.clone())
        .map_err(|e| BackendError::Validation(format!("invalid oidc_config schema: {e}")))?;

    if cfg.issuer_url.trim().is_empty() {
        return Err(BackendError::Validation(
            "oidc_config.issuer_url must not be empty".to_string(),
        ));
    }
    let parsed_issuer = IssuerUrl::new(cfg.issuer_url.clone())
        .map_err(|e| BackendError::Validation(format!("invalid oidc_config.issuer_url: {e}")))?;
    if !matches!(parsed_issuer.url().scheme(), "https" | "http") {
        return Err(BackendError::Validation(
            "oidc_config.issuer_url must use http or https scheme".to_string(),
        ));
    }

    if cfg.client_id.trim().is_empty() {
        return Err(BackendError::Validation(
            "oidc_config.client_id must not be empty".to_string(),
        ));
    }

    if let Some(ref redirect) = cfg.redirect_url {
        RedirectUrl::new(redirect.clone()).map_err(|e| {
            BackendError::Validation(format!("invalid oidc_config.redirect_url: {e}"))
        })?;
    }

    for (claim_val, role_str) in &cfg.role_map {
        if claim_val.trim().is_empty() {
            return Err(BackendError::Validation(
                "oidc_config.role_map keys must not be empty".to_string(),
            ));
        }
        OrgRole::from_str(role_str).map_err(|_| {
            BackendError::Validation(format!("invalid role '{role_str}' in oidc_config.role_map"))
        })?;
    }

    if let Some(ref default_role) = cfg.default_role {
        OrgRole::from_str(default_role).map_err(|_| {
            BackendError::Validation(format!(
                "invalid default_role '{default_role}' in oidc_config"
            ))
        })?;
    }

    Ok(cfg)
}

async fn audit_oidc_failure(
    pool: &PgPool,
    org_id: Uuid,
    actor_id: Option<Uuid>,
    subject_or_email: &str,
    reason: &str,
) {
    let ctx = TenantContext::for_system(org_id);
    let _ = insert_audit_log(
        pool,
        &ctx,
        &NewAuditLog {
            org_id,
            actor_type: ActorType::User,
            actor_id,
            action: "auth.oidc_failed",
            resource_type: "oidc_session",
            resource_id: subject_or_email,
            outcome: "denied",
            ip_address: None,
            metadata: serde_json::json!({ "reason": reason }),
        },
    )
    .await;
}

pub async fn complete_oidc_login(
    pool: &PgPool,
    jwt: &JwtManager,
    state_store: &OidcStateStore,
    code: &str,
    state: &str,
) -> Result<IssuedSessionTokens, BackendError> {
    if code.trim().is_empty() || state.trim().is_empty() {
        return Err(BackendError::Validation(
            "code and state query parameters are required".to_string(),
        ));
    }

    let pending = state_store.take(state).await?;
    let http_client = build_oidc_http_client()?;

    let issuer = match IssuerUrl::new(pending.config.issuer_url.clone()) {
        Ok(i) => i,
        Err(e) => {
            audit_oidc_failure(pool, pending.org_id, None, state, "invalid_issuer_url").await;
            return Err(BackendError::BadRequest(format!(
                "invalid OIDC issuer_url: {e}"
            )));
        }
    };

    let metadata = match CoreProviderMetadata::discover_async(issuer, &http_client).await {
        Ok(m) => m,
        Err(e) => {
            audit_oidc_failure(pool, pending.org_id, None, state, "discovery_failed").await;
            return Err(BackendError::BadRequest(format!(
                "OIDC discovery failed: {e}"
            )));
        }
    };

    let redirect = match RedirectUrl::new(pending.redirect_url.clone()) {
        Ok(r) => r,
        Err(e) => {
            audit_oidc_failure(pool, pending.org_id, None, state, "invalid_redirect_url").await;
            return Err(BackendError::BadRequest(format!(
                "invalid OIDC redirect_url: {e}"
            )));
        }
    };

    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(pending.config.client_id.clone()),
        pending.config.client_secret.clone().map(ClientSecret::new),
    )
    .set_redirect_uri(redirect);

    let exchange_req = match client.exchange_code(AuthorizationCode::new(code.to_string())) {
        Ok(req) => req,
        Err(e) => {
            audit_oidc_failure(
                pool,
                pending.org_id,
                None,
                state,
                "token_endpoint_config_error",
            )
            .await;
            return Err(BackendError::Unauthorized(format!(
                "OIDC token endpoint config error: {e}"
            )));
        }
    };

    let token_response = match exchange_req
        .set_pkce_verifier(PkceCodeVerifier::new(pending.pkce_verifier))
        .request_async(&http_client)
        .await
    {
        Ok(resp) => resp,
        Err(e) => {
            audit_oidc_failure(pool, pending.org_id, None, state, "code_exchange_failed").await;
            return Err(BackendError::Unauthorized(format!(
                "OIDC code exchange failed: {e}"
            )));
        }
    };

    let Some(id_token_raw) = token_response.id_token() else {
        audit_oidc_failure(pool, pending.org_id, None, state, "missing_id_token").await;
        return Err(BackendError::Unauthorized(
            "OIDC provider did not return an id_token".to_string(),
        ));
    };

    // Re-parse id_token with DynamicClaims so custom groups/roles claims are accessible after verification.
    let serialized_jwt = id_token_raw.to_string();
    let typed_id_token: openidconnect::IdToken<
        DynamicClaims,
        CoreGenderClaim,
        CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm,
    > = match serde_json::from_value(serde_json::Value::String(serialized_jwt)) {
        Ok(tok) => tok,
        Err(e) => {
            audit_oidc_failure(pool, pending.org_id, None, state, "malformed_id_token").await;
            return Err(BackendError::Unauthorized(format!(
                "malformed OIDC id_token: {e}"
            )));
        }
    };

    let verifier = client.id_token_verifier();
    let claims: &AegisIdTokenClaims =
        match typed_id_token.claims(&verifier, &Nonce::new(pending.nonce)) {
            Ok(c) => c,
            Err(e) => {
                audit_oidc_failure(
                    pool,
                    pending.org_id,
                    None,
                    state,
                    "id_token_verification_failed",
                )
                .await;
                return Err(BackendError::Unauthorized(format!(
                    "OIDC id_token verification failed: {e}"
                )));
            }
        };

    let subject = claims.subject().as_str().to_string();
    let Some(email) = claims
        .email()
        .map(|e| e.as_str().trim().to_ascii_lowercase())
    else {
        audit_oidc_failure(pool, pending.org_id, None, &subject, "missing_email_claim").await;
        return Err(BackendError::Unauthorized(
            "OIDC id_token missing required email claim".to_string(),
        ));
    };

    if claims.email_verified() != Some(true) {
        audit_oidc_failure(pool, pending.org_id, None, &email, "email_not_verified").await;
        return Err(BackendError::Unauthorized(
            "OIDC email claim must be verified".to_string(),
        ));
    }

    let display_name = claims
        .name()
        .and_then(|n| n.get(None))
        .map(|s| s.as_str().to_string())
        .unwrap_or_else(|| email.clone());

    let groups = extract_claim_groups(
        &claims.additional_claims().extra,
        &pending.config.groups_claim,
    );
    let role = match map_oidc_role(&pending.config, &groups) {
        Ok(r) => r,
        Err(err) => {
            audit_oidc_failure(pool, pending.org_id, None, &email, "unmapped_oidc_role").await;
            return Err(err);
        }
    };

    let membership = match upsert_oidc_user_and_membership(
        pool,
        pending.org_id,
        &email,
        &display_name,
        &pending.config.issuer_url,
        &subject,
        role,
    )
    .await
    {
        Ok(m) => m,
        Err(err) => {
            audit_oidc_failure(
                pool,
                pending.org_id,
                None,
                &email,
                "user_upsert_or_conflict_denied",
            )
            .await;
            return Err(err.into());
        }
    };

    let user = lookup_user_for_login(pool, &email)
        .await?
        .ok_or_else(|| BackendError::Internal("OIDC user vanished after upsert".to_string()))?;

    issue_session_for_membership(pool, jwt, user.user_id, &membership, "auth.login_oidc").await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_oidc_group_claims_to_highest_org_role_and_fails_closed() {
        let mut role_map = HashMap::new();
        role_map.insert("sec-auditors".to_string(), "auditor".to_string());
        role_map.insert("sec-admins".to_string(), "admin".to_string());
        role_map.insert("sec-owners".to_string(), "owner".to_string());

        let cfg = OidcOrgConfig {
            issuer_url: "https://idp.example.com".to_string(),
            client_id: "aegis".to_string(),
            client_secret: None,
            redirect_url: None,
            groups_claim: "groups".to_string(),
            role_map,
            default_role: None,
            scopes: vec![],
        };

        let mut extra = HashMap::new();
        extra.insert(
            "groups".to_string(),
            serde_json::json!(["sec-auditors", "sec-admins"]),
        );
        let groups = extract_claim_groups(&extra, &cfg.groups_claim);
        assert_eq!(map_oidc_role(&cfg, &groups).unwrap(), OrgRole::Admin);

        // Unmapped group with no default_role fails closed
        let unmapped = vec!["random-group".to_string()];
        assert!(matches!(
            map_oidc_role(&cfg, &unmapped),
            Err(BackendError::Forbidden(_))
        ));
    }

    #[test]
    fn validates_oidc_org_config_rejects_bad_urls_empty_client_and_bad_roles() {
        let valid = serde_json::json!({
            "issuer_url": "https://idp.example.com",
            "client_id": "aegis-web",
            "role_map": { "admins": "admin" },
            "default_role": "auditor"
        });
        assert!(validate_oidc_org_config(&valid).is_ok());

        let bad_url = serde_json::json!({
            "issuer_url": "ftp://idp.example.com",
            "client_id": "aegis-web"
        });
        assert!(matches!(
            validate_oidc_org_config(&bad_url),
            Err(BackendError::Validation(_))
        ));

        let bad_role = serde_json::json!({
            "issuer_url": "https://idp.example.com",
            "client_id": "aegis-web",
            "role_map": { "admins": "superadmin" }
        });
        assert!(matches!(
            validate_oidc_org_config(&bad_role),
            Err(BackendError::Validation(_))
        ));
    }

    #[tokio::test]
    async fn oidc_state_store_prevents_replay_and_expiry() {
        let store = OidcStateStore::new();
        let cfg = OidcOrgConfig {
            issuer_url: "https://idp.example.com".to_string(),
            client_id: "aegis".to_string(),
            client_secret: None,
            redirect_url: None,
            groups_claim: "groups".to_string(),
            role_map: HashMap::new(),
            default_role: Some("auditor".to_string()),
            scopes: vec![],
        };

        store
            .insert(
                "state-1".to_string(),
                PendingOidcAuth {
                    org_id: Uuid::new_v4(),
                    org_slug: "acme".to_string(),
                    config: cfg.clone(),
                    pkce_verifier: "v1".to_string(),
                    nonce: "n1".to_string(),
                    redirect_url: "https://localhost/cb".to_string(),
                    expires_at: Utc::now() + Duration::minutes(5),
                },
            )
            .await
            .unwrap();

        assert!(store.take("state-1").await.is_ok());
        // Replay must fail
        assert!(matches!(
            store.take("state-1").await,
            Err(BackendError::Unauthorized(_))
        ));

        // Expired state must fail
        store
            .insert(
                "state-expired".to_string(),
                PendingOidcAuth {
                    org_id: Uuid::new_v4(),
                    org_slug: "acme".to_string(),
                    config: cfg,
                    pkce_verifier: "v2".to_string(),
                    nonce: "n2".to_string(),
                    redirect_url: "https://localhost/cb".to_string(),
                    expires_at: Utc::now() - Duration::seconds(5),
                },
            )
            .await
            .unwrap();
        assert!(matches!(
            store.take("state-expired").await,
            Err(BackendError::Unauthorized(_))
        ));
    }
}
