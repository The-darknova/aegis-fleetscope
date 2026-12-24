use aegis_database::repos::auth::{
    insert_refresh_token, lookup_user_by_id, lookup_user_for_login, lookup_user_memberships,
    revoke_refresh_by_hash, rotate_refresh_token, RefreshRotationOutcome, UserMembershipRecord,
};
use aegis_database::repos::fleet::{insert_audit_log, NewAuditLog};
use aegis_database::{ActorType, OrgRole, PgPool, TenantContext};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use rand::RngCore;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::crypto::jwt::{JwtManager, ACCESS_TOKEN_TTL_SECS};
use crate::crypto::password::verify_password;
use crate::error::BackendError;

pub const REFRESH_TOKEN_TTL_DAYS: i64 = 30;

#[derive(Debug, Clone)]
pub struct IssuedSessionTokens {
    pub access_token: String,
    pub expires_in_secs: i64,
    pub refresh_token: String,
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub role: OrgRole,
    pub host_groups: Vec<Uuid>,
}

pub fn generate_opaque_refresh_token() -> (String, [u8; 32]) {
    let mut raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut raw);
    let token = URL_SAFE_NO_PAD.encode(raw);
    let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
    (token, hash)
}

pub fn hash_refresh_token(raw_token: &str) -> [u8; 32] {
    Sha256::digest(raw_token.as_bytes()).into()
}

pub fn select_membership(
    memberships: Vec<UserMembershipRecord>,
    org_slug: Option<&str>,
) -> Result<UserMembershipRecord, BackendError> {
    if memberships.is_empty() {
        return Err(BackendError::Forbidden(
            "user has no organization memberships".to_string(),
        ));
    }

    match org_slug {
        Some(slug) => memberships
            .into_iter()
            .find(|m| m.org_slug == slug)
            .ok_or_else(|| {
                BackendError::Forbidden(format!("user is not a member of organization '{slug}'"))
            }),
        None => Ok(memberships.into_iter().next().unwrap()),
    }
}

pub async fn issue_session_for_membership(
    pool: &PgPool,
    jwt: &JwtManager,
    user_id: Uuid,
    membership: &UserMembershipRecord,
    action: &str,
) -> Result<IssuedSessionTokens, BackendError> {
    let (access_token, _) = jwt.issue_access_token(
        user_id,
        membership.org_id,
        membership.role,
        membership.allowed_host_group_ids.clone(),
    )?;

    let (refresh_token, refresh_hash) = generate_opaque_refresh_token();
    let family_id = Uuid::new_v4();
    let expires_at = Utc::now() + Duration::days(REFRESH_TOKEN_TTL_DAYS);

    insert_refresh_token(
        pool,
        user_id,
        membership.org_id,
        &refresh_hash,
        family_id,
        expires_at,
    )
    .await?;

    let ctx = TenantContext::for_user(
        membership.org_id,
        user_id,
        membership.role,
        membership.allowed_host_group_ids.clone(),
    );
    insert_audit_log(
        pool,
        &ctx,
        &NewAuditLog {
            org_id: membership.org_id,
            actor_type: ActorType::User,
            actor_id: Some(user_id),
            action,
            resource_type: "session",
            resource_id: &family_id.to_string(),
            outcome: "success",
            ip_address: None,
            metadata: serde_json::json!({
                "role": membership.role.as_str(),
                "org_slug": membership.org_slug,
            }),
        },
    )
    .await?;

    Ok(IssuedSessionTokens {
        access_token,
        expires_in_secs: ACCESS_TOKEN_TTL_SECS,
        refresh_token,
        user_id,
        org_id: membership.org_id,
        role: membership.role,
        host_groups: membership.allowed_host_group_ids.clone(),
    })
}

pub async fn login_local(
    pool: &PgPool,
    jwt: &JwtManager,
    email: &str,
    password: &str,
    org_slug: Option<&str>,
) -> Result<IssuedSessionTokens, BackendError> {
    let canonical_email = email.trim().to_ascii_lowercase();
    let Some(user) = lookup_user_for_login(pool, &canonical_email).await? else {
        return Err(BackendError::Unauthorized(
            "invalid email or password".to_string(),
        ));
    };

    if !user.is_active || user.auth_provider != "local" {
        return Err(BackendError::Unauthorized(
            "invalid email or password".to_string(),
        ));
    }

    let Some(phc) = user.password_hash else {
        return Err(BackendError::Unauthorized(
            "invalid email or password".to_string(),
        ));
    };

    let valid = verify_password(password.to_string(), phc).await?;
    if !valid {
        return Err(BackendError::Unauthorized(
            "invalid email or password".to_string(),
        ));
    }

    let memberships = lookup_user_memberships(pool, user.user_id).await?;
    let selected = select_membership(memberships, org_slug)?;

    issue_session_for_membership(pool, jwt, user.user_id, &selected, "auth.login_local").await
}

pub async fn refresh_session(
    pool: &PgPool,
    jwt: &JwtManager,
    raw_refresh_token: &str,
) -> Result<IssuedSessionTokens, BackendError> {
    if raw_refresh_token.trim().is_empty() {
        return Err(BackendError::Unauthorized(
            "refresh_token is required".to_string(),
        ));
    }

    let old_hash = hash_refresh_token(raw_refresh_token);
    let (new_refresh_token, new_hash) = generate_opaque_refresh_token();
    let new_expires_at = Utc::now() + Duration::days(REFRESH_TOKEN_TTL_DAYS);

    match rotate_refresh_token(pool, &old_hash, &new_hash, new_expires_at).await? {
        RefreshRotationOutcome::NotFound | RefreshRotationOutcome::Expired => Err(
            BackendError::Unauthorized("invalid or expired refresh token".to_string()),
        ),
        RefreshRotationOutcome::Reused {
            user_id,
            org_id,
            family_id,
        } => {
            let ctx = TenantContext::for_system(org_id);
            let _ = insert_audit_log(
                pool,
                &ctx,
                &NewAuditLog {
                    org_id,
                    actor_type: ActorType::User,
                    actor_id: Some(user_id),
                    action: "auth.refresh_reuse_detected",
                    resource_type: "session_family",
                    resource_id: &family_id.to_string(),
                    outcome: "denied",
                    ip_address: None,
                    metadata: serde_json::json!({
                        "reason": "already-rotated refresh token presented; family revoked"
                    }),
                },
            )
            .await;
            Err(BackendError::Unauthorized(
                "refresh token reuse detected; session family revoked".to_string(),
            ))
        }
        RefreshRotationOutcome::Rotated {
            user_id,
            org_id,
            family_id: _,
        } => {
            let Some(user) = lookup_user_by_id(pool, user_id).await? else {
                return Err(BackendError::Unauthorized(
                    "user no longer exists".to_string(),
                ));
            };
            if !user.is_active {
                return Err(BackendError::Unauthorized(
                    "user account is disabled".to_string(),
                ));
            }

            let memberships = lookup_user_memberships(pool, user_id).await?;
            let membership = memberships
                .into_iter()
                .find(|m| m.org_id == org_id)
                .ok_or_else(|| {
                    BackendError::Forbidden(
                        "user is no longer a member of the active organization".to_string(),
                    )
                })?;

            let (access_token, _) = jwt.issue_access_token(
                user_id,
                org_id,
                membership.role,
                membership.allowed_host_group_ids.clone(),
            )?;

            Ok(IssuedSessionTokens {
                access_token,
                expires_in_secs: ACCESS_TOKEN_TTL_SECS,
                refresh_token: new_refresh_token,
                user_id,
                org_id,
                role: membership.role,
                host_groups: membership.allowed_host_group_ids,
            })
        }
    }
}

pub async fn logout_session(pool: &PgPool, raw_refresh_token: &str) -> Result<(), BackendError> {
    if raw_refresh_token.trim().is_empty() {
        return Ok(());
    }
    let hash = hash_refresh_token(raw_refresh_token);
    if let Some((user_id, org_id, family_id)) = revoke_refresh_by_hash(pool, &hash).await? {
        let ctx = TenantContext::for_system(org_id);
        let _ = insert_audit_log(
            pool,
            &ctx,
            &NewAuditLog {
                org_id,
                actor_type: ActorType::User,
                actor_id: Some(user_id),
                action: "auth.logout",
                resource_type: "session_family",
                resource_id: &family_id.to_string(),
                outcome: "success",
                ip_address: None,
                metadata: serde_json::json!({}),
            },
        )
        .await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_256bit_refresh_tokens_and_deterministic_sha256() {
        let (t1, h1) = generate_opaque_refresh_token();
        let (t2, h2) = generate_opaque_refresh_token();

        assert_ne!(t1, t2);
        assert_ne!(h1, h2);
        assert_eq!(hash_refresh_token(&t1), h1);
    }
}
