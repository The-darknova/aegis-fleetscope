use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::error::DatabaseError;

/// Fixed RBAC roles within an organization, ordered from least to most privileged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgRole {
    Auditor,
    Operator,
    Admin,
    Owner,
}

impl OrgRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auditor => "auditor",
            Self::Operator => "operator",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }

    pub const fn rank(self) -> u8 {
        match self {
            Self::Auditor => 1,
            Self::Operator => 2,
            Self::Admin => 3,
            Self::Owner => 4,
        }
    }

    pub const fn has_at_least(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }
}

impl fmt::Display for OrgRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OrgRole {
    type Err = DatabaseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auditor" => Ok(Self::Auditor),
            "operator" => Ok(Self::Operator),
            "admin" => Ok(Self::Admin),
            "owner" => Ok(Self::Owner),
            other => Err(DatabaseError::InvalidRole(other.to_string())),
        }
    }
}

/// Type of authenticated principal bound to a TenantContext.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorType {
    User,
    Agent,
    System,
}

impl ActorType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Agent => "agent",
            Self::System => "system",
        }
    }
}

impl fmt::Display for ActorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ActorType {
    type Err = DatabaseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "user" => Ok(Self::User),
            "agent" => Ok(Self::Agent),
            "system" => Ok(Self::System),
            other => Err(DatabaseError::InvalidActorType(other.to_string())),
        }
    }
}

/// Mandatory tenant context required for all RLS-scoped database transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantContext {
    pub org_id: Uuid,
    pub actor_id: Option<Uuid>,
    pub actor_type: ActorType,
    pub role: OrgRole,
    /// Empty list indicates unrestricted access across all host groups in the org.
    pub allowed_host_group_ids: Vec<Uuid>,
}

impl TenantContext {
    pub fn new(
        org_id: Uuid,
        actor_id: Option<Uuid>,
        actor_type: ActorType,
        role: OrgRole,
        allowed_host_group_ids: Vec<Uuid>,
    ) -> Self {
        Self {
            org_id,
            actor_id,
            actor_type,
            role,
            allowed_host_group_ids,
        }
    }

    pub fn for_user(
        org_id: Uuid,
        user_id: Uuid,
        role: OrgRole,
        allowed_host_group_ids: Vec<Uuid>,
    ) -> Self {
        Self::new(
            org_id,
            Some(user_id),
            ActorType::User,
            role,
            allowed_host_group_ids,
        )
    }

    pub fn for_agent(org_id: Uuid, agent_id: Uuid) -> Self {
        Self::new(
            org_id,
            Some(agent_id),
            ActorType::Agent,
            OrgRole::Operator,
            Vec::new(),
        )
    }

    pub fn for_system(org_id: Uuid) -> Self {
        Self::new(org_id, None, ActorType::System, OrgRole::Owner, Vec::new())
    }

    pub fn allows_host_group(&self, host_group_id: Option<Uuid>) -> bool {
        if self.allowed_host_group_ids.is_empty() {
            return true;
        }
        host_group_id.is_some_and(|id| self.allowed_host_group_ids.contains(&id))
    }
}

pub type TenantBoxFuture<'a, T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>;

/// Executes a closure inside a PostgreSQL transaction with transaction-local
/// `app.current_org_id` set for Row-Level Security enforcement.
pub async fn with_tenant_tx<F, T, E>(pool: &PgPool, ctx: &TenantContext, f: F) -> Result<T, E>
where
    F: for<'tx> FnOnce(&'tx mut Transaction<'static, Postgres>) -> TenantBoxFuture<'tx, T, E>,
    E: From<sqlx::Error>,
{
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.current_org_id', $1, true)")
        .bind(ctx.org_id.to_string())
        .execute(&mut *tx)
        .await?;

    let result = f(&mut tx).await;
    match result {
        Ok(value) => {
            tx.commit().await?;
            Ok(value)
        }
        Err(err) => {
            if let Err(rollback_err) = tx.rollback().await {
                tracing::warn!(
                    org_id = %ctx.org_id,
                    error = %rollback_err,
                    "failed to roll back tenant transaction"
                );
            }
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn org_role_ordering_and_parsing() {
        assert!(OrgRole::Owner.has_at_least(OrgRole::Admin));
        assert!(OrgRole::Admin.has_at_least(OrgRole::Operator));
        assert!(OrgRole::Operator.has_at_least(OrgRole::Auditor));
        assert!(!OrgRole::Auditor.has_at_least(OrgRole::Operator));
        assert!(!OrgRole::Admin.has_at_least(OrgRole::Owner));

        for role in [
            OrgRole::Auditor,
            OrgRole::Operator,
            OrgRole::Admin,
            OrgRole::Owner,
        ] {
            let parsed = OrgRole::from_str(role.as_str()).expect("valid role");
            assert_eq!(parsed, role);
            assert_eq!(role.to_string(), role.as_str());
        }

        assert!(OrgRole::from_str("superadmin").is_err());
    }

    #[test]
    fn actor_type_parsing() {
        for actor in [ActorType::User, ActorType::Agent, ActorType::System] {
            let parsed = ActorType::from_str(actor.as_str()).expect("valid actor type");
            assert_eq!(parsed, actor);
            assert_eq!(actor.to_string(), actor.as_str());
        }
        assert!(ActorType::from_str("unknown").is_err());
    }

    #[test]
    fn tenant_context_host_group_scoping() {
        let org_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let g1 = Uuid::new_v4();
        let g2 = Uuid::new_v4();

        let unrestricted = TenantContext::for_user(org_id, user_id, OrgRole::Admin, vec![]);
        assert!(unrestricted.allows_host_group(None));
        assert!(unrestricted.allows_host_group(Some(g1)));

        let scoped = TenantContext::for_user(org_id, user_id, OrgRole::Operator, vec![g1]);
        assert!(!scoped.allows_host_group(None));
        assert!(scoped.allows_host_group(Some(g1)));
        assert!(!scoped.allows_host_group(Some(g2)));

        let agent_ctx = TenantContext::for_agent(org_id, user_id);
        assert_eq!(agent_ctx.actor_type, ActorType::Agent);
        assert_eq!(agent_ctx.actor_id, Some(user_id));
        assert!(agent_ctx.allows_host_group(Some(g2)));
    }
}
