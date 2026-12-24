use aegis_database::{OrgRole, TenantContext};
use uuid::Uuid;

use crate::error::BackendError;

pub trait RoleRequirement: Send + Sync + 'static {
    const MIN_ROLE: OrgRole;
}

#[derive(Debug, Clone, Copy)]
pub struct Owner;
impl RoleRequirement for Owner {
    const MIN_ROLE: OrgRole = OrgRole::Owner;
}

#[derive(Debug, Clone, Copy)]
pub struct Admin;
impl RoleRequirement for Admin {
    const MIN_ROLE: OrgRole = OrgRole::Admin;
}

#[derive(Debug, Clone, Copy)]
pub struct Operator;
impl RoleRequirement for Operator {
    const MIN_ROLE: OrgRole = OrgRole::Operator;
}

#[derive(Debug, Clone, Copy)]
pub struct Auditor;
impl RoleRequirement for Auditor {
    const MIN_ROLE: OrgRole = OrgRole::Auditor;
}

pub fn ensure_role(actual: OrgRole, required: OrgRole) -> Result<(), BackendError> {
    if actual.has_at_least(required) {
        Ok(())
    } else {
        Err(BackendError::Forbidden(format!(
            "requires at least '{}' role (current: '{}')",
            required.as_str(),
            actual.as_str()
        )))
    }
}

pub fn ensure_host_group_access(
    ctx: &TenantContext,
    host_group_id: Option<Uuid>,
) -> Result<(), BackendError> {
    if ctx.allows_host_group(host_group_id) {
        Ok(())
    } else {
        Err(BackendError::Forbidden(
            "access denied for target host group scope".to_string(),
        ))
    }
}

pub fn ensure_can_manage_member_role(
    actor_role: OrgRole,
    target_current_role: Option<OrgRole>,
    requested_role: OrgRole,
) -> Result<(), BackendError> {
    ensure_role(actor_role, OrgRole::Admin)?;
    if requested_role == OrgRole::Owner && actor_role != OrgRole::Owner {
        return Err(BackendError::Forbidden(
            "only an owner may grant the owner role".to_string(),
        ));
    }
    if target_current_role == Some(OrgRole::Owner) && actor_role != OrgRole::Owner {
        return Err(BackendError::Forbidden(
            "only an owner may modify an owner membership".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_role_hierarchy_and_owner_only_escalation() {
        assert!(ensure_role(OrgRole::Owner, OrgRole::Admin).is_ok());
        assert!(ensure_role(OrgRole::Admin, OrgRole::Operator).is_ok());
        assert!(ensure_role(OrgRole::Operator, OrgRole::Auditor).is_ok());
        assert!(matches!(
            ensure_role(OrgRole::Auditor, OrgRole::Operator),
            Err(BackendError::Forbidden(_))
        ));
        assert!(matches!(
            ensure_role(OrgRole::Operator, OrgRole::Admin),
            Err(BackendError::Forbidden(_))
        ));

        // Admin cannot grant or modify Owner
        assert!(matches!(
            ensure_can_manage_member_role(OrgRole::Admin, None, OrgRole::Owner),
            Err(BackendError::Forbidden(_))
        ));
        assert!(matches!(
            ensure_can_manage_member_role(OrgRole::Admin, Some(OrgRole::Owner), OrgRole::Admin),
            Err(BackendError::Forbidden(_))
        ));
        assert!(ensure_can_manage_member_role(OrgRole::Admin, None, OrgRole::Admin).is_ok());
        assert!(ensure_can_manage_member_role(OrgRole::Owner, None, OrgRole::Owner).is_ok());
    }

    #[test]
    fn enforces_host_group_scope() {
        let org_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let g1 = Uuid::new_v4();
        let g2 = Uuid::new_v4();

        let scoped = TenantContext::for_user(org_id, user_id, OrgRole::Operator, vec![g1]);
        assert!(ensure_host_group_access(&scoped, Some(g1)).is_ok());
        assert!(matches!(
            ensure_host_group_access(&scoped, Some(g2)),
            Err(BackendError::Forbidden(_))
        ));
        assert!(matches!(
            ensure_host_group_access(&scoped, None),
            Err(BackendError::Forbidden(_))
        ));
    }
}
