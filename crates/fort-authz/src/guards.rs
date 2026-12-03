//! Last-admin protection (design/05 §3.8, RBAC-007) and anti-escalation (§3.9, RBAC-008, R64).
//! Each guard decides one change; making two changes atomic is the caller's identity write lock
//! (M07e).

use std::collections::BTreeSet;
use std::time::Duration;

use fort_core::identity::{
    BindingId, Caller, CallerPrincipal, GroupKey, Permission, PrincipalKind, RoleName, Scope,
};
use fort_core::{OrgId, PrincipalId, TimestampMs};
use fort_store::repos::IdentityRepo;
use fort_store::types::{BindingFilter, BindingSubject};
use fort_warden_policy::authz_ir::{AuthzIr, Subject};

use crate::authorizer::{Authorizer, AuthzError};
use crate::catalogue::{ADMIN, granted_at};
use crate::targets::GLOBAL_PROBE;

/// A change that could remove the last global admin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminChange {
    /// `UnbindRole`.
    Unbind(BindingId),
    /// `DisablePrincipal`.
    Disable(PrincipalId),
    /// `DeleteServiceAccount`.
    DeleteServiceAccount(PrincipalId),
}

/// Refuses `change` with `LastAdmin` if nobody would hold `admin` globally afterwards. Holders
/// are the enabled principals bound directly, and the bound groups with an enabled member seen
/// within `group_seen_within` (\[decision\] 5). A store error is `Store` (fail closed).
pub async fn last_admin(
    repo: &dyn IdentityRepo,
    org: &OrgId,
    change: &AdminChange,
    now: TimestampMs,
    group_seen_within: Duration,
) -> Result<(), AuthzError> {
    let admin = RoleName::new(ADMIN).map_err(|_| AuthzError::Store)?;
    let filter = BindingFilter {
        org: org.clone(),
        subject: None,
        role: Some(admin),
        scope: Some(Scope::Global),
    };
    let bindings = repo
        .list_bindings(&filter)
        .await
        .map_err(|_| AuthzError::Store)?;
    let holders = repo
        .admin_holders(org, now.saturating_sub(group_seen_within))
        .await
        .map_err(|_| AuthzError::Store)?;
    let (unbound, gone) = match change {
        AdminChange::Unbind(id) => match bindings.iter().find(|b| b.id == *id) {
            Some(b) => (Some(&b.subject), None),
            // Not a global admin binding: it cannot remove an admin.
            None => return Ok(()),
        },
        AdminChange::Disable(p) | AdminChange::DeleteServiceAccount(p) => (None, Some(*p)),
    };
    let direct_left = holders.principals.iter().any(|p| {
        Some(*p) != gone
            && !matches!(unbound, Some(BindingSubject::Principal { id, .. }) if id == p)
    });
    let group_left = holders.groups.iter().any(|(g, members)| {
        !matches!(unbound, Some(BindingSubject::Group(u)) if u == g)
            && members.iter().any(|m| Some(*m) != gone)
    });
    if direct_left || group_left {
        Ok(())
    } else {
        Err(AuthzError::LastAdmin)
    }
}

/// `BindRole{role, scope}`: the caller must hold, at `scope`, every permission the binding
/// grants there (`granted_at`). The reserved probe project is no scope, for anyone:
/// `InvalidRole("reserved_scope")`.
pub fn bind_role(
    authz: &Authorizer,
    caller: &Caller,
    perms: &BTreeSet<Permission>,
    scope: &Scope,
) -> Result<(), AuthzError> {
    if *scope == Scope::Project(GLOBAL_PROBE) {
        return Err(AuthzError::InvalidRole("reserved_scope"));
    }
    require(
        authz,
        caller,
        granted_at(perms, scope).into_iter().map(|p| (p, *scope)),
    )
}

/// `PutRole`: the caller must hold, globally, every permission being added.
pub fn put_role(
    authz: &Authorizer,
    caller: &Caller,
    added: &BTreeSet<Permission>,
) -> Result<(), AuthzError> {
    require(authz, caller, added.iter().map(|p| (*p, Scope::Global)))
}

/// The principal an `IssueToken` or `EnablePrincipal` hands power out for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetPrincipal {
    /// Its id.
    pub id: PrincipalId,
    /// Its kind.
    pub kind: PrincipalKind,
    /// For a user, the groups last seen in its tokens.
    pub last_groups: Vec<GroupKey>,
}

/// What a target holds through its bindings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TargetGrants {
    /// Every `(permission, scope)` it holds.
    pub grants: BTreeSet<(Permission, Scope)>,
    /// The roles of its bindings, sorted (`target_roles`, design/04 §2.3).
    pub roles: Vec<RoleName>,
}

/// The target's grants: its direct bindings, plus for a user the group bindings of its last-seen
/// groups. Each binding contributes what it grants at its scope; a binding to a deleted project
/// contributes nothing.
pub fn target_grants(snapshot: &AuthzIr, target: &TargetPrincipal) -> TargetGrants {
    let user = target.kind == PrincipalKind::User;
    let mut out = TargetGrants::default();
    let mut roles = BTreeSet::new();
    for b in &snapshot.bindings {
        let matches = match &b.subject {
            Subject::User(id) => target.kind.is_human() && *id == target.id,
            Subject::ServiceAccount(id) => {
                target.kind == PrincipalKind::ServiceAccount && *id == target.id
            }
            Subject::Group(g) => user && target.last_groups.contains(g),
        };
        let stale = matches!(&b.scope, Scope::Project(p) if !snapshot.projects.contains(p));
        if !matches || stale {
            continue;
        }
        roles.insert(b.role.clone());
        if let Some(perms) = snapshot.roles.get(&b.role) {
            out.grants.extend(
                granted_at(perms, &b.scope)
                    .into_iter()
                    .map(|p| (p, b.scope)),
            );
        }
    }
    out.roles = roles.into_iter().collect();
    out
}

/// `IssueToken` and `EnablePrincipal`: the caller must hold every grant of the target (R64).
///
/// `grants` come from the stored snapshot, but the active set decides what the target can do.
/// After a failed rebuild the two differ (a removed permission may still be active), so while
/// the authoriser is degraded every non-exempt handout is refused (fail closed).
pub fn hand_out(
    authz: &Authorizer,
    caller: &Caller,
    grants: &TargetGrants,
) -> Result<(), AuthzError> {
    if exempt(authz, caller) {
        return Ok(());
    }
    if authz.degraded() {
        return Err(AuthzError::Escalation);
    }
    require(authz, caller, grants.grants.iter().copied())
}

/// Break-glass and a holder of `system:admin` globally.
fn exempt(authz: &Authorizer, caller: &Caller) -> bool {
    caller.principal == CallerPrincipal::BreakGlass
        || authz.holds_at(caller, Permission::SystemAdmin, &Scope::Global)
}

/// Exempt callers pass; anyone else must hold every pair, or the change is `Escalation`.
fn require(
    authz: &Authorizer,
    caller: &Caller,
    pairs: impl IntoIterator<Item = (Permission, Scope)>,
) -> Result<(), AuthzError> {
    if exempt(authz, caller) || authz.missing_at(caller, pairs).is_empty() {
        Ok(())
    } else {
        Err(AuthzError::Escalation)
    }
}

#[cfg(test)]
#[path = "guards_tests.rs"]
mod tests;
