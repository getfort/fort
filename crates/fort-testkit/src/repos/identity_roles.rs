//! Roles, bindings, admin holders and Slack links: the write paths `IdentityRepo` delegates here.

use fort_core::PrincipalId;
use fort_core::identity::{RoleName, Scope, SlackTeamId, SlackUserId};
use fort_core::ledger::SystemRecord;
use fort_store::StoreError;
use fort_store::types::{
    AdminHolders, BindOutcome, Binding, BindingSubject, NewBinding, OrgId, Role, TimestampMs,
};

use super::State;

fn role_key(org: &OrgId, name: &RoleName) -> (OrgId, String) {
    (org.clone(), name.as_str().to_owned())
}

impl State {
    pub(crate) fn put_role(&mut self, org: &OrgId, r: &Role) -> Result<(), StoreError> {
        let builtin = self
            .roles
            .get(&role_key(org, &r.name))
            .is_some_and(|x| x.builtin);
        if r.builtin || builtin {
            return Err(StoreError::Constraint("roles_builtin"));
        }
        self.roles.insert(role_key(org, &r.name), r.clone());
        Ok(())
    }

    pub(crate) fn delete_role(&mut self, org: &OrgId, name: &RoleName) -> Result<(), StoreError> {
        let role = self
            .roles
            .get(&role_key(org, name))
            .ok_or(StoreError::NotFound)?;
        if role.builtin {
            return Err(StoreError::Constraint("roles_builtin"));
        }
        if self
            .bindings
            .values()
            .any(|b| &b.org_id == org && &b.role == name)
        {
            return Err(StoreError::Constraint("role_bindings_role"));
        }
        self.roles.remove(&role_key(org, name));
        Ok(())
    }

    pub(crate) fn insert_binding(&mut self, b: &NewBinding) -> Result<BindOutcome, StoreError> {
        let same = self.bindings.values().find(|x| {
            x.org_id == b.org_id && x.role == b.role && x.scope == b.scope && x.subject == b.subject
        });
        if let Some(x) = same {
            return Ok(BindOutcome::Existing(x.clone()));
        }
        if !self.roles.contains_key(&role_key(&b.org_id, &b.role)) {
            return Err(StoreError::Constraint("role_bindings_role_fk"));
        }
        if let BindingSubject::Principal { id, .. } = &b.subject
            && !self.principals.contains_key(id)
        {
            return Err(StoreError::Constraint("role_bindings_principal"));
        }
        if let Scope::Project(p) = &b.scope
            && !self.projects.contains_key(p)
        {
            return Err(StoreError::Constraint("role_bindings_project"));
        }
        if self.bindings.contains_key(&b.id) {
            return Err(StoreError::Constraint("role_bindings_pkey"));
        }
        let binding = Binding {
            id: b.id,
            org_id: b.org_id.clone(),
            role: b.role.clone(),
            scope: b.scope,
            subject: b.subject.clone(),
            created_at: b.now,
            created_by: b.created_by.clone(),
        };
        self.bindings.insert(b.id, binding.clone());
        Ok(BindOutcome::Created(binding))
    }

    pub(crate) fn sync_builtins(
        &mut self,
        org: &OrgId,
        cat: &[Role],
        rec: &impl Fn(&Role) -> SystemRecord,
    ) -> u32 {
        let mut changed = 0u32;
        for r in cat {
            let want = Role {
                builtin: true,
                ..r.clone()
            };
            if self.roles.get(&role_key(org, &r.name)) != Some(&want) {
                self.roles.insert(role_key(org, &r.name), want);
                self.outbox([rec(r)]);
                changed = changed.saturating_add(1);
            }
        }
        changed
    }

    pub(crate) fn admin_holders(&self, org: &OrgId, seen_after: TimestampMs) -> AdminHolders {
        let enabled = |id: &PrincipalId| {
            self.principals
                .get(id)
                .is_some_and(|p| p.disabled_at.is_none())
        };
        let admin = self
            .bindings
            .values()
            .filter(|b| &b.org_id == org && b.role.as_str() == "admin" && b.scope == Scope::Global);
        let mut out = AdminHolders {
            principals: vec![],
            groups: vec![],
        };
        for b in admin {
            match &b.subject {
                BindingSubject::Principal { id, .. } if enabled(id) => out.principals.push(*id),
                BindingSubject::Principal { .. } => {}
                BindingSubject::Group(g) => {
                    let members = self.principals.values().filter(|p| {
                        enabled(&p.id)
                            && p.groups.contains(g)
                            && p.groups_observed_at.is_some_and(|t| t > seen_after)
                    });
                    out.groups
                        .push((g.clone(), members.map(|p| p.id).collect()));
                }
            }
        }
        out
    }

    pub(crate) fn link_slack(
        &mut self,
        id: &PrincipalId,
        t: &SlackTeamId,
        u: &SlackUserId,
    ) -> Result<(), StoreError> {
        if !self.principals.contains_key(id) {
            return Err(StoreError::NotFound);
        }
        let key = (t.clone(), u.clone());
        if self.slack.get(&key).is_some_and(|p| p != id) {
            return Err(StoreError::Constraint("slack_links_user"));
        }
        self.slack.retain(|_, p| p != id);
        self.slack.insert(key, *id);
        Ok(())
    }
}
