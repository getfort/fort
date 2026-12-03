//! Custom roles: list, put and delete (design/05 §2.12, RBAC-001, RBAC-008, RBAC-011).

use std::collections::BTreeSet;

use fort_core::identity::{Caller, RoleName};
use fort_store::types::{BindingFilter, Role};

use fort_store::StoreError;

use super::{After, IdentityService, Res, ServiceError};
use crate::catalogue::{check_custom_role, check_role_change, parse_permissions};
use crate::guards;

impl IdentityService {
    /// Every role, by name.
    pub async fn list_roles(&self) -> Res<Vec<Role>> {
        Ok(self.d.repo.list_roles(&self.d.org).await?)
    }

    /// `PutRole`: catalogue permissions only (`agents:*` expands), not a built-in or reserved
    /// name, at most 100 custom roles; the caller must hold every permission added (RBAC-008).
    pub async fn put_role(
        &self,
        caller: &Caller,
        name: &str,
        description: &str,
        permissions: &[String],
    ) -> Res<Role> {
        self.put_role_with(caller, name, description, permissions, false)
            .await
    }

    /// `PutRole` with `create_only` (M25d): when the role exists nothing is written and the
    /// answer is `AlreadyExists`. The check sits inside the same locked step as the write, so a
    /// concurrent creator and this call cannot both win and an existing role is never replaced.
    pub async fn put_role_if_absent(
        &self,
        caller: &Caller,
        name: &str,
        description: &str,
        permissions: &[String],
    ) -> Res<Role> {
        self.put_role_with(caller, name, description, permissions, true)
            .await
    }

    async fn put_role_with(
        &self,
        caller: &Caller,
        name: &str,
        description: &str,
        permissions: &[String],
        create_only: bool,
    ) -> Res<Role> {
        let name = RoleName::new(name).map_err(|_| ServiceError::Invalid {
            field: "role.name",
            reason: "invalid_name",
        })?;
        check_role_change(&name)?;
        let perms = parse_permissions(permissions)?;
        self.mutate(async || {
            let roles = self.d.repo.list_roles(&self.d.org).await?;
            let previous = roles.iter().find(|r| r.name == name);
            if create_only && previous.is_some() {
                return Err(ServiceError::AlreadyExists);
            }
            let others = roles
                .iter()
                .filter(|r| !r.builtin && r.name != name)
                .count();
            check_custom_role(&name, description, &perms, others)?;
            let before: BTreeSet<_> = previous
                .iter()
                .flat_map(|r| r.permissions.iter().copied())
                .collect();
            let added: BTreeSet<_> = perms.difference(&before).copied().collect();
            guards::put_role(&self.d.authz, caller, &added)?;
            let role = Role {
                name: name.clone(),
                description: description.to_owned(),
                permissions: perms.iter().copied().collect(),
                builtin: false,
            };
            let previous = previous.map(|r| r.permissions.clone());
            let rec =
                self.change(caller)
                    .role_put(&role.name, role.permissions.clone(), previous)?;
            self.backlog_ok().await?;
            self.d.repo.put_role(&self.d.org, &role, rec).await?;
            Ok((role, After::rebuild()))
        })
        .await
    }

    /// `DeleteRole`: not a built-in, and no binding may name it (RBAC-011); `RoleInUse` lists
    /// the bindings that do, by id.
    pub async fn delete_role(&self, caller: &Caller, name: &str) -> Res<()> {
        let name = RoleName::new(name).map_err(|_| ServiceError::NotFound)?;
        check_role_change(&name)?;
        self.mutate(async || {
            let roles = self.d.repo.list_roles(&self.d.org).await?;
            let role = roles
                .into_iter()
                .find(|r| r.name == name)
                .ok_or(ServiceError::NotFound)?;
            let f = BindingFilter {
                org: self.d.org.clone(),
                subject: None,
                role: Some(name.clone()),
                scope: None,
            };
            let mut bound: Vec<_> = self
                .d
                .repo
                .list_bindings(&f)
                .await?
                .into_iter()
                .map(|b| b.id)
                .collect();
            if !bound.is_empty() {
                bound.sort();
                return Err(ServiceError::RoleInUse(bound));
            }
            let rec = self.change(caller).role_deleted(&name, role.permissions)?;
            self.backlog_ok().await?;
            match self.d.repo.delete_role(&self.d.org, &name, rec).await {
                Err(StoreError::Constraint("role_bindings_role")) => {
                    Err(ServiceError::RoleInUse(vec![]))
                }
                Err(e) => Err(e.into()),
                Ok(()) => Ok(((), After::rebuild())),
            }
        })
        .await
    }
}
