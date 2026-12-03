//! Principals: `WhoAmI`, listing, service accounts, disable and enable (design/05 §2.5, §2.14,
//! §3.8, §3.9).

use fort_core::PrincipalId;
use fort_core::identity::{
    Caller, CallerPrincipal, GroupKey, Permission, PrincipalKind, Scope, ServiceAccountName,
};
use fort_store::types::{
    Binding, BindingFilter, BindingSubject, NewServiceAccount, Page, PageOf, Principal,
    PrincipalFilter,
};

use fort_store::StoreError;

use super::{After, IdentityService, PAGE, Res, ServiceError, ir_of};
use crate::guards::{self, AdminChange, TargetGrants, TargetPrincipal};

/// Longest display name (design/15 `principals.display`).
const MAX_DISPLAY: usize = 128;

/// `WhoAmI`: who the caller is and what it may do now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhoAmI {
    /// The principal; `None` for break-glass.
    pub principal: Option<Principal>,
    /// Its direct bindings and the group bindings of its token's groups, by id.
    pub bindings: Vec<Binding>,
    /// The groups of the presented token.
    pub groups: Vec<GroupKey>,
    /// Every permission it holds, per scope (global, then each live project).
    pub effective: Vec<(Permission, Scope)>,
}

impl IdentityService {
    /// `WhoAmI`. Break-glass holds every permission at global scope (decision 4).
    pub async fn who_am_i(&self, caller: &Caller) -> Res<WhoAmI> {
        let CallerPrincipal::Principal { id, kind } = caller.principal else {
            let effective = Permission::ALL
                .iter()
                .map(|p| (*p, Scope::Global))
                .collect();
            return Ok(WhoAmI {
                principal: None,
                bindings: vec![],
                groups: vec![],
                effective,
            });
        };
        let principal = self.d.repo.get_principal(&id).await?;
        let snap = self.d.repo.authz_snapshot(&self.d.org).await?;
        let bindings: Vec<Binding> = snap
            .bindings
            .iter()
            .filter(|b| match &b.subject {
                BindingSubject::Principal { id: p, kind: k } => *p == id && *k == kind,
                BindingSubject::Group(g) => {
                    kind == PrincipalKind::User && caller.groups.contains(g)
                }
            })
            .cloned()
            .collect();
        let scopes =
            std::iter::once(Scope::Global).chain(snap.projects.iter().map(|p| Scope::Project(*p)));
        let mut effective = Vec::new();
        for scope in scopes {
            for perm in Permission::ALL {
                if self.d.authz.holds_at(caller, perm, &scope) {
                    effective.push((perm, scope));
                }
            }
        }
        Ok(WhoAmI {
            principal,
            bindings,
            groups: if kind == PrincipalKind::User {
                caller.groups.clone()
            } else {
                Vec::new()
            },
            effective,
        })
    }

    /// One page of principals, disabled ones included (`fort up` reads them).
    pub async fn list_principals(&self, page: Page) -> Res<PageOf<Principal>> {
        let f = PrincipalFilter {
            org: self.d.org.clone(),
            kind: None,
            include_disabled: true,
        };
        Ok(self.d.repo.list_principals(&f, page).await?)
    }

    /// A local person's username, for principal views (design/18 §3); `None` for anyone else
    /// or with local accounts off. A store error is an error, never an empty name.
    pub async fn local_username(
        &self,
        p: &Principal,
    ) -> Res<Option<fort_core::local_auth::LocalUsername>> {
        let (fort_core::identity::PrincipalKind::LocalUser, Some(local)) = (p.kind, &self.d.local)
        else {
            return Ok(None);
        };
        Ok(local
            .get_local(&self.d.org, &p.id)
            .await?
            .map(|a| a.username))
    }

    /// One principal.
    pub async fn principal(&self, id: &PrincipalId) -> Res<Principal> {
        self.d
            .repo
            .get_principal(id)
            .await?
            .ok_or(ServiceError::NotFound)
    }

    /// `CreateServiceAccount`; a taken name (also a deleted account's) is `AlreadyExists`.
    pub async fn create_service_account(
        &self,
        caller: &Caller,
        name: &str,
        display: &str,
    ) -> Res<Principal> {
        let invalid = |field, reason| ServiceError::Invalid { field, reason };
        let name = ServiceAccountName::new(name).map_err(|_| invalid("name", "invalid_name"))?;
        if display.chars().count() > MAX_DISPLAY {
            return Err(invalid("display", "display_too_long"));
        }
        self.mutate(async || {
            let change = self.change(caller);
            let a = NewServiceAccount {
                id: PrincipalId::from_ulid(ulid::Ulid::generate()),
                org_id: self.d.org.clone(),
                name,
                display: display.to_owned(),
                created_by: change.by()?,
                now: change.at,
            };
            let rec = change.service_account_created(&draft_account(&a))?;
            self.backlog_ok().await?;
            match self.d.repo.create_service_account(&a, rec).await {
                Err(StoreError::Constraint("principals_sa_name")) => {
                    Err(ServiceError::AlreadyExists)
                }
                other => Ok((other?, After::nothing())),
            }
        })
        .await
    }

    /// `DeleteServiceAccount`: revokes its tokens, removes its bindings and disables it, under
    /// the last-admin check; it holds nothing, and every cache has dropped it, before this
    /// returns (AUTH-007, AUTH-012).
    pub async fn delete_service_account(
        &self,
        caller: &Caller,
        id: &PrincipalId,
    ) -> Res<Principal> {
        self.mutate(async || {
            let p = self.principal(id).await?;
            if p.kind != PrincipalKind::ServiceAccount {
                return Err(ServiceError::NotFound);
            }
            self.last_admin(AdminChange::DeleteServiceAccount(*id))
                .await?;
            let revoked = self.unrevoked_tokens(id).await?;
            let subject = BindingSubject::Principal {
                id: *id,
                kind: PrincipalKind::ServiceAccount,
            };
            let removed = self.bindings_of(subject).await?;
            let rec = self
                .change(caller)
                .service_account_deleted(&p, revoked, removed)?;
            self.backlog_ok().await?;
            self.disabled_writable()?;
            let out = self.d.repo.delete_service_account(id, rec).await?;
            Ok((out.principal, disabling(*id)))
        })
        .await
    }

    /// `DisablePrincipal` (AUTH-012): under the last-admin check; already disabled is returned
    /// as it is, with no record. It holds nothing, and every cache has dropped it, before this
    /// returns (AUTH-007).
    pub async fn disable(&self, caller: &Caller, id: &PrincipalId) -> Res<Principal> {
        let done = self
            .mutate(async || {
                let p = self.principal(id).await?;
                if p.disabled_at.is_some() {
                    return Ok((Some(p), After::nothing()));
                }
                self.last_admin(AdminChange::Disable(*id)).await?;
                let change = self.change(caller);
                let rec = change.principal_disabled(*id)?;
                self.backlog_ok().await?;
                self.disabled_writable()?;
                self.d.repo.set_disabled(id, true, change.at, rec).await?;
                Ok((None, disabling(*id)))
            })
            .await?;
        match done {
            Some(p) => Ok(p),
            None => self.principal(id).await,
        }
    }

    /// `EnablePrincipal`: the caller must hold every grant of the target (RBAC-008, R64);
    /// already enabled is returned as it is, with no record.
    pub async fn enable(&self, caller: &Caller, id: &PrincipalId) -> Res<Principal> {
        let done = self
            .mutate(async || {
                let p = self.principal(id).await?;
                if p.disabled_at.is_none() {
                    return Ok((Some(p), After::nothing()));
                }
                let grants = self.handout_check(caller, &p).await?;
                let change = self.change(caller);
                let rec = change.principal_enabled(*id, grants.roles)?;
                self.backlog_ok().await?;
                self.disabled_writable()?;
                self.d.repo.set_disabled(id, false, change.at, rec).await?;
                let after = After {
                    mark: Some((*id, false)),
                    ..After::rebuild()
                };
                Ok((None, after))
            })
            .await?;
        match done {
            Some(p) => Ok(p),
            None => self.principal(id).await,
        }
    }

    /// The target's grants from a fresh snapshot, after the escalation guard: refused for any
    /// non-exempt caller while the active set may differ from the stored one.
    pub(super) async fn handout_check(
        &self,
        caller: &Caller,
        target: &Principal,
    ) -> Res<TargetGrants> {
        let snap = self.d.repo.authz_snapshot(&self.d.org).await?;
        let ir = ir_of(snap, 0);
        let t = TargetPrincipal {
            id: target.id,
            kind: target.kind,
            last_groups: target.groups.clone(),
        };
        let grants = guards::target_grants(&ir, &t);
        let exempt = caller.principal == CallerPrincipal::BreakGlass
            || self
                .d
                .authz
                .holds_at(caller, Permission::SystemAdmin, &Scope::Global);
        if self.stale() && !exempt {
            return Err(ServiceError::Escalation);
        }
        guards::hand_out(&self.d.authz, caller, &grants)?;
        Ok(grants)
    }

    /// The last-admin guard (RBAC-007), with the configured group window.
    pub(super) async fn last_admin(&self, change: AdminChange) -> Res<()> {
        let window = self.d.auth.last_admin_group_seen_within.get();
        guards::last_admin(
            self.d.repo.as_ref(),
            &self.d.org,
            &change,
            self.now(),
            window,
        )
        .await?;
        Ok(())
    }

    async fn unrevoked_tokens(&self, id: &PrincipalId) -> Res<Vec<fort_core::identity::TokenId>> {
        let mut out = Vec::new();
        let mut page = Page::first(PAGE);
        loop {
            let got = self
                .d
                .repo
                .list_tokens(&self.d.org, Some(id), page.clone())
                .await?;
            out.extend(
                got.items
                    .iter()
                    .filter(|t| t.revoked_at.is_none())
                    .map(|t| t.id),
            );
            match got.next {
                Some(next) => page.after = Some(next),
                None => return Ok(out),
            }
        }
    }

    async fn bindings_of(
        &self,
        subject: BindingSubject,
    ) -> Res<Vec<fort_core::identity::BindingId>> {
        let f = BindingFilter {
            org: self.d.org.clone(),
            subject: Some(subject),
            role: None,
            scope: None,
        };
        Ok(self
            .d
            .repo
            .list_bindings(&f)
            .await?
            .into_iter()
            .map(|b| b.id)
            .collect())
    }
}

/// What a disable asks for once written: marked, evicted from every cache, then the rebuild.
fn disabling(id: PrincipalId) -> After {
    After {
        mark: Some((id, true)),
        evict_principal: Some(id),
        ..After::rebuild()
    }
}

/// The row a new service account will have, for its record.
fn draft_account(a: &NewServiceAccount) -> Principal {
    Principal {
        id: a.id,
        org_id: a.org_id.clone(),
        kind: PrincipalKind::ServiceAccount,
        oidc_iss: None,
        oidc_sub: None,
        name: Some(a.name.clone()),
        display: a.display.clone(),
        placeholder: false,
        disabled_at: None,
        disabled_by: None,
        groups: vec![],
        groups_observed_at: None,
        last_seen_at: None,
        created_at: a.now,
        created_by: a.created_by.clone(),
    }
}
