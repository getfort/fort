//! `IdentityRepo`. Every ✉ method writes its `rec` only when the change commits (RBAC-006).

use async_trait::async_trait;
use fort_core::PrincipalId;
use fort_core::identity::{
    BindingId, IssuerUrl, RoleName, SlackTeamId, SlackUserId, TokenId, TokenPrefix,
};
use fort_core::ledger::SystemRecord;
use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::{
    AdminHolders, AuthzSnapshot, BindOutcome, Binding, BindingFilter, DeletedServiceAccount,
    NewBinding, NewServiceAccount, NewToken, NewUser, OrgId, Page, PageOf, Principal,
    PrincipalFilter, Role, StoredToken, TimestampMs, TokenInfo, UserSeen,
};

use super::identity_tokens::actor_of;
use super::{FakeStore, paged};

#[async_trait]
impl IdentityRepo for FakeStore {
    async fn get_principal(&self, id: &PrincipalId) -> Result<Option<Principal>, StoreError> {
        self.read(|s| Ok(s.principals.get(id).cloned()))
    }

    async fn find_user_by_oidc(
        &self,
        org: &OrgId,
        iss: &IssuerUrl,
        sub: &str,
    ) -> Result<Option<Principal>, StoreError> {
        self.read(|s| {
            Ok(s.principals
                .values()
                .find(|p| {
                    &p.org_id == org
                        && p.oidc_iss.as_ref() == Some(iss)
                        && p.oidc_sub.as_deref() == Some(sub)
                })
                .cloned())
        })
    }

    async fn find_by_slack(
        &self,
        t: &SlackTeamId,
        u: &SlackUserId,
    ) -> Result<Option<Principal>, StoreError> {
        self.read(|s| {
            let id = s.slack.get(&(t.clone(), u.clone()));
            Ok(id.and_then(|id| s.principals.get(id)).cloned())
        })
    }

    async fn list_principals(
        &self,
        f: &PrincipalFilter,
        page: Page,
    ) -> Result<PageOf<Principal>, StoreError> {
        self.read(|s| {
            let rows = s
                .principals
                .values()
                .filter(|p| {
                    p.org_id == f.org
                        && f.kind.is_none_or(|k| p.kind == k)
                        && (f.include_disabled || p.disabled_at.is_none())
                })
                .map(|p| (p.id.to_string(), p.clone()))
                .collect();
            paged(rows, &page)
        })
    }

    async fn create_user(&self, u: &NewUser, rec: SystemRecord) -> Result<Principal, StoreError> {
        self.write(|s| {
            let p = s.create_user(u)?;
            s.outbox([rec]);
            Ok(p)
        })
    }

    async fn touch_user(&self, id: &PrincipalId, seen: &UserSeen) -> Result<(), StoreError> {
        self.write(|s| {
            let p = s.principals.get_mut(id).ok_or(StoreError::NotFound)?;
            if p.kind != fort_core::identity::PrincipalKind::User {
                return Err(StoreError::Constraint("oidc_user_required"));
            }
            p.last_seen_at = Some(seen.at);
            if let Some(groups) = &seen.groups {
                p.groups.clone_from(groups);
                p.groups.sort();
                p.groups_observed_at = Some(seen.at);
            }
            Ok(())
        })
    }

    async fn claim_placeholder(&self, id: &PrincipalId, display: &str) -> Result<bool, StoreError> {
        self.write(|s| {
            let p = s.principals.get_mut(id).ok_or(StoreError::NotFound)?;
            if p.kind != fort_core::identity::PrincipalKind::User {
                return Err(StoreError::Constraint("oidc_user_required"));
            }
            if !p.placeholder {
                return Ok(false);
            }
            display.clone_into(&mut p.display);
            p.placeholder = false;
            Ok(true)
        })
    }

    async fn create_service_account(
        &self,
        a: &NewServiceAccount,
        rec: SystemRecord,
    ) -> Result<Principal, StoreError> {
        self.write(|s| {
            let p = s.create_service_account(a)?;
            s.outbox([rec]);
            Ok(p)
        })
    }

    async fn delete_service_account(
        &self,
        id: &PrincipalId,
        rec: SystemRecord,
    ) -> Result<DeletedServiceAccount, StoreError> {
        self.write(|s| {
            let out = s.delete_service_account(id, &rec)?;
            s.outbox([rec]);
            Ok(out)
        })
    }

    async fn set_disabled(
        &self,
        id: &PrincipalId,
        disabled: bool,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            let by = actor_of(&rec);
            s.local_disabled(id, disabled, at, &by)?;
            let p = s.principals.get_mut(id).ok_or(StoreError::NotFound)?;
            (p.disabled_at, p.disabled_by) = if disabled {
                (Some(at), Some(by))
            } else {
                (None, None)
            };
            s.outbox([rec]);
            Ok(())
        })
    }

    async fn insert_token(&self, t: &NewToken, rec: SystemRecord) -> Result<TokenInfo, StoreError> {
        self.write(|s| {
            let info = s.insert_token(t)?;
            s.outbox([rec]);
            Ok(info)
        })
    }

    async fn find_token_by_prefix(
        &self,
        p: &TokenPrefix,
    ) -> Result<Option<StoredToken>, StoreError> {
        self.read(|s| Ok(s.tokens.values().find(|t| &t.info.prefix == p).cloned()))
    }

    async fn list_tokens(
        &self,
        org: &OrgId,
        principal: Option<&PrincipalId>,
        page: Page,
    ) -> Result<PageOf<TokenInfo>, StoreError> {
        self.read(|s| {
            let in_org = |id: &PrincipalId| s.principals.get(id).is_some_and(|p| &p.org_id == org);
            let rows = s
                .tokens
                .values()
                .filter(|t| {
                    in_org(&t.info.principal_id)
                        && principal.is_none_or(|p| &t.info.principal_id == p)
                })
                .map(|t| (t.info.id.to_string(), t.info.clone()))
                .collect();
            paged(rows, &page)
        })
    }

    async fn count_active_tokens(
        &self,
        principal: &PrincipalId,
        now: TimestampMs,
    ) -> Result<u32, StoreError> {
        self.read(|s| {
            let n = s
                .tokens
                .values()
                .filter(|t| {
                    &t.info.principal_id == principal
                        && t.info.revoked_at.is_none()
                        && t.info.expires_at > now
                })
                .count();
            Ok(u32::try_from(n).unwrap_or(u32::MAX))
        })
    }

    async fn revoke_token(
        &self,
        id: &TokenId,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Result<TokenInfo, StoreError> {
        self.write(|s| {
            let info = s.revoke_token(id, at, actor_of(&rec))?;
            s.outbox([rec]);
            Ok(info)
        })
    }

    async fn touch_token(&self, id: &TokenId, at: TimestampMs) -> Result<(), StoreError> {
        self.write(|s| {
            s.tokens
                .get_mut(id)
                .ok_or(StoreError::NotFound)?
                .info
                .last_used_at = Some(at);
            Ok(())
        })
    }

    async fn list_roles(&self, org: &OrgId) -> Result<Vec<Role>, StoreError> {
        self.read(|s| {
            let roles = s.roles.iter().filter(|((o, _), _)| o == org);
            Ok(roles.map(|(_, r)| r.clone()).collect())
        })
    }

    async fn put_role(&self, org: &OrgId, r: &Role, rec: SystemRecord) -> Result<(), StoreError> {
        self.write(|s| {
            s.put_role(org, r)?;
            s.outbox([rec]);
            Ok(())
        })
    }

    async fn delete_role(
        &self,
        org: &OrgId,
        name: &RoleName,
        rec: SystemRecord,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            s.delete_role(org, name)?;
            s.outbox([rec]);
            Ok(())
        })
    }

    async fn sync_builtin_roles(
        &self,
        org: &OrgId,
        cat: &[Role],
        rec: &(dyn Fn(&Role) -> SystemRecord + Send + Sync),
    ) -> Result<u32, StoreError> {
        // `async_trait` pins the elided lifetime of `dyn Fn(&Role)` to this call instead of
        // leaving it higher-ranked, so `rec` takes only references that outlive the call: it
        // gets leaked copies (a few roles per call, test-only).
        let rec = |r: &Role| rec(Box::leak(Box::new(r.clone())));
        self.write(|s| Ok(s.sync_builtins(org, cat, &rec)))
    }

    async fn list_bindings(&self, f: &BindingFilter) -> Result<Vec<Binding>, StoreError> {
        self.read(|s| {
            Ok(s.bindings
                .values()
                .filter(|b| {
                    b.org_id == f.org
                        && f.subject.as_ref().is_none_or(|x| &b.subject == x)
                        && f.role.as_ref().is_none_or(|x| &b.role == x)
                        && f.scope.as_ref().is_none_or(|x| &b.scope == x)
                })
                .cloned()
                .collect())
        })
    }

    async fn insert_binding(
        &self,
        b: &NewBinding,
        rec: SystemRecord,
    ) -> Result<BindOutcome, StoreError> {
        self.write(|s| {
            let out = s.insert_binding(b)?;
            if matches!(out, BindOutcome::Created(_)) {
                s.outbox([rec]);
            }
            Ok(out)
        })
    }

    async fn delete_binding(
        &self,
        id: &BindingId,
        rec: SystemRecord,
    ) -> Result<Binding, StoreError> {
        self.write(|s| {
            let b = s.bindings.remove(id).ok_or(StoreError::NotFound)?;
            s.outbox([rec]);
            Ok(b)
        })
    }

    async fn authz_snapshot(&self, org: &OrgId) -> Result<AuthzSnapshot, StoreError> {
        self.read(|s| {
            let roles = s.roles.iter().filter(|((o, _), _)| o == org);
            let projects = s
                .projects
                .values()
                .filter(|p| &p.org_id == org && p.deleted_at.is_none());
            Ok(AuthzSnapshot {
                roles: roles.map(|(_, r)| r.clone()).collect(),
                bindings: s
                    .bindings
                    .values()
                    .filter(|b| &b.org_id == org)
                    .cloned()
                    .collect(),
                projects: projects.map(|p| p.id).collect(),
            })
        })
    }

    async fn admin_holders(
        &self,
        org: &OrgId,
        group_seen_after: TimestampMs,
    ) -> Result<AdminHolders, StoreError> {
        self.read(|s| Ok(s.admin_holders(org, group_seen_after)))
    }

    async fn link_slack(
        &self,
        id: &PrincipalId,
        t: &SlackTeamId,
        u: &SlackUserId,
        rec: SystemRecord,
    ) -> Result<(), StoreError> {
        self.write(|s| {
            s.link_slack(id, t, u)?;
            s.outbox([rec]);
            Ok(())
        })
    }

    async fn unlink_slack(&self, id: &PrincipalId, rec: SystemRecord) -> Result<(), StoreError> {
        self.write(|s| {
            let before = s.slack.len();
            s.slack.retain(|_, p| p != id);
            if s.slack.len() == before {
                return Err(StoreError::NotFound);
            }
            s.outbox([rec]);
            Ok(())
        })
    }

    async fn slack_link_of(
        &self,
        id: &PrincipalId,
    ) -> Result<Option<(SlackTeamId, SlackUserId)>, StoreError> {
        self.read(|s| {
            Ok(s.slack
                .iter()
                .find(|(_, p)| *p == id)
                .map(|(key, _)| key.clone()))
        })
    }
}
