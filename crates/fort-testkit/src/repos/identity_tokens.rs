//! Service accounts and tokens: the write paths `IdentityRepo` delegates here.

use fort_core::identity::{PrincipalKind, TokenId};
use fort_core::ledger::{Actor, LedgerDraft};
use fort_core::{ActorRef, PrincipalId};
use fort_store::StoreError;
use fort_store::types::{
    BindingSubject, DeletedServiceAccount, NewServiceAccount, NewToken, NewUser, Principal,
    StoredToken, TimestampMs, TokenInfo,
};

use super::State;

/// Who a ✉ record names as its actor, as an `ActorRef` for the `*_by` columns.
pub(crate) fn actor_of(rec: &LedgerDraft) -> ActorRef {
    match rec.actor() {
        Actor::Principal { principal_id, .. } => ActorRef::principal(*principal_id),
        Actor::BreakGlass { uid } => ActorRef::break_glass(*uid),
        _ => ActorRef::system(),
    }
}

impl State {
    pub(crate) fn create_user(&mut self, u: &NewUser) -> Result<Principal, StoreError> {
        let taken = self.principals.values().any(|p| {
            p.org_id == u.org_id
                && p.oidc_iss.as_ref() == Some(&u.iss)
                && p.oidc_sub.as_deref() == Some(u.sub.as_str())
        });
        if taken {
            return Err(StoreError::Constraint("principals_oidc"));
        }
        let p = Principal {
            id: u.id,
            org_id: u.org_id.clone(),
            kind: PrincipalKind::User,
            oidc_iss: Some(u.iss.clone()),
            oidc_sub: Some(u.sub.clone()),
            name: None,
            display: u.display.clone(),
            placeholder: u.placeholder,
            disabled_at: None,
            disabled_by: None,
            groups: vec![],
            groups_observed_at: None,
            last_seen_at: None,
            created_at: u.now,
            created_by: u.created_by.clone(),
        };
        self.insert_principal(p)
    }

    pub(crate) fn create_service_account(
        &mut self,
        a: &NewServiceAccount,
    ) -> Result<Principal, StoreError> {
        // The index covers deleted (disabled) accounts too: a name is never reused.
        let taken = self
            .principals
            .values()
            .any(|p| p.org_id == a.org_id && p.name.as_ref() == Some(&a.name));
        if taken {
            return Err(StoreError::Constraint("principals_sa_name"));
        }
        let p = Principal {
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
        };
        self.insert_principal(p)
    }

    fn insert_principal(&mut self, p: Principal) -> Result<Principal, StoreError> {
        if self.principals.contains_key(&p.id) {
            return Err(StoreError::Constraint("principals_pkey"));
        }
        self.principals.insert(p.id, p.clone());
        Ok(p)
    }

    pub(crate) fn delete_service_account(
        &mut self,
        id: &PrincipalId,
        rec: &LedgerDraft,
    ) -> Result<DeletedServiceAccount, StoreError> {
        let (at, by) = (rec.ts(), actor_of(rec));
        let p = self.principals.get_mut(id).ok_or(StoreError::NotFound)?;
        if p.kind != PrincipalKind::ServiceAccount {
            return Err(StoreError::NotFound);
        }
        if p.disabled_at.is_none() {
            p.disabled_at = Some(at);
            p.disabled_by = Some(by.clone());
        }
        let principal = p.clone();
        let mut revoked_tokens = vec![];
        for t in self.tokens.values_mut() {
            if &t.info.principal_id == id && t.info.revoked_at.is_none() {
                t.info.revoked_at = Some(at);
                t.info.revoked_by = Some(by.clone());
                revoked_tokens.push(t.info.id);
            }
        }
        let removed_bindings: Vec<_> = self
            .bindings
            .values()
            .filter(|b| matches!(&b.subject, BindingSubject::Principal { id: p, .. } if p == id))
            .map(|b| b.id)
            .collect();
        for b in &removed_bindings {
            self.bindings.remove(b);
        }
        Ok(DeletedServiceAccount {
            principal,
            revoked_tokens,
            removed_bindings,
        })
    }

    pub(crate) fn insert_token(&mut self, t: &NewToken) -> Result<TokenInfo, StoreError> {
        if self.tokens.values().any(|x| x.info.prefix == t.prefix) {
            return Err(StoreError::Constraint("tokens_prefix"));
        }
        if self.tokens.contains_key(&t.id) {
            return Err(StoreError::Constraint("tokens_pkey"));
        }
        if self
            .principals
            .get(&t.principal_id)
            .is_some_and(|p| p.kind != fort_core::identity::PrincipalKind::ServiceAccount)
        {
            return Err(StoreError::Constraint("token_service_account_required"));
        }
        if !self.principals.contains_key(&t.principal_id) {
            return Err(StoreError::Constraint("tokens_principal"));
        }
        if t.expires_at <= t.now {
            return Err(StoreError::Constraint("tokens_expiry"));
        }
        let info = TokenInfo {
            id: t.id,
            principal_id: t.principal_id,
            prefix: t.prefix.clone(),
            description: t.description.clone(),
            created_at: t.now,
            created_by: t.created_by.clone(),
            expires_at: t.expires_at,
            revoked_at: None,
            revoked_by: None,
            last_used_at: None,
        };
        let stored = StoredToken {
            info: info.clone(),
            phc_hash: t.phc_hash.clone(),
            pepper_id: t.pepper_id.clone(),
        };
        self.tokens.insert(t.id, stored);
        Ok(info)
    }

    /// Revokes an unrevoked token (`Conflict` when already revoked).
    pub(crate) fn revoke_token(
        &mut self,
        id: &TokenId,
        at: TimestampMs,
        by: ActorRef,
    ) -> Result<TokenInfo, StoreError> {
        let t = self.tokens.get_mut(id).ok_or(StoreError::NotFound)?;
        if t.info.revoked_at.is_some() {
            return Err(StoreError::Conflict);
        }
        t.info.revoked_at = Some(at);
        t.info.revoked_by = Some(by);
        Ok(t.info.clone())
    }
}
