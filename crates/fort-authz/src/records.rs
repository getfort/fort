//! The `system` ledger records of identity, role and binding changes (design/04 §2.3,
//! design/05 §2.15, RBAC-006): one builder per change. A record never carries a token, a
//! hash, a pepper or a Slack link code. A draft that fails its checks, or a break-glass caller
//! whose peer uid is unknown, is `AuthzError::Store`, so the change is refused (fail closed).

use fort_core::identity::{
    AuthVia, BindingId, Caller, CallerPrincipal, Permission, PrincipalKind, RoleName,
    ServiceAccountName, SlackTeamId, SlackUserId, TokenId,
};
use fort_core::ledger::payload::{
    BindingChange, BootstrapAdminCreated, BreakGlassAdminIssued, EntryBody, IdentityChanged,
    PrincipalCreated, PrincipalEnabled, PrincipalKindName, PrincipalRef, PrincipalVia, RoleChanged,
    RoleDeleted, RolePut, ServiceAccountChange, SlackLink, SubjectRecord, TokenIssued,
    TokenRevoked,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, SystemRecord, Via};
use fort_core::{ActorRef, PrincipalId, TimestampMs};
use fort_store::types::{Binding, BindingSubject, NewToken, NewUser, Principal, TokenInfo};

use crate::authorizer::AuthzError;

/// The `bootstrap-admin` account `fort up` creates (design/05 §2.6).
pub const BOOTSTRAP_ACCOUNT: &str = "bootstrap-admin";
/// The prefix of `fort admin recover`'s accounts, `break-glass-<UTCts>` (design/11 §3.13.4).
pub const BREAK_GLASS_PREFIX: &str = "break-glass-";

/// Who made a change, and when.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    /// The caller; `None` is fortd itself (start-up's built-in role sync).
    pub caller: Option<&'a Caller>,
    /// When.
    pub at: TimestampMs,
}

impl Change<'_> {
    /// The `by` of the payload (AUTH-013: break-glass is `break-glass:<uid>`). A break-glass
    /// caller without its peer's uid is refused: no uid is ever assumed.
    pub fn by(&self) -> Result<ActorRef, AuthzError> {
        match self.caller.map(|c| c.principal) {
            None => Ok(ActorRef::system()),
            Some(CallerPrincipal::Principal { id, .. }) => Ok(ActorRef::principal(id)),
            Some(CallerPrincipal::BreakGlass) => self.peer_uid().map(ActorRef::break_glass),
        }
    }

    /// The break-glass peer's uid; `Store` for any other caller, or a break-glass caller that
    /// did not come through the admin socket.
    pub fn peer_uid(&self) -> Result<u32, AuthzError> {
        match self.caller.map(|c| (c.principal, &c.via)) {
            Some((CallerPrincipal::BreakGlass, AuthVia::BreakGlass { uid, .. })) => Ok(*uid),
            _ => Err(AuthzError::Store),
        }
    }

    fn breaks_glass(&self) -> bool {
        self.caller
            .is_some_and(|c| c.principal == CallerPrincipal::BreakGlass)
    }

    fn actor(&self) -> Result<Actor, AuthzError> {
        match self.caller.map(|c| c.principal) {
            None => Ok(Actor::System {}),
            Some(CallerPrincipal::Principal { id, .. }) => Ok(Actor::Principal {
                principal_id: id,
                via: Via::Api,
                display: None,
            }),
            Some(CallerPrincipal::BreakGlass) => Ok(Actor::BreakGlass {
                uid: self.peer_uid()?,
            }),
        }
    }

    fn draft(&self, actor: Actor, body: EntryBody) -> Result<SystemRecord, AuthzError> {
        let stream = StreamId::new("system").map_err(|_| AuthzError::Store)?;
        LedgerDraft::new(stream, self.at, actor, None, body).map_err(|_| AuthzError::Store)
    }

    fn identity(&self, c: IdentityChanged) -> Result<SystemRecord, AuthzError> {
        self.draft(self.actor()?, EntryBody::IdentityChanged(c))
    }

    fn role(&self, c: RoleChanged) -> Result<SystemRecord, AuthzError> {
        self.draft(self.actor()?, EntryBody::RoleChanged(c))
    }

    fn principal_ref(&self, id: PrincipalId) -> Result<PrincipalRef, AuthzError> {
        Ok(PrincipalRef {
            by: self.by()?,
            principal_id: id,
        })
    }

    /// `principal_created` for a placeholder user bound before its first login.
    pub fn principal_created(&self, u: &NewUser) -> Result<SystemRecord, AuthzError> {
        self.identity(IdentityChanged::PrincipalCreated(PrincipalCreated {
            by: self.by()?,
            principal_id: u.id,
            kind: PrincipalKindName::Human,
            oidc_issuer: Some(u.iss.clone()),
            oidc_subject: Some(u.sub.clone()),
            name: None,
            display: u.display.clone(),
            via: PrincipalVia::Placeholder,
        }))
    }

    /// `principal_disabled`.
    pub fn principal_disabled(&self, id: PrincipalId) -> Result<SystemRecord, AuthzError> {
        self.identity(IdentityChanged::PrincipalDisabled(self.principal_ref(id)?))
    }

    /// `principal_enabled`, with the target's roles (RBAC-008).
    pub fn principal_enabled(
        &self,
        id: PrincipalId,
        roles: Vec<RoleName>,
    ) -> Result<SystemRecord, AuthzError> {
        self.identity(IdentityChanged::PrincipalEnabled(PrincipalEnabled {
            by: self.by()?,
            principal_id: id,
            target_roles: roles,
        }))
    }

    /// `service_account_created`.
    pub fn service_account_created(&self, p: &Principal) -> Result<SystemRecord, AuthzError> {
        let c = self.account(p, vec![], vec![])?;
        self.identity(IdentityChanged::ServiceAccountCreated(c))
    }

    /// `service_account_deleted`, naming what the deletion revoked and removed.
    pub fn service_account_deleted(
        &self,
        p: &Principal,
        revoked: Vec<TokenId>,
        removed: Vec<BindingId>,
    ) -> Result<SystemRecord, AuthzError> {
        let c = self.account(p, revoked, removed)?;
        self.identity(IdentityChanged::ServiceAccountDeleted(c))
    }

    fn account(
        &self,
        p: &Principal,
        revoked_tokens: Vec<TokenId>,
        removed_bindings: Vec<BindingId>,
    ) -> Result<ServiceAccountChange, AuthzError> {
        Ok(ServiceAccountChange {
            by: self.by()?,
            principal_id: p.id,
            name: p.name.clone().ok_or(AuthzError::Store)?,
            revoked_tokens,
            removed_bindings,
        })
    }

    /// The one record of a new token (SPA-409, design/04 §2.3): `bootstrap_admin_created`
    /// when break-glass issues for `bootstrap-admin`, `break_glass_admin_issued` when it issues
    /// for a `break-glass-…` account, else `token_issued` with the target's roles.
    pub fn issue_record(
        &self,
        target: &Principal,
        t: &NewToken,
        roles: Vec<RoleName>,
    ) -> Result<SystemRecord, AuthzError> {
        let name = target
            .name
            .as_ref()
            .map(ServiceAccountName::as_str)
            .unwrap_or_default();
        if self.breaks_glass() && name == BOOTSTRAP_ACCOUNT {
            self.bootstrap_admin_created(t)
        } else if self.breaks_glass() && name.starts_with(BREAK_GLASS_PREFIX) {
            self.break_glass_admin_issued(t)
        } else {
            self.token_issued(t, roles)
        }
    }

    /// `token_issued`, with the target's roles (RBAC-008).
    pub fn token_issued(
        &self,
        t: &NewToken,
        roles: Vec<RoleName>,
    ) -> Result<SystemRecord, AuthzError> {
        self.identity(IdentityChanged::TokenIssued(TokenIssued {
            by: self.by()?,
            token_id: t.id,
            principal_id: t.principal_id,
            prefix: t.prefix.clone(),
            expires_at_ms: t.expires_at,
            description: t.description.clone(),
            target_roles: roles,
        }))
    }

    /// `bootstrap_admin_created`: actor `System`, `by` the break-glass caller (design/04
    /// §2.3).
    pub fn bootstrap_admin_created(&self, t: &NewToken) -> Result<SystemRecord, AuthzError> {
        let body = IdentityChanged::BootstrapAdminCreated(BootstrapAdminCreated {
            by: self.by()?,
            principal_id: t.principal_id,
            token_id: t.id,
            expires_at_ms: t.expires_at,
        });
        self.draft(Actor::System {}, EntryBody::IdentityChanged(body))
    }

    /// `break_glass_admin_issued`, with the admin socket peer's uid (design/11 §3.13.4).
    pub fn break_glass_admin_issued(&self, t: &NewToken) -> Result<SystemRecord, AuthzError> {
        self.identity(IdentityChanged::BreakGlassAdminIssued(
            BreakGlassAdminIssued {
                by: self.by()?,
                principal_id: t.principal_id,
                token_id: t.id,
                expires_at_ms: t.expires_at,
                peer_uid: self.peer_uid()?,
            },
        ))
    }

    /// `token_revoked`.
    pub fn token_revoked(&self, t: &TokenInfo) -> Result<SystemRecord, AuthzError> {
        self.identity(IdentityChanged::TokenRevoked(TokenRevoked {
            by: self.by()?,
            token_id: t.id,
            principal_id: t.principal_id,
            prefix: t.prefix.clone(),
        }))
    }

    /// `slack_unlinked`.
    pub fn slack_unlinked(
        &self,
        id: PrincipalId,
        team: SlackTeamId,
        user: SlackUserId,
    ) -> Result<SystemRecord, AuthzError> {
        self.identity(IdentityChanged::SlackUnlinked(SlackLink {
            by: self.by()?,
            principal_id: id,
            slack_team_id: team,
            slack_user_id: user,
        }))
    }

    /// `role_put`, with the earlier permissions when it replaces a role.
    pub fn role_put(
        &self,
        name: &RoleName,
        perms: Vec<Permission>,
        previous: Option<Vec<Permission>>,
    ) -> Result<SystemRecord, AuthzError> {
        self.role(RoleChanged::RolePut(RolePut {
            by: self.by()?,
            name: name.clone(),
            permissions: perms,
            previous_permissions: previous,
        }))
    }

    /// `role_deleted`.
    pub fn role_deleted(
        &self,
        name: &RoleName,
        previous: Vec<Permission>,
    ) -> Result<SystemRecord, AuthzError> {
        self.role(RoleChanged::RoleDeleted(RoleDeleted {
            by: self.by()?,
            name: name.clone(),
            previous_permissions: previous,
        }))
    }

    /// `binding_added`.
    pub fn binding_added(&self, b: &Binding) -> Result<SystemRecord, AuthzError> {
        self.role(RoleChanged::BindingAdded(self.binding_change(b)?))
    }

    /// `binding_removed`.
    pub fn binding_removed(&self, b: &Binding) -> Result<SystemRecord, AuthzError> {
        self.role(RoleChanged::BindingRemoved(self.binding_change(b)?))
    }

    fn binding_change(&self, b: &Binding) -> Result<BindingChange, AuthzError> {
        Ok(BindingChange {
            by: self.by()?,
            binding_id: b.id,
            subject: subject_record(&b.subject),
            role: b.role.clone(),
            scope: b.scope,
        })
    }
}

/// A binding subject as the ledger names it; a group carries its issuer URL (RBAC-010).
pub fn subject_record(s: &BindingSubject) -> SubjectRecord {
    match s {
        BindingSubject::Principal {
            id,
            kind: PrincipalKind::User | PrincipalKind::LocalUser,
        } => SubjectRecord::User { principal_id: *id },
        BindingSubject::Principal {
            id,
            kind: PrincipalKind::ServiceAccount,
        } => SubjectRecord::ServiceAccount { principal_id: *id },
        BindingSubject::Group(g) => SubjectRecord::Group {
            issuer: g.issuer.clone(),
            name: g.name.clone(),
        },
    }
}
