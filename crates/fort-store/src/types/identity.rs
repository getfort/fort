//! Principals, tokens, roles and bindings (design/15 `principals`, `principal_groups`,
//! `slack_links`, `tokens`, `roles`, `role_bindings`; design/05 §6).

use std::fmt;

use fort_core::identity::{
    BindingId, GroupKey, IssuerUrl, Permission, PrincipalKind, RoleName, Scope, ServiceAccountName,
    TokenId, TokenPrefix,
};
use fort_core::{PrincipalId, ProjectId};

use super::{ActorRef, OrgId, TimestampMs};

/// One `principals` row: a user (`oidc_*` set) or a service account (`name` set).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    /// Its id.
    pub id: PrincipalId,
    /// The org.
    pub org_id: OrgId,
    /// User or service account.
    pub kind: PrincipalKind,
    /// The exact `iss` (users).
    pub oidc_iss: Option<IssuerUrl>,
    /// The `sub`, at most 255 bytes (users).
    pub oidc_sub: Option<String>,
    /// The name (service accounts).
    pub name: Option<ServiceAccountName>,
    /// Display name, at most 128 characters; rendered as data.
    pub display: String,
    /// Bound before its first login.
    pub placeholder: bool,
    /// Disabled since.
    pub disabled_at: Option<TimestampMs>,
    /// Disabled by.
    pub disabled_by: Option<ActorRef>,
    /// The groups of its last verified token (`principal_groups`; users only), sorted.
    pub groups: Vec<GroupKey>,
    /// When `groups` was last refreshed from a verified token.
    pub groups_observed_at: Option<TimestampMs>,
    /// Last sign-in.
    pub last_seen_at: Option<TimestampMs>,
    /// Created.
    pub created_at: TimestampMs,
    /// `system` for just-in-time users.
    pub created_by: ActorRef,
}

/// `IdentityRepo::list_principals`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalFilter {
    /// The org.
    pub org: OrgId,
    /// Only this kind.
    pub kind: Option<PrincipalKind>,
    /// Include disabled principals.
    pub include_disabled: bool,
}

/// `IdentityRepo::create_user`: a just-in-time user or a placeholder bound before first login.
/// An existing `(org, iss, sub)` is `Constraint("principals_oidc")`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewUser {
    /// Its id.
    pub id: PrincipalId,
    /// The org.
    pub org_id: OrgId,
    /// The exact `iss`.
    pub iss: IssuerUrl,
    /// The `sub`.
    pub sub: String,
    /// Display name.
    pub display: String,
    /// A placeholder.
    pub placeholder: bool,
    /// Who created it.
    pub created_by: ActorRef,
    /// Now.
    pub now: TimestampMs,
}

/// `IdentityRepo::touch_user`: a verified sign-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserSeen {
    /// When.
    pub at: TimestampMs,
    /// The token's groups; `Some` replaces the stored groups and sets `groups_observed_at`,
    /// `None` (the token carried no group claim) leaves them.
    pub groups: Option<Vec<GroupKey>>,
}

/// `IdentityRepo::create_service_account`. An existing live name is
/// `Constraint("principals_sa_name")`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewServiceAccount {
    /// Its id.
    pub id: PrincipalId,
    /// The org.
    pub org_id: OrgId,
    /// Unique per org.
    pub name: ServiceAccountName,
    /// Display name.
    pub display: String,
    /// Who created it.
    pub created_by: ActorRef,
    /// Now.
    pub now: TimestampMs,
}

/// What `IdentityRepo::delete_service_account` changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedServiceAccount {
    /// The account, now disabled.
    pub principal: Principal,
    /// Tokens revoked by the deletion.
    pub revoked_tokens: Vec<TokenId>,
    /// Bindings removed by the deletion.
    pub removed_bindings: Vec<BindingId>,
}

/// An argon2id PHC string (parameters, salt and hash). Not the token, but `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct PhcHash(pub String);

impl fmt::Debug for PhcHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PhcHash([redacted])")
    }
}

/// `IdentityRepo::insert_token`. A taken prefix is `Constraint("tokens_prefix")`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewToken {
    /// Its id.
    pub id: TokenId,
    /// The org.
    pub org_id: OrgId,
    /// The owner.
    pub principal_id: PrincipalId,
    /// The lookup prefix, unique install-wide.
    pub prefix: TokenPrefix,
    /// The verifier.
    pub phc_hash: PhcHash,
    /// Which pepper was used.
    pub pepper_id: String,
    /// At most 256 characters.
    pub description: String,
    /// Who created it.
    pub created_by: ActorRef,
    /// Now.
    pub now: TimestampMs,
    /// After `now`; there are no non-expiring tokens.
    pub expires_at: TimestampMs,
}

/// A token without its verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenInfo {
    /// Its id.
    pub id: TokenId,
    /// The owner.
    pub principal_id: PrincipalId,
    /// The lookup prefix.
    pub prefix: TokenPrefix,
    /// Description.
    pub description: String,
    /// Created.
    pub created_at: TimestampMs,
    /// Who created it.
    pub created_by: ActorRef,
    /// Expiry.
    pub expires_at: TimestampMs,
    /// Revoked at.
    pub revoked_at: Option<TimestampMs>,
    /// Revoked by.
    pub revoked_by: Option<ActorRef>,
    /// Last successful use.
    pub last_used_at: Option<TimestampMs>,
}

/// A token with its verifier (`find_token_by_prefix`, the verify path only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredToken {
    /// The token.
    pub info: TokenInfo,
    /// The verifier.
    pub phc_hash: PhcHash,
    /// Which pepper was used.
    pub pepper_id: String,
}

/// One `roles` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Role {
    /// Its name.
    pub name: RoleName,
    /// At most 256 characters.
    pub description: String,
    /// Expanded and sorted.
    pub permissions: Vec<Permission>,
    /// Seeded by migration and kept in sync at start (RBAC-001).
    pub builtin: bool,
}

/// Who a binding is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingSubject {
    /// A user or service account.
    Principal {
        /// The principal.
        id: PrincipalId,
        /// Its kind.
        kind: PrincipalKind,
    },
    /// Every member of an IdP group.
    Group(GroupKey),
}

/// `IdentityRepo::insert_binding`; the same `(subject, role, scope)` is `BindOutcome::Existing`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewBinding {
    /// Its id.
    pub id: BindingId,
    /// The org.
    pub org_id: OrgId,
    /// The role.
    pub role: RoleName,
    /// Where it applies.
    pub scope: Scope,
    /// Who it is for.
    pub subject: BindingSubject,
    /// Who created it.
    pub created_by: ActorRef,
    /// Now.
    pub now: TimestampMs,
}

/// One `role_bindings` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// Its id.
    pub id: BindingId,
    /// The org.
    pub org_id: OrgId,
    /// The role.
    pub role: RoleName,
    /// Where it applies.
    pub scope: Scope,
    /// Who it is for.
    pub subject: BindingSubject,
    /// Created.
    pub created_at: TimestampMs,
    /// Who created it.
    pub created_by: ActorRef,
}

/// The result of `insert_binding`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindOutcome {
    /// A new binding (one `ledger_outbox` row).
    Created(Binding),
    /// The same binding already existed (no outbox row).
    Existing(Binding),
}

/// `IdentityRepo::list_bindings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingFilter {
    /// The org.
    pub org: OrgId,
    /// Only bindings of this subject.
    pub subject: Option<BindingSubject>,
    /// Only this role.
    pub role: Option<RoleName>,
    /// Only this scope.
    pub scope: Option<Scope>,
}

/// Everything the authorizer needs, read in one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzSnapshot {
    /// Every role.
    pub roles: Vec<Role>,
    /// Every binding.
    pub bindings: Vec<Binding>,
    /// Every live project (a binding to another project is stale).
    pub projects: Vec<ProjectId>,
}

/// Who holds `admin` globally (the last-admin check, RBAC-007).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminHolders {
    /// Enabled principals bound directly.
    pub principals: Vec<PrincipalId>,
    /// Bound groups with the enabled members observed in them after `group_seen_after`.
    pub groups: Vec<(GroupKey, Vec<PrincipalId>)>,
}
