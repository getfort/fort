//! Principals, tokens, roles, bindings and Slack links (design/05 §6, design/15 §2.5.3).

use async_trait::async_trait;
use fort_core::PrincipalId;
use fort_core::identity::{
    BindingId, IssuerUrl, RoleName, SlackTeamId, SlackUserId, TokenId, TokenPrefix,
};
use fort_core::ledger::SystemRecord;

use crate::error::StoreError;
use crate::types::{
    AdminHolders, AuthzSnapshot, BindOutcome, Binding, BindingFilter, DeletedServiceAccount,
    NewBinding, NewServiceAccount, NewToken, NewUser, OrgId, Page, PageOf, Principal,
    PrincipalFilter, Role, StoredToken, TimestampMs, TokenInfo, UserSeen,
};

/// Identity tables. ✉ methods write the caller's `rec` (`identity_changed`/`role_changed`) in
/// the same transaction (RBAC-006).
#[async_trait]
pub trait IdentityRepo: Send + Sync {
    /// One principal.
    async fn get_principal(&self, id: &PrincipalId) -> Result<Option<Principal>, StoreError>;
    /// A user by exact `(iss, sub)`.
    async fn find_user_by_oidc(
        &self,
        org: &OrgId,
        iss: &IssuerUrl,
        sub: &str,
    ) -> Result<Option<Principal>, StoreError>;
    /// The principal linked to a Slack user.
    async fn find_by_slack(
        &self,
        t: &SlackTeamId,
        u: &SlackUserId,
    ) -> Result<Option<Principal>, StoreError>;
    /// Principals matching the filter, by id.
    async fn list_principals(
        &self,
        f: &PrincipalFilter,
        page: Page,
    ) -> Result<PageOf<Principal>, StoreError>;
    /// ✉ A just-in-time or placeholder user.
    async fn create_user(&self, u: &NewUser, rec: SystemRecord) -> Result<Principal, StoreError>;
    /// No outbox: `last_seen_at`, and the groups when observed.
    async fn touch_user(&self, id: &PrincipalId, seen: &UserSeen) -> Result<(), StoreError>;
    /// No outbox: a placeholder's first OIDC sign-in sets its `display` and clears `placeholder`
    /// in one write (design/05 §3.1 step 7). `true` if it was a placeholder; `NotFound` if `id`
    /// is unknown.
    async fn claim_placeholder(&self, id: &PrincipalId, display: &str) -> Result<bool, StoreError>;
    /// ✉ A service account.
    async fn create_service_account(
        &self,
        a: &NewServiceAccount,
        rec: SystemRecord,
    ) -> Result<Principal, StoreError>;
    /// ✉ Disables the account, revokes all its tokens, deletes its bindings.
    async fn delete_service_account(
        &self,
        id: &PrincipalId,
        rec: SystemRecord,
    ) -> Result<DeletedServiceAccount, StoreError>;
    /// ✉ Disables or re-enables a principal.
    async fn set_disabled(
        &self,
        id: &PrincipalId,
        disabled: bool,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Result<(), StoreError>;
    /// ✉ A token (`Constraint("tokens_prefix")` on a prefix collision).
    async fn insert_token(&self, t: &NewToken, rec: SystemRecord) -> Result<TokenInfo, StoreError>;
    /// The verify path's lookup. Returns the row whatever its state: the verifier must check
    /// `revoked_at`, `expires_at` and the principal's `disabled_at`.
    async fn find_token_by_prefix(
        &self,
        p: &TokenPrefix,
    ) -> Result<Option<StoredToken>, StoreError>;
    /// Tokens of one principal, or of the org, by id.
    async fn list_tokens(
        &self,
        org: &OrgId,
        principal: Option<&PrincipalId>,
        page: Page,
    ) -> Result<PageOf<TokenInfo>, StoreError>;
    /// Unrevoked, unexpired tokens of a principal (at most 10 per service account).
    async fn count_active_tokens(
        &self,
        principal: &PrincipalId,
        now: TimestampMs,
    ) -> Result<u32, StoreError>;
    /// ✉ Revokes a token.
    async fn revoke_token(
        &self,
        id: &TokenId,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Result<TokenInfo, StoreError>;
    /// No outbox: `last_used_at`.
    async fn touch_token(&self, id: &TokenId, at: TimestampMs) -> Result<(), StoreError>;
    /// Every role of the org, by name.
    async fn list_roles(&self, org: &OrgId) -> Result<Vec<Role>, StoreError>;
    /// ✉ Inserts or replaces a custom role.
    async fn put_role(&self, org: &OrgId, r: &Role, rec: SystemRecord) -> Result<(), StoreError>;
    /// ✉ Deletes a custom role; a role still bound is `Constraint("role_bindings_role")`.
    async fn delete_role(
        &self,
        org: &OrgId,
        name: &RoleName,
        rec: SystemRecord,
    ) -> Result<(), StoreError>;
    /// ✉ Rewrites built-in roles that differ from `cat`, one `rec(role)` outbox row per
    /// change; returns the roles changed (RBAC-001).
    async fn sync_builtin_roles(
        &self,
        org: &OrgId,
        cat: &[Role],
        rec: &(dyn Fn(&Role) -> SystemRecord + Send + Sync),
    ) -> Result<u32, StoreError>;
    /// Bindings matching the filter, by id.
    async fn list_bindings(&self, f: &BindingFilter) -> Result<Vec<Binding>, StoreError>;
    /// ✉ A binding, unless the same one exists (no outbox row then).
    async fn insert_binding(
        &self,
        b: &NewBinding,
        rec: SystemRecord,
    ) -> Result<BindOutcome, StoreError>;
    /// ✉ Deletes a binding and returns it.
    async fn delete_binding(
        &self,
        id: &BindingId,
        rec: SystemRecord,
    ) -> Result<Binding, StoreError>;
    /// Roles, bindings and live projects in one read transaction.
    async fn authz_snapshot(&self, org: &OrgId) -> Result<AuthzSnapshot, StoreError>;
    /// Global `admin` holders (RBAC-007).
    async fn admin_holders(
        &self,
        org: &OrgId,
        group_seen_after: TimestampMs,
    ) -> Result<AdminHolders, StoreError>;
    /// ✉ Links a Slack user (`Constraint("slack_links_user")` when linked to another principal).
    async fn link_slack(
        &self,
        id: &PrincipalId,
        t: &SlackTeamId,
        u: &SlackUserId,
        rec: SystemRecord,
    ) -> Result<(), StoreError>;
    /// ✉ Removes the principal's Slack link.
    async fn unlink_slack(&self, id: &PrincipalId, rec: SystemRecord) -> Result<(), StoreError>;
    /// The Slack user linked to a principal, if any (owner decision on PR #149: the
    /// `slack_unlinked` record and `Principal.slack_user_id` need it). Defaults to
    /// `NotImplemented`, so other implementations need no change.
    async fn slack_link_of(
        &self,
        id: &PrincipalId,
    ) -> Result<Option<(SlackTeamId, SlackUserId)>, StoreError> {
        let _ = id;
        Err(StoreError::NotImplemented)
    }
}
