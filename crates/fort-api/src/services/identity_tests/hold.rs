//! The identity service's store: `FakeStore`, with `authz_snapshot` held on demand. A change's
//! rebuild reads the snapshot after its write, so a held read stops the change between its
//! commit and its follow-up (`identity_change_survives_cancellation`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use fort_core::PrincipalId;
use fort_core::identity::{
    BindingId, IssuerUrl, RoleName, SlackTeamId, SlackUserId, TokenId, TokenPrefix,
};
use fort_core::ledger::SystemRecord;
use fort_core::{OrgId, TimestampMs};
use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::{
    AdminHolders, AuthzSnapshot, BindOutcome, Binding, BindingFilter, DeletedServiceAccount,
    NewBinding, NewServiceAccount, NewToken, NewUser, Page, PageOf, Principal, PrincipalFilter,
    Role, StoredToken, TokenInfo, UserSeen,
};
use fort_testkit::FakeStore;
use tokio::sync::Notify;

/// `FakeStore`; while `armed`, the next `authz_snapshot` signals `reached` and waits for
/// `release`; while `fail`, the next one answers `Io`, once.
pub(super) struct Held {
    pub(super) store: Arc<FakeStore>,
    pub(super) armed: AtomicBool,
    pub(super) reached: Notify,
    pub(super) release: Notify,
    pub(super) fail: AtomicBool,
}

impl Held {
    pub(super) fn new(store: Arc<FakeStore>) -> Self {
        Self {
            store,
            armed: AtomicBool::new(false),
            reached: Notify::new(),
            release: Notify::new(),
            fail: AtomicBool::new(false),
        }
    }
}

type R<T> = Result<T, StoreError>;

#[async_trait]
impl IdentityRepo for Held {
    async fn get_principal(&self, id: &PrincipalId) -> R<Option<Principal>> {
        self.store.get_principal(id).await
    }
    async fn find_user_by_oidc(&self, o: &OrgId, i: &IssuerUrl, s: &str) -> R<Option<Principal>> {
        self.store.find_user_by_oidc(o, i, s).await
    }
    async fn find_by_slack(&self, t: &SlackTeamId, u: &SlackUserId) -> R<Option<Principal>> {
        self.store.find_by_slack(t, u).await
    }
    async fn list_principals(&self, f: &PrincipalFilter, p: Page) -> R<PageOf<Principal>> {
        self.store.list_principals(f, p).await
    }
    async fn create_user(&self, u: &NewUser, rec: SystemRecord) -> R<Principal> {
        self.store.create_user(u, rec).await
    }
    async fn touch_user(&self, id: &PrincipalId, seen: &UserSeen) -> R<()> {
        self.store.touch_user(id, seen).await
    }
    async fn claim_placeholder(&self, id: &PrincipalId, display: &str) -> R<bool> {
        self.store.claim_placeholder(id, display).await
    }
    async fn create_service_account(&self, a: &NewServiceAccount, r: SystemRecord) -> R<Principal> {
        self.store.create_service_account(a, r).await
    }
    async fn delete_service_account(
        &self,
        id: &PrincipalId,
        r: SystemRecord,
    ) -> R<DeletedServiceAccount> {
        self.store.delete_service_account(id, r).await
    }
    async fn set_disabled(
        &self,
        id: &PrincipalId,
        d: bool,
        at: TimestampMs,
        r: SystemRecord,
    ) -> R<()> {
        self.store.set_disabled(id, d, at, r).await
    }
    async fn insert_token(&self, t: &NewToken, rec: SystemRecord) -> R<TokenInfo> {
        self.store.insert_token(t, rec).await
    }
    async fn find_token_by_prefix(&self, p: &TokenPrefix) -> R<Option<StoredToken>> {
        self.store.find_token_by_prefix(p).await
    }
    async fn list_tokens(
        &self,
        o: &OrgId,
        p: Option<&PrincipalId>,
        page: Page,
    ) -> R<PageOf<TokenInfo>> {
        self.store.list_tokens(o, p, page).await
    }
    async fn count_active_tokens(&self, p: &PrincipalId, now: TimestampMs) -> R<u32> {
        self.store.count_active_tokens(p, now).await
    }
    async fn revoke_token(&self, id: &TokenId, at: TimestampMs, rec: SystemRecord) -> R<TokenInfo> {
        self.store.revoke_token(id, at, rec).await
    }
    async fn touch_token(&self, id: &TokenId, at: TimestampMs) -> R<()> {
        self.store.touch_token(id, at).await
    }
    async fn list_roles(&self, org: &OrgId) -> R<Vec<Role>> {
        self.store.list_roles(org).await
    }
    async fn put_role(&self, org: &OrgId, r: &Role, rec: SystemRecord) -> R<()> {
        self.store.put_role(org, r, rec).await
    }
    async fn delete_role(&self, org: &OrgId, n: &RoleName, rec: SystemRecord) -> R<()> {
        self.store.delete_role(org, n, rec).await
    }
    async fn sync_builtin_roles(
        &self,
        org: &OrgId,
        cat: &[Role],
        rec: &(dyn Fn(&Role) -> SystemRecord + Send + Sync),
    ) -> R<u32> {
        self.store.sync_builtin_roles(org, cat, rec).await
    }
    async fn list_bindings(&self, f: &BindingFilter) -> R<Vec<Binding>> {
        self.store.list_bindings(f).await
    }
    async fn insert_binding(&self, b: &NewBinding, rec: SystemRecord) -> R<BindOutcome> {
        self.store.insert_binding(b, rec).await
    }
    async fn delete_binding(&self, id: &BindingId, rec: SystemRecord) -> R<Binding> {
        self.store.delete_binding(id, rec).await
    }
    async fn authz_snapshot(&self, org: &OrgId) -> R<AuthzSnapshot> {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.reached.notify_one();
            self.release.notified().await;
        }
        if self.fail.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        self.store.authz_snapshot(org).await
    }
    async fn admin_holders(&self, org: &OrgId, after: TimestampMs) -> R<AdminHolders> {
        self.store.admin_holders(org, after).await
    }
    async fn link_slack(
        &self,
        id: &PrincipalId,
        t: &SlackTeamId,
        u: &SlackUserId,
        rec: SystemRecord,
    ) -> R<()> {
        self.store.link_slack(id, t, u, rec).await
    }
    async fn unlink_slack(&self, id: &PrincipalId, rec: SystemRecord) -> R<()> {
        self.store.unlink_slack(id, rec).await
    }
    async fn slack_link_of(&self, id: &PrincipalId) -> R<Option<(SlackTeamId, SlackUserId)>> {
        self.store.slack_link_of(id).await
    }
}
