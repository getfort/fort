//! `Counted`: the store's agents and principals as the API reads them, counting the two lookups
//! an approval's names need (`AgentRepo::get`, `IdentityRepo::get_principal`), with an optional
//! new display for every principal. Everything else forwards to the `FakeStore`.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::identity::{
    BindingId, IssuerUrl, RoleName, SlackTeamId, SlackUserId, TokenId, TokenPrefix,
};
use fort_core::ledger::SystemRecord;
use fort_core::runtime::IntentHashes;
use fort_core::{AgentId, PrincipalId};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, IdentityRepo};
use fort_store::types::{
    AdminHolders, AgentQuery, AgentRecord, AgentTransition, AuthzSnapshot, BeginGeneration,
    BindOutcome, Binding, BindingFilter, DeletedServiceAccount, NewBinding, NewServiceAccount,
    NewToken, NewUser, OrgId, Page, PageOf, Principal, PrincipalFilter, RestartWrite, Role,
    RuntimeOp, StoredToken, TimestampMs, TokenInfo, UserSeen,
};
use fort_testkit::repos::FakeStore;

pub(crate) struct Counted {
    pub(crate) inner: Arc<FakeStore>,
    /// `AgentRepo::get` calls so far.
    pub(crate) agent_gets: AtomicU32,
    /// `IdentityRepo::get_principal` calls so far.
    pub(crate) principal_gets: AtomicU32,
    /// When set, every principal `get_principal` returns shows this display.
    pub(crate) rename: Mutex<Option<String>>,
}

impl Counted {
    pub(crate) fn new(inner: Arc<FakeStore>) -> Self {
        Self {
            inner,
            agent_gets: AtomicU32::new(0),
            principal_gets: AtomicU32::new(0),
            rename: Mutex::new(None),
        }
    }

    /// `(agent_gets, principal_gets)`.
    pub(crate) fn counts(&self) -> (u32, u32) {
        let load = |c: &AtomicU32| c.load(Ordering::SeqCst);
        (load(&self.agent_gets), load(&self.principal_gets))
    }
}

#[async_trait]
impl AgentRepo for Counted {
    async fn list(&self, q: AgentQuery) -> Result<PageOf<AgentRecord>, StoreError> {
        AgentRepo::list(&*self.inner, q).await
    }
    async fn get(&self, id: AgentId) -> Result<Option<AgentRecord>, StoreError> {
        self.agent_gets.fetch_add(1, Ordering::SeqCst);
        AgentRepo::get(&*self.inner, id).await
    }
    async fn desired_all(&self) -> Result<Vec<AgentRecord>, StoreError> {
        AgentRepo::desired_all(&*self.inner).await
    }
    async fn transition(&self, t: AgentTransition) -> Result<AgentRecord, StoreError> {
        self.inner.transition(t).await
    }
    async fn begin_generation(
        &self,
        b: BeginGeneration,
    ) -> Result<(AgentRecord, RuntimeOp), StoreError> {
        self.inner.begin_generation(b).await
    }
    async fn refresh_intent_hashes(
        &self,
        updates: &[(AgentId, IntentHashes)],
    ) -> Result<u32, StoreError> {
        self.inner.refresh_intent_hashes(updates).await
    }
    async fn request_restart(&self, r: RestartWrite) -> Result<(), StoreError> {
        self.inner.request_restart(r).await
    }
}

#[async_trait]
impl IdentityRepo for Counted {
    async fn get_principal(&self, id: &PrincipalId) -> Result<Option<Principal>, StoreError> {
        self.principal_gets.fetch_add(1, Ordering::SeqCst);
        let mut p = self.inner.get_principal(id).await?;
        let rename = self.rename.lock().unwrap().clone();
        if let (Some(p), Some(display)) = (p.as_mut(), rename) {
            p.display = display;
        }
        Ok(p)
    }
    async fn find_user_by_oidc(
        &self,
        org: &OrgId,
        iss: &IssuerUrl,
        sub: &str,
    ) -> Result<Option<Principal>, StoreError> {
        self.inner.find_user_by_oidc(org, iss, sub).await
    }
    async fn find_by_slack(
        &self,
        t: &SlackTeamId,
        u: &SlackUserId,
    ) -> Result<Option<Principal>, StoreError> {
        self.inner.find_by_slack(t, u).await
    }
    async fn list_principals(
        &self,
        f: &PrincipalFilter,
        page: Page,
    ) -> Result<PageOf<Principal>, StoreError> {
        self.inner.list_principals(f, page).await
    }
    async fn create_user(&self, u: &NewUser, rec: SystemRecord) -> Result<Principal, StoreError> {
        self.inner.create_user(u, rec).await
    }
    async fn touch_user(&self, id: &PrincipalId, seen: &UserSeen) -> Result<(), StoreError> {
        self.inner.touch_user(id, seen).await
    }
    async fn claim_placeholder(&self, id: &PrincipalId, display: &str) -> Result<bool, StoreError> {
        self.inner.claim_placeholder(id, display).await
    }
    async fn create_service_account(
        &self,
        a: &NewServiceAccount,
        rec: SystemRecord,
    ) -> Result<Principal, StoreError> {
        self.inner.create_service_account(a, rec).await
    }
    async fn delete_service_account(
        &self,
        id: &PrincipalId,
        rec: SystemRecord,
    ) -> Result<DeletedServiceAccount, StoreError> {
        self.inner.delete_service_account(id, rec).await
    }
    async fn set_disabled(
        &self,
        id: &PrincipalId,
        disabled: bool,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Result<(), StoreError> {
        self.inner.set_disabled(id, disabled, at, rec).await
    }
    async fn insert_token(&self, t: &NewToken, rec: SystemRecord) -> Result<TokenInfo, StoreError> {
        self.inner.insert_token(t, rec).await
    }
    async fn find_token_by_prefix(
        &self,
        p: &TokenPrefix,
    ) -> Result<Option<StoredToken>, StoreError> {
        self.inner.find_token_by_prefix(p).await
    }
    async fn list_tokens(
        &self,
        org: &OrgId,
        principal: Option<&PrincipalId>,
        page: Page,
    ) -> Result<PageOf<TokenInfo>, StoreError> {
        self.inner.list_tokens(org, principal, page).await
    }
    async fn count_active_tokens(
        &self,
        principal: &PrincipalId,
        now: TimestampMs,
    ) -> Result<u32, StoreError> {
        self.inner.count_active_tokens(principal, now).await
    }
    async fn revoke_token(
        &self,
        id: &TokenId,
        at: TimestampMs,
        rec: SystemRecord,
    ) -> Result<TokenInfo, StoreError> {
        self.inner.revoke_token(id, at, rec).await
    }
    async fn touch_token(&self, id: &TokenId, at: TimestampMs) -> Result<(), StoreError> {
        self.inner.touch_token(id, at).await
    }
    async fn list_roles(&self, org: &OrgId) -> Result<Vec<Role>, StoreError> {
        self.inner.list_roles(org).await
    }
    async fn put_role(&self, org: &OrgId, r: &Role, rec: SystemRecord) -> Result<(), StoreError> {
        self.inner.put_role(org, r, rec).await
    }
    async fn delete_role(
        &self,
        org: &OrgId,
        name: &RoleName,
        rec: SystemRecord,
    ) -> Result<(), StoreError> {
        self.inner.delete_role(org, name, rec).await
    }
    async fn sync_builtin_roles(
        &self,
        org: &OrgId,
        cat: &[Role],
        rec: &(dyn Fn(&Role) -> SystemRecord + Send + Sync),
    ) -> Result<u32, StoreError> {
        self.inner.sync_builtin_roles(org, cat, rec).await
    }
    async fn list_bindings(&self, f: &BindingFilter) -> Result<Vec<Binding>, StoreError> {
        self.inner.list_bindings(f).await
    }
    async fn insert_binding(
        &self,
        b: &NewBinding,
        rec: SystemRecord,
    ) -> Result<BindOutcome, StoreError> {
        self.inner.insert_binding(b, rec).await
    }
    async fn delete_binding(
        &self,
        id: &BindingId,
        rec: SystemRecord,
    ) -> Result<Binding, StoreError> {
        self.inner.delete_binding(id, rec).await
    }
    async fn authz_snapshot(&self, org: &OrgId) -> Result<AuthzSnapshot, StoreError> {
        self.inner.authz_snapshot(org).await
    }
    async fn admin_holders(
        &self,
        org: &OrgId,
        group_seen_after: TimestampMs,
    ) -> Result<AdminHolders, StoreError> {
        self.inner.admin_holders(org, group_seen_after).await
    }
    async fn link_slack(
        &self,
        id: &PrincipalId,
        t: &SlackTeamId,
        u: &SlackUserId,
        rec: SystemRecord,
    ) -> Result<(), StoreError> {
        self.inner.link_slack(id, t, u, rec).await
    }
    async fn unlink_slack(&self, id: &PrincipalId, rec: SystemRecord) -> Result<(), StoreError> {
        self.inner.unlink_slack(id, rec).await
    }
    async fn slack_link_of(
        &self,
        id: &PrincipalId,
    ) -> Result<Option<(SlackTeamId, SlackUserId)>, StoreError> {
        self.inner.slack_link_of(id).await
    }
}
