//! The approval book's grant and approval writes for the pipeline tests, answered late on demand:
//! a consume held in step 7, one that outlives its decision, or an open held inside the swap lock.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, Grant, GrantKey, RefusalReason, SlackRef,
};
use fort_core::ledger::LedgerDraft;
use fort_core::{AgentId, ApprovalId, DecisionId, Generation, GrantId, TimestampMs};
use fort_store::StoreError;
use fort_store::repos::{ApprovalRepo, GrantRepo};
use fort_store::types::{
    ApprovalFilter, ConsumeRow, DecideRow, DecisionUnit, OpenRow, Page, PageOf,
};
use fort_testkit::TestClock;
use fort_testkit::repos::FakeStore;
use tokio::sync::Notify;

/// The book's grant writes, through the `FakeStore`, answered late while a test says so: each
/// consume commits, then takes `delay` (on both the test clock and tokio's), then waits for a
/// `release` while `stalled`.
#[derive(Default)]
pub(super) struct SlowRepos {
    pub(super) store: Arc<FakeStore>,
    pub(super) clock: TestClock,
    pub(super) delay: Mutex<Duration>,
    pub(super) stalled: Mutex<Option<Arc<Notify>>>,
    /// A consume's store write committed (one stored permit).
    pub(super) started: Notify,
}

impl SlowRepos {
    /// Holds every consume until the returned notify is told.
    pub(super) fn stall(&self) -> Arc<Notify> {
        let n = Arc::new(Notify::new());
        *self.stalled.lock().unwrap() = Some(Arc::clone(&n));
        n
    }
}

#[async_trait]
impl GrantRepo for SlowRepos {
    async fn consume_many(
        &self,
        items: &[(GrantId, u32)],
        by: DecisionId,
        now: TimestampMs,
    ) -> Result<ConsumeRow, StoreError> {
        let row = self.store.consume_many(items, by, now).await;
        self.started.notify_one();
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            self.clock.advance(delay);
            tokio::time::sleep(delay).await;
        }
        let stalled = self.stalled.lock().unwrap().clone();
        if let Some(n) = stalled {
            n.notified().await;
        }
        row
    }
    async fn expire_due(&self, now: TimestampMs, limit: u32) -> Result<Vec<GrantId>, StoreError> {
        GrantRepo::expire_due(&*self.store, now, limit).await
    }
    async fn load_active(&self, now: TimestampMs) -> Result<Vec<Grant>, StoreError> {
        self.store.load_active(now).await
    }
    async fn for_approval(&self, id: ApprovalId) -> Result<Option<Grant>, StoreError> {
        self.store.for_approval(id).await
    }
}

/// The book's approval writes, through the `FakeStore`, with `open` held while a test says so:
/// the open commits, signals `entered`, then waits for the release while `stalled`. Every other
/// method is the store's.
#[derive(Default)]
pub(super) struct SlowApprovals {
    pub(super) store: Arc<FakeStore>,
    pub(super) stalled: Mutex<Option<Arc<Notify>>>,
    /// An open's store write committed (one stored permit).
    pub(super) entered: Notify,
}

impl SlowApprovals {
    /// Holds every open until the returned notify is told.
    pub(super) fn stall_open(&self) -> Arc<Notify> {
        let n = Arc::new(Notify::new());
        *self.stalled.lock().unwrap() = Some(Arc::clone(&n));
        n
    }
}

#[async_trait]
impl ApprovalRepo for SlowApprovals {
    async fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> Result<OpenRow, StoreError> {
        let row = self.store.open(a, outbox).await;
        self.entered.notify_one();
        let stalled = self.stalled.lock().unwrap().clone();
        if let Some(n) = stalled {
            n.notified().await;
        }
        row
    }
    async fn decide_and_grant(&self, u: &DecisionUnit) -> Result<DecideRow, StoreError> {
        self.store.decide_and_grant(u).await
    }
    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        ApprovalRepo::expire_due(&*self.store, now, limit).await
    }
    async fn refuse_for_agent(
        &self,
        a: AgentId,
        before_gen: Option<Generation>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        self.store.refuse_for_agent(a, before_gen, r, now).await
    }
    async fn refuse_and_revoke(
        &self,
        approvals: &[ApprovalId],
        grants: &[GrantId],
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError> {
        self.store
            .refuse_and_revoke(approvals, grants, r, now)
            .await
    }
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), StoreError> {
        self.store.set_slack_ref(id, r).await
    }
    async fn load_pending(&self) -> Result<Vec<Approval>, StoreError> {
        self.store.load_pending().await
    }
    async fn load_declined_since(
        &self,
        since: TimestampMs,
    ) -> Result<Vec<(GrantKey, ApprovalId, TimestampMs)>, StoreError> {
        self.store.load_declined_since(since).await
    }
    async fn get(
        &self,
        id: ApprovalId,
    ) -> Result<Option<(Approval, Vec<ApprovalDecisionRecord>)>, StoreError> {
        ApprovalRepo::get(&*self.store, id).await
    }
    async fn list(&self, f: &ApprovalFilter, page: Page) -> Result<PageOf<Approval>, StoreError> {
        self.store.list(f, page).await
    }
    async fn purge_terminal_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.store.purge_terminal_before(before, limit).await
    }
}
