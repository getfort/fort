//! Store and ledger wrappers for race tests: the book's next `open`, `decide_and_grant` or
//! `refuse_and_revoke` write, its next `get`, or its next durable ledger write waits until the
//! test releases it, so a test can run a rebase, supersede, open or cancellation while it is in
//! flight. Everything else goes straight to the `FakeStore` or `FakeLedger`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{Approval, ApprovalDecisionRecord, GrantKey, RefusalReason, SlackRef};
use fort_core::ledger::{
    CheckpointRef, DurableSink, EntryRef, LedgerDraft, LedgerError, LedgerRecord, StreamId,
};
use fort_core::{AgentId, ApprovalId, Generation, GrantId, TimestampMs};
use fort_store::StoreError;
use fort_store::repos::ApprovalRepo;
use fort_store::types::{ApprovalFilter, DecideRow, DecisionUnit, OpenRow, Page, PageOf};
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use tokio::sync::Notify;

/// One held write: `entered` fires when it starts waiting, `release` lets it go.
#[derive(Default)]
pub(crate) struct Held {
    pub entered: Notify,
    pub release: Notify,
}

/// Arms a hold for the next write (`arm`), the next `get` (`arm_read`) or the next durable
/// ledger write (`arm_ledger`).
#[derive(Default)]
pub(crate) struct Stall {
    write: Mutex<Option<Arc<Held>>>,
    read: Mutex<Option<Arc<Held>>>,
    ledger: Mutex<Option<Arc<Held>>>,
}

impl Stall {
    pub(crate) fn arm(&self) -> Arc<Held> {
        arm(&self.write)
    }

    pub(crate) fn arm_read(&self) -> Arc<Held> {
        arm(&self.read)
    }

    pub(crate) fn arm_ledger(&self) -> Arc<Held> {
        arm(&self.ledger)
    }

    async fn wait(&self) {
        hold(&self.write).await;
    }
}

fn arm(slot: &Mutex<Option<Arc<Held>>>) -> Arc<Held> {
    let held = Arc::new(Held::default());
    *slot.lock().unwrap() = Some(Arc::clone(&held));
    held
}

async fn hold(slot: &Mutex<Option<Arc<Held>>>) {
    let held = slot.lock().unwrap().take();
    if let Some(h) = held {
        h.entered.notify_one();
        h.release.notified().await;
    }
}

pub(crate) struct StallingRepo {
    pub inner: Arc<FakeStore>,
    pub stall: Arc<Stall>,
}

#[async_trait]
impl ApprovalRepo for StallingRepo {
    async fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> Result<OpenRow, StoreError> {
        self.stall.wait().await;
        self.inner.open(a, outbox).await
    }
    async fn decide_and_grant(&self, u: &DecisionUnit) -> Result<DecideRow, StoreError> {
        self.stall.wait().await;
        self.inner.decide_and_grant(u).await
    }
    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        ApprovalRepo::expire_due(&*self.inner, now, limit).await
    }
    async fn refuse_for_agent(
        &self,
        a: AgentId,
        before: Option<Generation>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        self.inner.refuse_for_agent(a, before, r, now).await
    }
    async fn refuse_and_revoke(
        &self,
        approvals: &[ApprovalId],
        grants: &[GrantId],
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError> {
        self.stall.wait().await;
        self.inner
            .refuse_and_revoke(approvals, grants, r, now)
            .await
    }
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), StoreError> {
        self.inner.set_slack_ref(id, r).await
    }
    async fn load_pending(&self) -> Result<Vec<Approval>, StoreError> {
        self.inner.load_pending().await
    }
    async fn load_declined_since(
        &self,
        since: TimestampMs,
    ) -> Result<Vec<(GrantKey, ApprovalId, TimestampMs)>, StoreError> {
        self.inner.load_declined_since(since).await
    }
    async fn get(
        &self,
        id: ApprovalId,
    ) -> Result<Option<(Approval, Vec<ApprovalDecisionRecord>)>, StoreError> {
        hold(&self.stall.read).await;
        ApprovalRepo::get(&*self.inner, id).await
    }
    async fn list(&self, f: &ApprovalFilter, page: Page) -> Result<PageOf<Approval>, StoreError> {
        ApprovalRepo::list(&*self.inner, f, page).await
    }
    async fn purge_terminal_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.inner.purge_terminal_before(before, limit).await
    }
}

pub(crate) struct StallingLedger {
    pub inner: Arc<FakeLedger>,
    pub stall: Arc<Stall>,
}

#[async_trait]
impl DurableSink for StallingLedger {
    async fn record_durable(
        &self,
        rec: LedgerRecord,
        timeout: Duration,
    ) -> Result<EntryRef, LedgerError> {
        hold(&self.stall.ledger).await;
        self.inner.record_durable(rec, timeout).await
    }
    async fn force_checkpoint(
        &self,
        stream: &StreamId,
        timeout: Duration,
    ) -> Result<CheckpointRef, LedgerError> {
        self.inner.force_checkpoint(stream, timeout).await
    }
}
