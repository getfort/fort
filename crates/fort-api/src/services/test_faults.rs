//! Per-method store faults for the M08h tests: `FakeStore` behind [`Faults`], whose n-th call
//! of a chosen write fails.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::gate::AgentIds;
use fort_core::runtime::ApplyId;
use fort_core::toolhost::{ToolServerId, ToolServerStatus};
use fort_core::{BundleHash, OrgId, TimestampMs};
use fort_store::StoreError;
use fort_store::repos::{BundleRepo, ToolServerRepo};
use fort_store::types::{
    ActiveBundle, ApplyRecord, BundleSummary, CommitApply, Page, PageOf, SealedBlob, SpecRefresh,
    StageApply, StoredBundle, ToolServerQuery, ToolServerRecord,
};
use fort_testkit::repos::FakeStore;

/// The store methods [`Faults`] can fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    StageApply,
    CommitApply,
    AbortApply,
    RefreshSpecHashes,
    /// `AgentRepo::list`.
    ListAgents,
}

/// `FakeStore` with per-method faults: the n-th call (0-based) of a method fails with an error.
pub struct Faults {
    pub inner: Arc<FakeStore>,
    plan: Mutex<HashMap<Method, Vec<(u32, StoreError)>>>,
    seen: Mutex<HashMap<Method, u32>>,
    pauses: Mutex<HashMap<Method, Arc<Pause>>>,
}

/// A hold on the next call of a method: it says when the call has arrived, and waits to be
/// released.
#[derive(Default)]
pub struct Pause {
    /// Notified when a call reaches the hold.
    pub reached: tokio::sync::Notify,
    /// Notify it to let the held call go on.
    pub release: tokio::sync::Notify,
}

impl Faults {
    pub fn new(inner: Arc<FakeStore>) -> Self {
        Self {
            inner,
            plan: Mutex::default(),
            seen: Mutex::default(),
            pauses: Mutex::default(),
        }
    }

    /// Holds the next call of `m` before it runs, until the returned pause is released (the
    /// hold is used once).
    pub fn pause_before(&self, m: Method) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        self.pauses.lock().unwrap().insert(m, pause.clone());
        pause
    }

    async fn hold(&self, m: Method) {
        let pause = self.pauses.lock().unwrap().remove(&m);
        if let Some(p) = pause {
            p.reached.notify_one();
            p.release.notified().await;
        }
    }

    /// The `nth` call of `m` from now (0 = the next one) fails with `e`.
    pub fn fail(&self, m: Method, nth: u32, e: StoreError) {
        let seen = *self.seen.lock().unwrap().get(&m).unwrap_or(&0);
        self.plan
            .lock()
            .unwrap()
            .entry(m)
            .or_default()
            .push((seen + nth, e));
    }

    /// The next `n` calls of `m` fail with `e`.
    pub fn fail_next(&self, m: Method, n: u32, e: &StoreError) {
        for i in 0..n {
            self.fail(m, i, e.clone());
        }
    }

    pub fn check(&self, m: Method) -> Result<(), StoreError> {
        let n = {
            let mut seen = self.seen.lock().unwrap();
            let n = seen.entry(m).or_insert(0);
            let at = *n;
            *n += 1;
            at
        };
        let mut plan = self.plan.lock().unwrap();
        let list = plan.entry(m).or_default();
        match list.iter().position(|(at, _)| *at == n) {
            Some(i) => Err(list.remove(i).1),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl BundleRepo for Faults {
    async fn get(&self, h: &BundleHash) -> Result<Option<StoredBundle>, StoreError> {
        self.inner.get(h).await
    }

    async fn active(&self, org: &OrgId) -> Result<Option<ActiveBundle>, StoreError> {
        self.inner.active(org).await
    }

    async fn list(&self, page: Page) -> Result<PageOf<BundleSummary>, StoreError> {
        BundleRepo::list(&*self.inner, page).await
    }

    async fn get_apply(&self, id: ApplyId) -> Result<Option<ApplyRecord>, StoreError> {
        self.inner.get_apply(id).await
    }

    async fn legacy_wideners(&self, agent: fort_core::AgentId) -> Result<Vec<ApplyId>, StoreError> {
        self.inner.legacy_wideners(agent).await
    }

    async fn find_apply_by_request(
        &self,
        org: &OrgId,
        r: &fort_core::runtime::OpId,
    ) -> Result<Option<ApplyRecord>, StoreError> {
        self.inner.find_apply_by_request(org, r).await
    }

    async fn stage_apply(&self, s: StageApply) -> Result<ApplyRecord, StoreError> {
        self.hold(Method::StageApply).await;
        self.check(Method::StageApply)?;
        self.inner.stage_apply(s).await
    }

    async fn commit_apply(&self, c: CommitApply) -> Result<(ApplyRecord, AgentIds), StoreError> {
        self.check(Method::CommitApply)?;
        self.inner.commit_apply(c).await
    }

    async fn abort_apply(
        &self,
        id: ApplyId,
        reason: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.check(Method::AbortApply)?;
        self.inner.abort_apply(id, reason, now).await
    }

    async fn staged_applies(&self) -> Result<Vec<ApplyRecord>, StoreError> {
        self.inner.staged_applies().await
    }
}

#[async_trait]
impl ToolServerRepo for Faults {
    async fn list(&self, q: ToolServerQuery) -> Result<PageOf<ToolServerRecord>, StoreError> {
        ToolServerRepo::list(&*self.inner, q).await
    }

    async fn desired_all(&self) -> Result<Vec<ToolServerRecord>, StoreError> {
        self.inner.desired_all().await
    }

    async fn set_status(
        &self,
        id: &ToolServerId,
        s: &ToolServerStatus,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.inner.set_status(id, s, now).await
    }

    async fn set_rev(
        &self,
        id: &ToolServerId,
        rev: u32,
        container: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.inner.set_rev(id, rev, container, now).await
    }

    async fn set_relay_token(
        &self,
        id: &ToolServerId,
        t: &SealedBlob,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.inner.set_relay_token(id, t, now).await
    }

    async fn refresh_spec_hashes(&self, rows: &[SpecRefresh]) -> Result<u32, StoreError> {
        self.check(Method::RefreshSpecHashes)?;
        self.inner.refresh_spec_hashes(rows).await
    }
}

/// A [`ProjectSetListener`](super::state::ProjectSetListener) that counts its calls: the test
/// world's default, and a spy for the tests that check when it is told.
#[derive(Debug, Default)]
pub struct CountingProjectSet(pub std::sync::atomic::AtomicU32);

impl CountingProjectSet {
    /// The calls so far.
    pub fn calls(&self) -> u32 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[async_trait]
impl super::state::ProjectSetListener for CountingProjectSet {
    async fn project_set_changed(&self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A [`WriterHealthSource`](fort_core::ledger::WriterHealthSource) answering what a test sets;
/// the test world's default is a healthy, idle writer.
#[derive(Debug)]
pub struct FakeWriterHealth(pub Mutex<Option<fort_core::ledger::WriterHealth>>);

impl Default for FakeWriterHealth {
    fn default() -> Self {
        Self(Mutex::new(Some(fort_core::ledger::WriterHealth {
            state: fort_core::ledger::WriterState::Ok,
            decision_queue_depth: 0,
            decision_queue_capacity: 8192,
            oldest_uncovered: None,
        })))
    }
}

impl fort_core::ledger::WriterHealthSource for FakeWriterHealth {
    fn writer_health(&self) -> Option<fort_core::ledger::WriterHealth> {
        *self.0.lock().unwrap()
    }
}
