//! Test support for the book: an in-memory store over the three repositories the book uses
//! (one transaction per call, refused writes leave nothing behind, queued faults). The stop
//! switch, notifier and fixtures the tests steer are in `test_fixtures.rs`. `fort-testkit`'s `FakeStore` needs a full agent,
//! bundle and sandbox world for every approval row; these tests exercise the book's indices.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalState, ChallengeState, Grant, GrantKey, GrantState,
    RefusalReason, SlackRef, StepUpChallenge, StepUpFailure,
};
use fort_core::ledger::LedgerDraft;
use fort_core::{AgentId, ApprovalId, ChallengeId, DecisionId, Generation, GrantId, TimestampMs};
use fort_store::error::StoreError;
use fort_store::repos::{ApprovalRepo, GrantRepo, StepUpRepo};
use fort_store::types::{
    ApprovalFilter, ConsumeRow, DecideRow, DecisionUnit, OpenRow, Page, PageOf,
};

pub(crate) use super::test_fixtures::{Rig, TestStops, agent, ask, decision, grant_for, project};

pub(crate) const T0: i64 = 1_700_000_000_000;

pub(crate) const fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

/// The store's tables the book reads and writes.
#[derive(Clone, Debug, Default)]
pub(crate) struct Mem {
    pub approvals: BTreeMap<ApprovalId, Approval>,
    pub grants: BTreeMap<GrantId, Grant>,
    pub declined: Vec<(GrantKey, ApprovalId, TimestampMs)>,
    pub outbox: Vec<LedgerDraft>,
    pub consumed_by: Vec<DecisionId>,
    pub abandoned: u32,
}

type Hook = Box<dyn Fn() + Send + Sync>;

/// One lock over [`Mem`]; each call is a transaction on a copy kept only on `Ok`.
#[derive(Default)]
pub(crate) struct MemStore {
    mem: Mutex<Mem>,
    faults: Mutex<VecDeque<StoreError>>,
    write_fault: Mutex<Option<(u32, StoreError)>>,
    conflict_next: AtomicBool,
    stall: Mutex<Option<Arc<tokio::sync::Notify>>>,
    /// Every `consume_many` call, committed or not.
    pub consume_calls: AtomicU32,
    hook: Mutex<Option<Hook>>,
}

impl MemStore {
    /// The next call fails with `e` and changes nothing.
    pub(crate) fn fail_next(&self, e: StoreError) {
        self.faults.lock().unwrap().push_back(e);
    }

    /// The write after `skip` more writes fails with `e` and changes nothing; reads pass.
    pub(crate) fn fail_write_after(&self, skip: u32, e: StoreError) {
        *self.write_fault.lock().unwrap() = Some((skip, e));
    }

    /// The next `consume_many` answers `Conflict` (another writer got there first).
    pub(crate) fn conflict_next_consume(&self) {
        self.conflict_next.store(true, Ordering::SeqCst);
    }

    /// `open` and `consume_many` wait until the returned handle is notified (a slow write the
    /// gate's timeout cancels); the next write after that runs normally.
    pub(crate) fn stall(&self) -> Arc<tokio::sync::Notify> {
        let n = Arc::new(tokio::sync::Notify::new());
        *self.stall.lock().unwrap() = Some(Arc::clone(&n));
        n
    }

    async fn wait_if_stalled(&self) {
        let stalled = self.stall.lock().unwrap().take();
        if let Some(n) = stalled {
            n.notified().await;
        }
    }

    /// Runs `f` inside every write, before it commits.
    pub(crate) fn on_write(&self, f: impl Fn() + Send + Sync + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(f));
    }

    pub(crate) fn mem(&self) -> Mem {
        self.mem.lock().unwrap().clone()
    }

    pub(crate) fn edit(&self, f: impl FnOnce(&mut Mem)) {
        f(&mut self.mem.lock().unwrap());
    }

    fn read<T>(&self, f: impl FnOnce(&Mem) -> T) -> Result<T, StoreError> {
        if let Some(e) = self.faults.lock().unwrap().pop_front() {
            return Err(e);
        }
        Ok(f(&self.mem.lock().unwrap()))
    }

    fn write<T>(&self, f: impl FnOnce(&mut Mem) -> Result<T, StoreError>) -> Result<T, StoreError> {
        if let Some(e) = self.faults.lock().unwrap().pop_front() {
            return Err(e);
        }
        let mut wf = self.write_fault.lock().unwrap();
        match wf.take() {
            Some((0, e)) => return Err(e),
            Some((n, e)) => *wf = Some((n - 1, e)),
            None => {}
        }
        drop(wf);
        if let Some(h) = self.hook.lock().unwrap().as_ref() {
            h();
        }
        let mut mem = self.mem.lock().unwrap();
        let mut next = mem.clone();
        let out = f(&mut next)?;
        *mem = next;
        Ok(out)
    }

    /// What M05b's decide commits: the decision, the grant on approve, the cooldown on deny.
    pub(crate) fn commit_decision(&self, id: ApprovalId, grant: Option<&Grant>, now: TimestampMs) {
        self.edit(|m| {
            let a = m.approvals.get_mut(&id).unwrap();
            assert_eq!(a.state, ApprovalState::Pending);
            a.decided_at = Some(now);
            if let Some(g) = grant {
                a.state = ApprovalState::Approved;
                m.grants.insert(g.id, g.clone());
            } else {
                a.state = ApprovalState::Denied;
                let key = key_of(a);
                m.declined.push((key, id, now));
            }
        });
    }
}

pub(crate) fn key_of(a: &Approval) -> GrantKey {
    GrantKey {
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
    }
}

#[async_trait]
impl ApprovalRepo for MemStore {
    async fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> Result<OpenRow, StoreError> {
        self.wait_if_stalled().await;
        self.write(|m| {
            let key = key_of(a);
            let pending = m
                .approvals
                .values()
                .find(|x| x.state == ApprovalState::Pending && key_of(x) == key);
            if let Some(x) = pending {
                return Ok(OpenRow::Existing(x.id));
            }
            m.approvals.insert(a.id, a.clone());
            m.outbox.extend(outbox.iter().cloned());
            Ok(OpenRow::Created)
        })
    }
    async fn decide_and_grant(&self, _: &DecisionUnit) -> Result<DecideRow, StoreError> {
        Err(StoreError::Io)
    }
    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        self.write(|m| {
            let due: Vec<ApprovalId> = m
                .approvals
                .values()
                .filter(|a| a.state == ApprovalState::Pending && a.expires_at <= now)
                .map(|a| a.id)
                .take(limit as usize)
                .collect();
            for id in &due {
                m.approvals.get_mut(id).unwrap().state = ApprovalState::Expired;
            }
            Ok(due)
        })
    }
    async fn refuse_for_agent(
        &self,
        _: AgentId,
        _: Option<Generation>,
        _: RefusalReason,
        _: TimestampMs,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        Err(StoreError::Io)
    }
    async fn refuse_and_revoke(
        &self,
        _: &[ApprovalId],
        _: &[GrantId],
        _: RefusalReason,
        _: TimestampMs,
    ) -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError> {
        Err(StoreError::Io)
    }
    async fn set_slack_ref(&self, _: ApprovalId, _: &SlackRef) -> Result<(), StoreError> {
        Err(StoreError::Io)
    }
    async fn load_pending(&self) -> Result<Vec<Approval>, StoreError> {
        self.read(|m| {
            let p = m.approvals.values();
            p.filter(|a| a.state == ApprovalState::Pending)
                .cloned()
                .collect()
        })
    }
    async fn load_declined_since(
        &self,
        since: TimestampMs,
    ) -> Result<Vec<(GrantKey, ApprovalId, TimestampMs)>, StoreError> {
        self.read(|m| {
            m.declined
                .iter()
                .filter(|d| d.2 >= since)
                .copied()
                .collect()
        })
    }
    async fn get(
        &self,
        id: ApprovalId,
    ) -> Result<Option<(Approval, Vec<ApprovalDecisionRecord>)>, StoreError> {
        self.read(|m| m.approvals.get(&id).map(|a| (a.clone(), Vec::new())))
    }
    async fn list(&self, _: &ApprovalFilter, _: Page) -> Result<PageOf<Approval>, StoreError> {
        Err(StoreError::Io)
    }
    async fn purge_terminal_before(&self, _: TimestampMs, _: u32) -> Result<u64, StoreError> {
        Err(StoreError::Io)
    }
}

#[async_trait]
impl GrantRepo for MemStore {
    async fn consume_many(
        &self,
        items: &[(GrantId, u32)],
        by: DecisionId,
        now: TimestampMs,
    ) -> Result<ConsumeRow, StoreError> {
        self.consume_calls.fetch_add(1, Ordering::SeqCst);
        self.wait_if_stalled().await;
        let conflict = self.conflict_next.swap(false, Ordering::SeqCst);
        self.write(|m| {
            if conflict {
                return Ok(ConsumeRow::Conflict);
            }
            for (id, expected) in items {
                let Some(g) = m.grants.get_mut(id) else {
                    return Ok(ConsumeRow::Conflict);
                };
                let live = g.state == GrantState::Active && g.expires_at > now;
                if !live || g.remaining_uses != *expected {
                    return Ok(ConsumeRow::Conflict);
                }
                g.remaining_uses -= 1;
                g.last_used_at = Some(now);
                if g.remaining_uses == 0 {
                    g.state = GrantState::Exhausted;
                }
            }
            m.consumed_by.push(by);
            Ok(ConsumeRow::Ok)
        })
    }
    async fn expire_due(&self, now: TimestampMs, limit: u32) -> Result<Vec<GrantId>, StoreError> {
        self.write(|m| {
            let due: Vec<GrantId> = m
                .grants
                .values()
                .filter(|g| g.state == GrantState::Active && g.expires_at <= now)
                .map(|g| g.id)
                .take(limit as usize)
                .collect();
            for id in &due {
                m.grants.get_mut(id).unwrap().state = GrantState::Expired;
            }
            Ok(due)
        })
    }
    async fn load_active(&self, now: TimestampMs) -> Result<Vec<Grant>, StoreError> {
        self.read(|m| {
            let g = m.grants.values();
            g.filter(|g| g.state == GrantState::Active && g.expires_at > now)
                .cloned()
                .collect()
        })
    }
    async fn for_approval(&self, id: ApprovalId) -> Result<Option<Grant>, StoreError> {
        self.read(|m| m.grants.values().find(|g| g.approval_id == id).cloned())
    }
}

#[async_trait]
impl StepUpRepo for MemStore {
    async fn create(&self, _: &StepUpChallenge, _: u32) -> Result<(), StoreError> {
        Err(StoreError::Io)
    }
    async fn get(&self, _: ChallengeId) -> Result<Option<StepUpChallenge>, StoreError> {
        Ok(None)
    }
    async fn fail(
        &self,
        _: ChallengeId,
        _: StepUpFailure,
        _: TimestampMs,
    ) -> Result<(), StoreError> {
        Err(StoreError::Io)
    }
    async fn cancel(&self, _: ChallengeId, _: TimestampMs) -> Result<ChallengeState, StoreError> {
        Err(StoreError::Io)
    }
    async fn abandon_waiting(&self, _: TimestampMs) -> Result<u32, StoreError> {
        self.write(|m| {
            m.abandoned += 1;
            Ok(0)
        })
    }
    async fn expire_due(&self, _: TimestampMs, _: u32) -> Result<Vec<ChallengeId>, StoreError> {
        Ok(Vec::new()) // it keeps no challenges
    }
    async fn purge_finished_before(&self, _: TimestampMs, _: u32) -> Result<u64, StoreError> {
        Err(StoreError::Io)
    }
}
