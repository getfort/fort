//! Test support for the stop switch: a `StopRepo` over the book's [`MemStore`] (one transaction
//! per call, queued faults), an `ApprovalRepo` that adds the startup `refuse_and_revoke` to it,
//! a reconcile recorder, and a rig wiring a real [`Stops`] to a real book.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalState, GrantKey, GrantState, RefusalReason, SlackRef,
    StopRecord, StopScope, StopSwitch,
};
use fort_core::approval::{Grant, GrantScope, StopReason};
use fort_core::identity::{AuthzTarget, Caller, Permission, PermissionCheck, ProjectSet};
use fort_core::ledger::LedgerDraft;
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::runtime::ReconcileTrigger;
use fort_core::{
    ActorRef, AgentId, ApprovalId, Clock, Generation, GrantId, MonotonicInstant, PrincipalId,
    StopId, SystemClock, TimestampMs,
};
use fort_store::error::StoreError;
use fort_store::repos::{AgentRepo, ApprovalRepo, BundleRepo, GrantRepo, StepUpRepo, StopRepo};
use fort_store::types::{
    ApprovalFilter, DecideRow, DecisionUnit, EngageRow, OpenRow, Page, PageOf, ReleaseUnit,
    StopUnit,
};
use tokio::sync::Notify;

use super::{AgentDirectory, Stops, StopsDeps};
use crate::book::test_store::{MemStore, ask, grant_for, key_of};
use crate::book::{ApprovalBook, BookDeps, OpenOutcome};

/// `stops` beside a [`MemStore`]: engage refuses and revokes the covered rows there.
#[derive(Default)]
pub(crate) struct MemStops {
    pub mem: Arc<MemStore>,
    pub rows: Mutex<BTreeMap<StopId, StopRecord>>,
    pub engaged: Mutex<Vec<StopUnit>>,
    pub released: Mutex<Vec<ReleaseUnit>>,
    /// Every `engage` call, failed or not.
    pub attempts: AtomicU32,
    faults: Mutex<VecDeque<StoreError>>,
    /// While set, every `engage` and `release` fails with `Io`.
    pub down: AtomicBool,
    /// While set, the book's `refuse_and_revoke` fails with `Io`.
    pub refuse_down: AtomicBool,
    /// While set, a `release` waits for it after it committed.
    pub after_release: Mutex<Option<Arc<Notify>>>,
}

impl MemStops {
    pub(crate) fn over(mem: Arc<MemStore>) -> Self {
        Self {
            mem,
            ..Self::default()
        }
    }

    /// The next `engage` or `release` fails with `e` and changes nothing.
    pub(crate) fn fail_next(&self, e: StoreError) {
        self.faults.lock().unwrap().push_back(e);
    }

    fn fault(&self) -> Result<(), StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        self.faults.lock().unwrap().pop_front().map_or(Ok(()), Err)
    }

    /// Every outbox draft written, in order.
    pub(crate) fn outbox(&self) -> Vec<LedgerDraft> {
        let mut out: Vec<LedgerDraft> = Vec::new();
        out.extend(
            self.engaged
                .lock()
                .unwrap()
                .iter()
                .flat_map(|u| u.outbox.clone()),
        );
        out.extend(
            self.released
                .lock()
                .unwrap()
                .iter()
                .flat_map(|u| u.outbox.clone()),
        );
        out
    }
}

fn covers(scope: StopScope, a: AgentId) -> bool {
    scope == StopScope::All || scope == StopScope::Agent(a)
}

#[async_trait]
impl StopRepo for MemStops {
    async fn engage(&self, u: &StopUnit) -> Result<EngageRow, StoreError> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        self.fault()?;
        let mut rows = self.rows.lock().unwrap();
        if rows.contains_key(&u.stop.id) {
            return Err(StoreError::Constraint("stops_pkey"));
        }
        let active = |s: &StopRecord| s.released_at.is_none() && s.scope == u.stop.scope;
        if rows.values().any(active) {
            return Err(StoreError::Constraint("stops_one_active"));
        }
        let (scope, at) = (u.stop.scope, u.stop.stopped_at);
        let cause = match scope {
            StopScope::Agent(_) => RefusalReason::AgentStopped,
            StopScope::All => RefusalReason::GlobalStop,
        };
        let mut out = EngageRow::default();
        self.mem.edit(|m| {
            for a in m.approvals.values_mut() {
                if covers(scope, a.agent_id) && a.state == ApprovalState::Pending {
                    a.state = ApprovalState::Refused;
                    a.refusal_reason = Some(cause);
                    a.decided_at = Some(at);
                    out.refused.push(a.id);
                }
            }
            for g in m.grants.values_mut() {
                if covers(scope, g.agent_id) && g.state == GrantState::Active {
                    g.state = GrantState::Revoked;
                    g.revoked_reason = Some(cause);
                    out.revoked.push(g.id);
                }
            }
            m.outbox.extend(u.outbox.iter().cloned());
        });
        rows.insert(u.stop.id, u.stop.clone());
        self.engaged.lock().unwrap().push(u.clone());
        Ok(out)
    }

    async fn release(&self, u: &ReleaseUnit) -> Result<(), StoreError> {
        self.fault()?;
        {
            let mut rows = self.rows.lock().unwrap();
            let row = rows.get_mut(&u.stop_id).ok_or(StoreError::NotFound)?;
            if row.released_at.is_some() {
                return Err(StoreError::Conflict);
            }
            row.released_at = Some(u.released_at);
            row.released_by = Some(u.released_by.clone());
            self.mem.edit(|m| m.outbox.extend(u.outbox.iter().cloned()));
            self.released.lock().unwrap().push(u.clone());
        }
        let pause = self.after_release.lock().unwrap().clone();
        if let Some(pause) = pause {
            pause.notified().await;
        }
        Ok(())
    }

    async fn load_active(&self) -> Result<Vec<StopRecord>, StoreError> {
        self.fault()?;
        let rows = self.rows.lock().unwrap();
        Ok(rows
            .values()
            .filter(|s| s.released_at.is_none())
            .cloned()
            .collect())
    }
}

/// The book's [`MemStore`] plus `refuse_and_revoke`, which the startup pass of `Stops::load`
/// uses (the book's own fake leaves it to M05b).
pub(crate) struct Refusing(pub Arc<MemStops>);

#[async_trait]
impl ApprovalRepo for Refusing {
    async fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> Result<OpenRow, StoreError> {
        self.0.mem.open(a, outbox).await
    }
    async fn decide_and_grant(&self, u: &DecisionUnit) -> Result<DecideRow, StoreError> {
        self.0.mem.decide_and_grant(u).await
    }
    async fn expire_due(&self, now: TimestampMs, n: u32) -> Result<Vec<ApprovalId>, StoreError> {
        ApprovalRepo::expire_due(&*self.0.mem, now, n).await
    }
    async fn refuse_for_agent(
        &self,
        a: AgentId,
        before: Option<Generation>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        self.0.mem.refuse_for_agent(a, before, r, now).await
    }
    async fn refuse_and_revoke(
        &self,
        approvals: &[ApprovalId],
        grants: &[GrantId],
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError> {
        if self.0.refuse_down.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        let mut out = (Vec::new(), Vec::new());
        self.0.mem.edit(|m| {
            for id in approvals {
                let a = m
                    .approvals
                    .get_mut(id)
                    .filter(|a| a.state == ApprovalState::Pending);
                if let Some(a) = a {
                    a.state = ApprovalState::Refused;
                    a.refusal_reason = Some(r);
                    a.decided_at = Some(now);
                    out.0.push(*id);
                }
            }
            for id in grants {
                let g = m
                    .grants
                    .get_mut(id)
                    .filter(|g| g.state == GrantState::Active);
                if let Some(g) = g {
                    g.state = GrantState::Revoked;
                    g.revoked_reason = Some(r);
                    out.1.push(*id);
                }
            }
        });
        Ok(out)
    }
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), StoreError> {
        self.0.mem.set_slack_ref(id, r).await
    }
    async fn load_pending(&self) -> Result<Vec<Approval>, StoreError> {
        self.0.mem.load_pending().await
    }
    async fn load_declined_since(
        &self,
        since: TimestampMs,
    ) -> Result<Vec<(GrantKey, ApprovalId, TimestampMs)>, StoreError> {
        self.0.mem.load_declined_since(since).await
    }
    async fn get(
        &self,
        id: ApprovalId,
    ) -> Result<Option<(Approval, Vec<ApprovalDecisionRecord>)>, StoreError> {
        ApprovalRepo::get(&*self.0.mem, id).await
    }
    async fn list(&self, f: &ApprovalFilter, p: Page) -> Result<PageOf<Approval>, StoreError> {
        self.0.mem.list(f, p).await
    }
    async fn purge_terminal_before(&self, b: TimestampMs, n: u32) -> Result<u64, StoreError> {
        self.0.mem.purge_terminal_before(b, n).await
    }
}

/// Every agent the stop switch asked the reconciler to look at.
#[derive(Default)]
pub(crate) struct Kicks(pub Mutex<Vec<AgentId>>);

impl ReconcileTrigger for Kicks {
    fn enqueue(&self, agent: AgentId) {
        self.0.lock().unwrap().push(agent);
    }
}

/// The agents a global stop lists; `down` makes listing fail.
#[derive(Default)]
pub(crate) struct Directory {
    pub agents: Mutex<Vec<AgentId>>,
    pub down: AtomicBool,
}

#[async_trait]
impl AgentDirectory for Directory {
    async fn all_agents(&self) -> Result<Vec<AgentId>, StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        Ok(self.agents.lock().unwrap().clone())
    }
}

/// Every approval event the notifier received.
#[derive(Default)]
pub(crate) struct Notes(pub Mutex<Vec<ApprovalEvent>>);

impl ApprovalNotifier for Notes {
    fn notify(&self, ev: ApprovalEvent) {
        self.0.lock().unwrap().push(ev);
    }
}

struct AllowAll;
impl PermissionCheck for AllowAll {
    fn check(&self, _: &Caller, _: Permission, _: AuthzTarget) -> bool {
        true
    }
    fn allowed_projects(&self, _: &Caller, _: Permission) -> ProjectSet {
        ProjectSet::All
    }
}

/// A book and a stop switch bound to each other over one [`MemStore`] and [`MemStops`].
pub(crate) struct Rig {
    pub book: Arc<ApprovalBook>,
    pub store: Arc<MemStore>,
    pub repo: Arc<MemStops>,
    pub stops: Arc<Stops>,
    pub kicks: Arc<Kicks>,
    pub dir: Arc<Directory>,
    pub notes: Arc<Notes>,
    pub clock: Arc<Skew>,
}

/// The switch's clock: the system's, or a fixed time while one is set.
#[derive(Default)]
pub(crate) struct Skew(pub Mutex<Option<TimestampMs>>);

impl Clock for Skew {
    fn now(&self) -> TimestampMs {
        self.0.lock().unwrap().unwrap_or_else(|| SystemClock.now())
    }
    fn monotonic(&self) -> MonotonicInstant {
        SystemClock.monotonic()
    }
}

impl Rig {
    /// Loaded and rebuilt over an empty store, as after a clean start.
    pub(crate) async fn new() -> Self {
        let store = Arc::new(MemStore::default());
        let rig = Self::over(Arc::new(MemStops::over(Arc::clone(&store))));
        rig.start().await;
        rig
    }

    /// A fresh book and switch over existing tables (a restart); nothing loaded yet.
    pub(crate) fn over(repo: Arc<MemStops>) -> Self {
        let store = Arc::clone(&repo.mem);
        let notes = Arc::new(Notes::default());
        let unused = Arc::new(fort_testkit::repos::FakeStore::new());
        let book = Arc::new(ApprovalBook::new(BookDeps {
            permissions: Arc::new(AllowAll),
            notifier: Arc::clone(&notes) as Arc<dyn ApprovalNotifier>,
            clock: Arc::new(SystemClock),
            approval_repo: Arc::new(Refusing(Arc::clone(&repo))),
            grant_repo: Arc::clone(&store) as Arc<dyn GrantRepo>,
            step_up_repo: Arc::clone(&store) as Arc<dyn StepUpRepo>,
            // Never read here: the rig opens and stops, it does not decide.
            agent_repo: Arc::clone(&unused) as Arc<dyn AgentRepo>,
            bundle_repo: Arc::clone(&unused) as Arc<dyn BundleRepo>,
            identity_repo: unused,
            local_accounts: None,
            ledger: Arc::new(fort_testkit::ledger::FakeLedger::new()),
            config: ApprovalsConfig::default(),
            group_max_age: Duration::from_hours(168),
        }));
        let kicks = Arc::new(Kicks::default());
        let dir = Arc::new(Directory::default());
        let clock = Arc::new(Skew::default());
        let stops = Arc::new(Stops::new(StopsDeps {
            book: Arc::clone(&book),
            stop_repo: Arc::clone(&repo) as Arc<dyn StopRepo>,
            reconcile: Arc::clone(&kicks) as Arc<dyn ReconcileTrigger>,
            agents: Arc::clone(&dir) as Arc<dyn AgentDirectory>,
            clock: Arc::clone(&clock) as Arc<dyn Clock>,
        }));
        let weak: Weak<dyn StopSwitch> =
            Arc::downgrade(&(Arc::clone(&stops) as Arc<dyn StopSwitch>));
        assert!(book.bind_stops(weak));
        Self {
            book,
            store,
            repo,
            stops,
            kicks,
            dir,
            notes,
            clock,
        }
    }

    /// fortd's startup order: stops loaded, then the book rebuilt (STP-002, APR-014).
    pub(crate) async fn start(&self) {
        self.stops.load().await.unwrap();
        self.book.rebuild(now()).await.unwrap();
    }
}

/// Waits (real time, up to 5 s) until `f` holds.
pub(crate) async fn eventually(f: impl Fn() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached in 5 s");
}

pub(crate) fn now() -> TimestampMs {
    use fort_core::Clock;
    SystemClock.now()
}

pub(crate) fn person() -> ActorRef {
    ActorRef::principal(PrincipalId::from_ulid(ulid::Ulid::from_parts(5, 1)))
}

pub(crate) fn why(s: &str) -> Option<StopReason> {
    StopReason::sanitized(s)
}

/// Opens a pending approval of `a` on call `call`.
pub(crate) async fn open(rig: &Rig, a: AgentId, call: u8) -> ApprovalId {
    match rig
        .book
        .open_or_reuse(ask(a, 1, call), now())
        .await
        .unwrap()
    {
        OpenOutcome::Opened(id) => id,
        other => panic!("not opened: {other:?}"),
    }
}

/// Approves `id` in the store with a run grant and re-indexes, as M05b's decide would.
pub(crate) async fn approve(rig: &Rig, id: ApprovalId, n: u128) -> Grant {
    let a = rig.store.mem().approvals[&id].clone();
    let g = grant_for(&a, n, GrantScope::Run, 5, Duration::from_hours(1));
    rig.store.commit_decision(id, Some(&g), now());
    rig.book.rebuild(now()).await.unwrap();
    assert!(rig.book.lookup_grant(&key_of(&a), now()).is_some());
    g
}

pub(crate) fn state(rig: &Rig, id: ApprovalId) -> (ApprovalState, Option<RefusalReason>) {
    let a = &rig.store.mem().approvals[&id];
    (a.state, a.refusal_reason)
}

pub(crate) fn refused_events(rig: &Rig) -> Vec<(ApprovalId, RefusalReason)> {
    let notes = rig.notes.0.lock().unwrap();
    notes
        .iter()
        .filter_map(|e| match e {
            ApprovalEvent::Refused { id, reason } => Some((*id, *reason)),
            _ => None,
        })
        .collect()
}
