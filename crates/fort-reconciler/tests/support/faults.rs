//! `FlakyStore`: `FakeStore` behind the agent, sandbox-map and op-journal traits, failing the
//! next calls at a named step: the crash points of the executor's tests. `fail_at(step, n)`
//! makes the next `n` calls at `step` fail with `StoreError::Io` before they change anything.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use std::time::Duration;

use fort_core::runtime::{
    IntentHashes, OpId, RejectReason, RuntimeError, SandboxName, SandboxRef, WorkspaceRef,
};
use fort_core::{AgentId, SandboxId};
use fort_reconciler::Handle;
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{
    AgentQuery, AgentRecord, AgentStatus, AgentTransition, BeginGeneration, LinkSandbox,
    NewRuntimeOp, OpKind, OpOutcome, PageOf, RecordPolicy, RestartWrite, RuntimeOp, SandboxRecord,
    TimestampMs,
};
use fort_testkit::FakeStore;

use super::exec::{ExecWorld, FIVE_S, within};

/// `UNAVAILABLE`.
pub fn unavailable() -> RuntimeError {
    RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    }
}

/// A rejection with gRPC code `code`.
pub fn rejected(code: &str) -> RuntimeError {
    RuntimeError::Rejected {
        reason: RejectReason {
            code: code.to_owned(),
            message: "refused".to_owned(),
        },
    }
}

/// A denial for `reason` (`unauthenticated`, `interceptor`, …).
pub fn denied(reason: &str) -> RuntimeError {
    RuntimeError::Denied {
        reason: reason.to_owned(),
    }
}

/// The runtime's reference to a sandbox row.
pub fn sref(s: &SandboxRecord) -> SandboxRef {
    SandboxRef {
        workspace: s.workspace.clone(),
        name: s.name.clone(),
        id: Some(s.sandbox_id.clone()),
    }
}

/// Puts `a` at its recreate limit inside the failure window: its next failure crashes it.
pub async fn at_limit(x: &ExecWorld, a: AgentId) {
    let r = x.row(a).await;
    let t = AgentTransition {
        id: a,
        expected_status: r.status,
        expected_generation: r.generation,
        status: r.status,
        status_reason: r.status_reason.clone(),
        failure_count: x.w.deps.config.recreate_limit,
        failure_window_start: Some(super::at(0)),
        next_attempt_at: None,
        restart_request: None,
        read_restart: None,
        read_deployment: None,
        last_restart_count: r.last_restart_count,
        stable_restart_count: None,
        stable_since: None,
        now: super::at(0),
    };
    AgentRepo::transition(&*x.w.store, t).await.unwrap();
}

/// [`at_limit`], then fails its sandbox: row 18 plans `crashed` with a delete.
pub async fn lose_at_limit(x: &ExecWorld, h: &Handle, a: AgentId) {
    at_limit(x, a).await;
    let s = sref(&x.live(a).await);
    let cond = super::condition("Ready", "Crashed");
    x.runtime.inner.oob_error(&s, cond).unwrap();
    x.status_is(h, a, AgentStatus::Crashed).await;
}

/// The request ids of every `m` write, in order.
pub fn ids(x: &ExecWorld, m: fort_testkit::RuntimeMethod) -> Vec<OpId> {
    let writes = x.log.writes().into_iter().filter(|w| w.0 == m);
    writes.map(|w| w.1).collect()
}

/// Moves `agent`'s row to `to`, keeping everything else (a test's stand-in for an apply).
pub async fn set_status(store: &FakeStore, agent: AgentId, to: AgentStatus) {
    let r = AgentRepo::get(store, agent).await.unwrap().unwrap();
    let t = AgentTransition {
        id: agent,
        expected_status: r.status,
        expected_generation: r.generation,
        status: to,
        status_reason: String::new(),
        failure_count: r.failure_count,
        failure_window_start: r.failure_window_start,
        next_attempt_at: r.next_attempt_at,
        restart_request: None,
        read_restart: r.restart_request.as_ref().map(|q| q.request_id),
        read_deployment: None,
        last_restart_count: r.last_restart_count,
        stable_restart_count: None,
        stable_since: None,
        now: super::at(0),
    };
    AgentRepo::transition(store, t).await.unwrap();
}

/// The state of op `id`.
pub async fn state(x: &ExecWorld, id: OpId) -> fort_store::types::OpState {
    RuntimeOpRepo::get(&*x.w.store, id)
        .await
        .unwrap()
        .unwrap()
        .state
}

/// The cause of `op`'s `runtime_write_requested` on `a`'s stream (the last one).
pub fn cause(x: &ExecWorld, a: AgentId, op: OpId) -> Option<String> {
    let bodies = x.bodies(fort_core::ledger::StreamRef::Agent(a)).into_iter();
    bodies.rev().find_map(|b| match b {
        fort_core::ledger::payload::EntryBody::RuntimeWriteRequested(r) if r.op_id == op => {
            Some(r.cause)
        }
        _ => None,
    })
}

/// Waits (never enqueuing) for an open op of `kind` with `attempts` attempts, and lets its pass
/// end.
pub async fn open_op(x: &ExecWorld, kind: OpKind, attempts: u32) -> RuntimeOp {
    let what = format!("an open {kind:?} op with {attempts} attempts");
    within(FIVE_S, &what, async || {
        let open = x.open_ops().await;
        open.iter()
            .any(|o| o.kind == kind && o.attempts == attempts)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let open = x.open_ops().await;
    open.into_iter().find(|o| o.kind == kind).unwrap()
}

/// A store write a test can fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Step {
    Issue,
    Attempt,
    Finish,
    Transition,
    Begin,
    Link,
    End,
    RecordPolicy,
}

/// `FakeStore` with scripted failures.
pub struct FlakyStore {
    pub reads: super::reads::Reads,
    pub inner: Arc<FakeStore>,
    faults: Mutex<HashMap<Step, u32>>,
    /// The next `transition` says it arrived, then waits for the go.
    pause: Mutex<Option<Pause>>,
    journal_pauses: Mutex<HashMap<Step, Pause>>,
    /// The next `link` writes, then never returns (a slow step a budget cuts).
    stall_link: std::sync::atomic::AtomicBool,
    /// Right before the next link, the agent's status moves to this (an apply in between).
    before_link: Mutex<Option<AgentStatus>>,
}

type Pause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

impl FlakyStore {
    pub fn new(inner: Arc<FakeStore>) -> Self {
        Self {
            inner,
            reads: super::reads::Reads::default(),
            faults: Mutex::new(HashMap::new()),
            pause: Mutex::new(None),
            journal_pauses: Mutex::default(),
            stall_link: std::sync::atomic::AtomicBool::new(false),
            before_link: Mutex::new(None),
        }
    }

    /// The next `n` calls at `step` fail.
    pub fn fail_at(&self, step: Step, n: u32) {
        self.faults.lock().unwrap().insert(step, n);
    }

    /// Right before the next link, the agent's status moves to `to` (an apply in between).
    pub fn status_before_link(&self, to: AgentStatus) {
        *self.before_link.lock().unwrap() = Some(to);
    }

    async fn moved_before_link(&self, agent: AgentId) {
        let to = self.before_link.lock().unwrap().take();
        if let Some(to) = to {
            set_status(&self.inner, agent, to).await;
        }
    }

    /// The next `link` is written, then hangs until its caller gives up.
    pub fn stall_after_link(&self) {
        self.stall_link
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Holds the next `transition` before it writes: `(arrived, go)`.
    pub fn pause_transition(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let ((arrived, at), (go, wait)) = (
            tokio::sync::oneshot::channel(),
            tokio::sync::oneshot::channel(),
        );
        *self.pause.lock().unwrap() = Some((arrived, wait));
        (at, go)
    }

    /// Holds one exact journal phase before it writes; dropping its future must
    /// release the task without requiring the test to send `go`.
    pub fn pause_journal(
        &self,
        step: Step,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let (arrived, at) = tokio::sync::oneshot::channel();
        let (go, wait) = tokio::sync::oneshot::channel();
        self.journal_pauses
            .lock()
            .unwrap()
            .insert(step, (arrived, wait));
        (at, go)
    }

    async fn journal_barrier(&self, step: Step) {
        let pause = self.journal_pauses.lock().unwrap().remove(&step);
        if let Some((arrived, go)) = pause {
            let _ = arrived.send(());
            let _ = go.await;
        }
    }

    /// Calls still to fail at `step`.
    pub fn pending(&self, step: Step) -> u32 {
        self.faults.lock().unwrap().get(&step).copied().unwrap_or(0)
    }

    fn check(&self, step: Step) -> Result<(), StoreError> {
        let mut faults = self.faults.lock().unwrap();
        match faults.get_mut(&step) {
            Some(n) if *n > 0 => {
                *n -= 1;
                Err(StoreError::Io)
            }
            _ => Ok(()),
        }
    }
}

#[async_trait]
impl AgentRepo for FlakyStore {
    async fn list(&self, q: AgentQuery) -> Result<PageOf<AgentRecord>, StoreError> {
        AgentRepo::list(&*self.inner, q).await
    }
    async fn get(&self, id: AgentId) -> Result<Option<AgentRecord>, StoreError> {
        self.reads.wait(super::reads::Read::Agent).await;
        self.reads.wait(super::reads::Read::AgentId(id)).await;
        AgentRepo::get(&*self.inner, id).await
    }
    async fn desired_all(&self) -> Result<Vec<AgentRecord>, StoreError> {
        AgentRepo::desired_all(&*self.inner).await
    }
    async fn transition(&self, t: AgentTransition) -> Result<AgentRecord, StoreError> {
        self.check(Step::Transition)?;
        let pause = self.pause.lock().unwrap().take();
        if let Some((arrived, go)) = pause {
            let _ = arrived.send(());
            let _ = go.await;
        }
        self.inner.transition(t).await
    }
    async fn begin_generation(
        &self,
        b: BeginGeneration,
    ) -> Result<(AgentRecord, RuntimeOp), StoreError> {
        self.check(Step::Begin)?;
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
impl SandboxMapRepo for FlakyStore {
    async fn live_for_agent(&self, a: AgentId) -> Result<Option<SandboxRecord>, StoreError> {
        self.inner.live_for_agent(a).await
    }
    async fn by_sandbox_id(&self, id: &SandboxId) -> Result<Option<SandboxRecord>, StoreError> {
        self.reads.wait(super::reads::Read::Sandbox).await;
        self.inner.by_sandbox_id(id).await
    }
    async fn by_name(
        &self,
        ws: &WorkspaceRef,
        n: &SandboxName,
    ) -> Result<Option<SandboxRecord>, StoreError> {
        self.inner.by_name(ws, n).await
    }
    async fn live_all(&self) -> Result<Vec<SandboxRecord>, StoreError> {
        self.reads.wait(super::reads::Read::LiveAll).await;
        self.inner.live_all().await
    }
    async fn link(&self, l: LinkSandbox) -> Result<SandboxRecord, StoreError> {
        self.check(Step::Link)?;
        self.moved_before_link(l.agent_id).await;
        let linked = self.inner.link(l).await;
        if self
            .stall_link
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            std::future::pending::<()>().await;
        }
        linked
    }
    async fn link_expecting(
        &self,
        l: LinkSandbox,
        expected: fort_store::types::AgentStatus,
    ) -> Result<SandboxRecord, StoreError> {
        self.check(Step::Link)?;
        self.moved_before_link(l.agent_id).await;
        let linked = self.inner.link_expecting(l, expected).await;
        if self
            .stall_link
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            std::future::pending::<()>().await;
        }
        linked
    }
    async fn record_policy(&self, p: RecordPolicy) -> Result<(), StoreError> {
        self.check(Step::RecordPolicy)?;
        self.inner.record_policy(p).await
    }
    async fn end(&self, id: &SandboxId, at: TimestampMs) -> Result<(), StoreError> {
        self.check(Step::End)?;
        self.inner.end(id, at).await
    }
}

#[async_trait]
impl RuntimeOpRepo for FlakyStore {
    async fn observe_legacy_stop(
        &self,
        expected: RuntimeOp,
        o: fort_store::types::LegacyStopObservationV1,
        now: TimestampMs,
    ) -> Result<fort_store::types::StopJournal, StoreError> {
        self.journal_barrier(Step::Finish).await;
        self.check(Step::Finish)?;
        self.inner.observe_legacy_stop(expected, o, now).await
    }
    async fn issue(&self, op: NewRuntimeOp) -> Result<RuntimeOp, StoreError> {
        self.journal_barrier(Step::Issue).await;
        self.check(Step::Issue)?;
        self.inner.issue(op).await
    }
    async fn issue_stop(
        &self,
        op: NewRuntimeOp,
        context: fort_store::types::StopContextV1,
    ) -> Result<RuntimeOp, StoreError> {
        self.journal_barrier(Step::Issue).await;
        self.check(Step::Issue)?;
        self.inner.issue_stop(op, context).await
    }
    async fn issue_unnamed_stop(
        &self,
        op: NewRuntimeOp,
        context: fort_store::types::StopContextV2,
    ) -> Result<RuntimeOp, StoreError> {
        self.journal_barrier(Step::Issue).await;
        self.check(Step::Issue)?;
        self.inner.issue_unnamed_stop(op, context).await
    }
    async fn stop_journal(
        &self,
        id: OpId,
    ) -> Result<Option<fort_store::types::StopJournal>, StoreError> {
        self.reads.wait(super::reads::Read::StopJournal(id)).await;
        self.inner.stop_journal(id).await
    }
    async fn finish_stop(
        &self,
        id: OpId,
        expected: Option<fort_store::types::StopSettlementV1>,
        settlement: fort_store::types::StopSettlementV1,
        now: TimestampMs,
    ) -> Result<fort_store::types::StopJournal, StoreError> {
        self.journal_barrier(Step::Finish).await;
        self.check(Step::Finish)?;
        self.inner.finish_stop(id, expected, settlement, now).await
    }
    async fn abandon_unsent_stop(
        &self,
        expected: RuntimeOp,
        now: TimestampMs,
    ) -> Result<RuntimeOp, StoreError> {
        self.inner.abandon_unsent_stop(expected, now).await
    }
    async fn open_ops(&self) -> Result<Vec<RuntimeOp>, StoreError> {
        self.reads.wait(super::reads::Read::OpenOps).await;
        self.inner.open_ops().await
    }
    async fn unsettled_writes(&self, since: TimestampMs) -> Result<Vec<RuntimeOp>, StoreError> {
        self.inner.unsettled_writes(since).await
    }
    async fn get(&self, id: OpId) -> Result<Option<RuntimeOp>, StoreError> {
        RuntimeOpRepo::get(&*self.inner, id).await
    }
    async fn attempt(&self, id: OpId) -> Result<RuntimeOp, StoreError> {
        self.journal_barrier(Step::Attempt).await;
        self.check(Step::Attempt)?;
        self.inner.attempt(id).await
    }
    async fn finish(&self, id: OpId, o: OpOutcome, now: TimestampMs) -> Result<(), StoreError> {
        self.journal_barrier(Step::Finish).await;
        self.check(Step::Finish)?;
        self.inner.finish(id, o, now).await
    }
    async fn purge_final_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.inner.purge_final_before(before, limit).await
    }
}
