//! Settlement of a key's open ops, at the start of every pass and before planning (impl-plan
//! "Settlement and recovery"). Every open op of the agent is handled, oldest first (on a tie,
//! a Stop before the write it precedes), so after a crash each key settles its own ops before it
//! is planned (RTM-006).
//!
//! - **Never sent** (`attempts == 0`): a create, update or start follows the replay rules; a
//!   stop or delete is sent now with its own id. Both only after a re-appended
//!   `runtime_write_requested {cause: "resume"}`, awaited durable.
//! - **Replay** (same `request_id`) of a create or update, sent or not, and of an unsent start,
//!   only when the rebuilt request has the stored digest, the op is younger than
//!   `op_resume_window`, the guard passes (governance read fresh) and the write is still wanted.
//! - **Sent stop, start and delete ops are always observed**, never replayed: a same-id replay
//!   only returns OpenShell's cached answer. Every kind has an outcome for every phase
//!   ([`settle_observe`](super::settle_observe), [`settle_create`](super::settle_create)).
//!
//! A read that fails or outlasts its budget leaves the op open; the key comes back every 2 s.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fort_core::TimestampMs;
use fort_core::ledger::payload::RuntimeWrite;
use fort_core::runtime::{OpId, PolicyObservation, RuntimeError, SandboxObservation, SandboxRef};
use fort_store::StoreError;
use fort_store::types::{AgentStatus, OpKind, OpState, RuntimeOp, SandboxRecord};

use super::enforcer::discovery;
use super::enforcer::worker::{self, RecoveryStop};
use super::guard::{self, Verdict};
use super::{Exec, Outcome, Run, Step, agent, settle_create, settle_observe};
use crate::backoff::{Backoff, JitterSource, SystemJitter};
use crate::model::{DesiredAgent, Governance, ObservedAgent};
use crate::plan::AgentPlan;
use crate::queue::KeyedQueue;
use crate::{QueueKey, ReconcileError, ReconcilerDeps};

#[path = "settle_probe.rs"]
mod probe;
#[path = "settle_recovery.rs"]
mod recovery;

pub(crate) use probe::settle_creates;

/// The budget of one runtime read made by settlement.
pub(super) const OBSERVE_BUDGET: Duration = Duration::from_secs(5);

/// A timeout has not completed settlement; only the full scan may publish completion.
#[derive(Debug, Default)]
pub(crate) enum Completion {
    #[default]
    Interrupted,
    Complete,
}
impl Completion {
    pub(crate) fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }
}

/// What settlement did.
#[derive(Debug, Default)]
pub(crate) struct Settlement {
    /// The agent's ops still open afterwards.
    pub open: Vec<RuntimeOp>,
    /// An op was carried out or ended: load the key again before planning.
    pub changed: bool,
    /// A replay is held by the bundle fence: requeue the key.
    pub fenced: bool,
    /// Stop ops whose `agent_stopped` settlement wrote; finished at the pass's end.
    pub reported: Vec<OpId>,
    /// Update ops open only for their revision's result.
    held: Vec<OpId>,
    /// A due restrictive retry needs another lease before any potentially held Delete.
    pub waiting_for_stop: bool,
    /// Settlement ran to its end (not cut by a budget).
    pub complete: Completion,
}

impl Settlement {
    /// The planner's `open_op`: the oldest open op, leaving out Stop ops and updates held
    /// only for their result.
    pub(crate) fn planner_open_op(&self) -> Option<RuntimeOp> {
        let other = |op: &&RuntimeOp| op.kind != OpKind::StopSandbox && !self.held.contains(&op.id);
        self.open
            .iter()
            .filter(other)
            .min_by_key(|op| op.created_at)
            .cloned()
    }

    /// A Start op is open on the live sandbox: nothing is planned beside it.
    pub(crate) fn holds_start(&self, o: &ObservedAgent) -> bool {
        o.sandbox.as_ref().is_some_and(|s| {
            let start = |op: &RuntimeOp| op.kind == OpKind::StartSandbox;
            self.open
                .iter()
                .any(|op| start(op) && op.target == s.name.as_str())
        })
    }

    /// A settlement cut by its budget: the agent's open ops as they stand, and the key loaded
    /// again before planning (it may have linked or ended a sandbox before the cut).
    pub(crate) async fn unsettled(
        deps: &ReconcilerDeps,
        agent: fort_core::AgentId,
    ) -> Result<Self, ReconcileError> {
        let open = of_agent(deps, agent).await?;
        Ok(Self {
            open,
            changed: true,
            ..Self::default()
        })
    }
}

/// How one op's settlement ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Done {
    /// Still open, nothing changed.
    Open,
    /// An update open only for its revision's result.
    Held,
    /// Sent, ended or linked.
    Changed,
    /// Its replay is held by the bundle fence.
    Fenced,
}

impl Done {
    /// A write's step, as settlement counts it.
    pub(super) fn of(step: Step) -> Self {
        match step {
            Step::Halt(Outcome::Fenced) => Self::Fenced,
            Step::Continue | Step::Halt(Outcome::Done | Outcome::Again) => Self::Changed,
        }
    }
}

/// One settlement: the pass's view, and whether it went stale.
pub(super) struct Cx<'r, 'a> {
    pub run: &'r Run<'a>,
    /// An op changed the runtime or the map: read fresh from now on.
    stale: AtomicBool,
}

impl Cx<'_, '_> {
    pub(super) fn deps(&self) -> &ReconcilerDeps {
        self.run.deps()
    }

    pub(super) fn now(&self) -> TimestampMs {
        self.deps().clock.now()
    }

    /// How long ago `t` was.
    pub(super) fn since(&self, t: TimestampMs) -> Duration {
        self.now().duration_since(t).unwrap_or_default()
    }

    /// When `op` was last sent: in this process's memory, else its `created_at`.
    pub(super) fn last_call(&self, op: &RuntimeOp) -> TimestampMs {
        self.run
            .x
            .stops
            .ops
            .last_call(op.id)
            .unwrap_or(op.created_at)
    }

    /// A doubling retry after `n` earlier retries is due, counted from `last`.
    pub(super) fn retry_due(&self, last: TimestampMs, n: u32) -> bool {
        let delay = Backoff::from_config(&self.deps().config).delay(n.max(1), SystemJitter.unit());
        self.since(last) >= delay
    }
}

/// The ops the reconciler issues for an agent, which settlement handles.
fn settles(kind: OpKind) -> bool {
    !matches!(kind, OpKind::RegisterProvider | OpKind::RotateProvider)
}

/// On a tie of `created_at` (both ops of a Stop–Start share it), the Stop comes first.
fn rank(kind: OpKind) -> u8 {
    match kind {
        OpKind::StopSandbox => 0,
        OpKind::DeleteSandbox => 1,
        OpKind::UpdatePolicy => 2,
        OpKind::StartSandbox => 3,
        _ => 4,
    }
}

async fn of_agent(
    deps: &ReconcilerDeps,
    agent: fort_core::AgentId,
) -> Result<Vec<RuntimeOp>, ReconcileError> {
    let open = deps.ops.open_ops().await?;
    let mine = open.into_iter().filter(|op| op.agent_id == Some(agent));
    Ok(mine.filter(|op| settles(op.kind)).collect())
}

/// Settles the open ops of the agent in `d`.
pub(crate) async fn settle(
    x: &Exec<'_>,
    d: &DesiredAgent,
    o: &ObservedAgent,
) -> Result<Settlement, ReconcileError> {
    let agent = d.record.agent.id;
    let mut mine = of_agent(x.deps, agent).await?;
    mine.sort_by_key(|op| (op.created_at, rank(op.kind)));
    let plan = AgentPlan::default();
    let run = Run::new(x, d, o, &plan);
    let cx = Cx {
        run: &run,
        stale: AtomicBool::new(false),
    };
    let mut s = Settlement::default();
    let removal = worker::removal_recovery(d.present, d.record.status);
    if recovery::recover_first(&cx, &mut s, removal, &mine).await? {
        return Ok(s);
    }
    settle_listed(x, &cx, &mine, &mut s).await?;
    if !removal
        && d.present
        && let Some(sbx) = o.sandbox.as_ref()
        && let RecoveryStop::Issued(step) = worker::resume_recovery_stop(&run, sbx).await?
    {
        s.changed = true;
        s.fenced |= matches!(step, Step::Halt(Outcome::Fenced));
    }
    s.open = of_agent(x.deps, agent).await?;
    s.complete = Completion::Complete;
    Ok(s)
}

/// Settles each of `mine`, oldest first, into `s`.
async fn settle_listed(
    x: &Exec<'_>,
    cx: &Cx<'_, '_>,
    mine: &[RuntimeOp],
    s: &mut Settlement,
) -> Result<(), ReconcileError> {
    for listed in mine {
        // An earlier op's settlement may have ended this one (a delete ends its sandbox's Stop
        // and Start ops).
        let current = x.deps.ops.get(listed.id).await?;
        let Some(op) = current.filter(|op| op.state == OpState::Issued) else {
            s.changed = true;
            continue;
        };
        match settle_op(cx, &op).await? {
            Done::Open => {}
            Done::Held => s.held.push(op.id),
            Done::Changed => {
                s.changed = true;
                cx.stale.store(true, Ordering::Relaxed);
            }
            Done::Fenced => s.fenced = true,
        }
    }
    Ok(())
}

async fn settle_op(cx: &Cx<'_, '_>, op: &RuntimeOp) -> Result<Done, ReconcileError> {
    match op.kind {
        OpKind::CreateSandbox => settle_create::settle(cx, op).await,
        OpKind::UpdatePolicy => settle_observe::update(cx, op).await,
        OpKind::StopSandbox => settle_observe::stop(cx, op),
        OpKind::StartSandbox => settle_observe::start(cx, op).await,
        OpKind::DeleteSandbox => settle_observe::delete(cx, op).await,
        _ => Ok(Done::Open),
    }
}

/// Whether a replay may go out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Replay {
    /// Every rule holds.
    Go,
    /// The bundle fence holds it: the key is requeued.
    Fenced,
    /// The guard refused for a stop or an ungoverned runtime: observe, never abandon.
    Held,
    /// The governance read failed: nothing is decided, the op stays open.
    Unknown,
    /// The digest differs, the op is too old, or the write is no longer wanted: observe.
    No,
}

/// What a replay is checked against.
pub(super) struct Check<'s> {
    /// The rebuilt request has the stored digest.
    pub digest: bool,
    /// The write is still wanted on the current desired row.
    pub wanted: bool,
    /// Whether the guard runs, and for which sandbox governance is read fresh.
    pub guard: Guard<'s>,
}

/// The pre-write guard of a replay.
#[derive(Clone, Copy, Debug)]
pub(super) enum Guard<'s> {
    /// A create: no sandbox yet.
    Create,
    /// An update or a start of this sandbox (its global policy counts too).
    Sandbox(&'s SandboxRef),
}

/// The replay rules. A digest mismatch, an op past `op_resume_window`, a write no longer wanted
/// or an earlier reused-id refusal make the op unreplayable for good (remembered from the first
/// pass that saw it).
pub(super) async fn replayable(cx: &Cx<'_, '_>, op: &RuntimeOp, c: Check<'_>) -> Replay {
    let deps = cx.deps();
    let calls = &cx.run.x.stops.ops;
    let young = cx.since(op.created_at) < deps.config.op_resume_window.get();
    let refused = calls.seen_unreplayable(op.id).is_some();
    if !c.digest || !young || refused || !c.wanted {
        calls.unreplayable(op.id, cx.now());
        return Replay::No;
    }
    guarded(cx, c.guard).await
}

/// The pre-write guard alone, governance read fresh (a fresh op's retry has no replay window).
/// The fence and the stop are checked first, so a stopped agent never waits on that read, and
/// again after it.
pub(super) async fn guarded(cx: &Cx<'_, '_>, guard: Guard<'_>) -> Replay {
    let deps = cx.deps();
    let (fence, agent) = (cx.run.x.fence, cx.run.agent());
    let verdict = |v: Verdict| match v {
        Verdict::Pass => Replay::Go,
        Verdict::Fenced => Replay::Fenced,
        Verdict::Stopped | Verdict::Ungoverned => Replay::Held,
    };
    let first = guard::check(deps, fence, agent, Governance::Governed).await;
    if first != Verdict::Pass {
        return verdict(first);
    }
    let sandbox = match guard {
        Guard::Create => None,
        Guard::Sandbox(s) => Some(s),
    };
    match guard::fresh_governance(deps, sandbox).await {
        Governance::Unknown => Replay::Unknown,
        known => verdict(guard::check(deps, fence, agent, known).await),
    }
}

/// Before a replay or the first send of an unsent op: its intent again, awaited durable (a
/// failed append means no call).
pub(super) async fn resume_intent(
    cx: &Cx<'_, '_>,
    op: &RuntimeOp,
    write: RuntimeWrite,
) -> Result<(), ReconcileError> {
    cx.run
        .write_requested(op.id, write, &op.target, "resume")
        .await
}

/// The sandbox row an op targets: the live one when it has the op's name, else the row by name
/// in the agent's workspace, live or ended.
pub(super) async fn target(
    cx: &Cx<'_, '_>,
    op: &RuntimeOp,
) -> Result<Option<SandboxRecord>, ReconcileError> {
    let deps = cx.deps();
    let live = if cx.stale.load(Ordering::Relaxed) {
        deps.sandboxes.live_for_agent(cx.run.agent()).await?
    } else {
        cx.run.f.o.sandbox.clone()
    };
    if let Some(sbx) = live.filter(|s| s.name.as_str() == op.target) {
        return Ok(Some(sbx));
    }
    let ws = agent::workspace(cx.run).await?;
    let Ok(name) = fort_core::runtime::SandboxName::new(&op.target) else {
        return Ok(None);
    };
    Ok(deps.sandboxes.by_name(&ws, &name).await?)
}

/// What the runtime shows of a sandbox.
#[derive(Clone, Debug)]
pub(super) enum Seen {
    /// Present, in this phase.
    Up(Box<SandboxObservation>),
    /// Absent (or its mapping already ended, which only a confirmed delete does).
    Absent,
    /// The read failed or outlasted its budget.
    Unknown,
}

/// The runtime's view of `sbx`: the pass's own read while nothing changed, else a fresh one.
pub(super) async fn look(cx: &Cx<'_, '_>, sbx: &SandboxRecord) -> Seen {
    if sbx.ended_at.is_some() {
        return Seen::Absent;
    }
    let o = cx.run.f.o;
    let snapshot = o
        .sandbox
        .as_ref()
        .is_some_and(|s| s.sandbox_id == sbx.sandbox_id);
    if snapshot
        && !cx.stale.load(Ordering::Relaxed)
        && let Some(obs) = &o.runtime
    {
        return Seen::Up(Box::new(obs.clone()));
    }
    let sref = Run::sandbox_ref(sbx);
    let read = cx.deps().runtime.get_agent(&sref);
    // The name is read, so another sandbox under it means this one is gone: never "up".
    match crate::beat::within(tokio::time::timeout(OBSERVE_BUDGET, read)).await {
        Ok(Ok(now)) => match discovery::holds(now.as_ref(), &sbx.sandbox_id) {
            Some(true) => now.map_or(Seen::Unknown, |obs| Seen::Up(Box::new(obs))),
            Some(false) => Seen::Absent,
            None => Seen::Unknown,
        },
        Ok(Err(RuntimeError::NotFound)) => Seen::Absent,
        Ok(Err(_)) | Err(_) => Seen::Unknown,
    }
}

/// A sandbox's policy state, as [`look`] reads it: `Ok(None)` when it is absent, `Err(())`
/// when the read failed.
pub(super) async fn policy(
    cx: &Cx<'_, '_>,
    sbx: &SandboxRecord,
) -> Result<Option<PolicyObservation>, ()> {
    let o = cx.run.f.o;
    let snapshot = o
        .sandbox
        .as_ref()
        .is_some_and(|s| s.sandbox_id == sbx.sandbox_id);
    if snapshot
        && !cx.stale.load(Ordering::Relaxed)
        && let Some(p) = &o.policy
    {
        return Ok(Some(p.clone()));
    }
    let sref = Run::sandbox_ref(sbx);
    let read = cx.deps().runtime.policy_status(&sref);
    match crate::beat::within(tokio::time::timeout(OBSERVE_BUDGET, read)).await {
        Ok(Ok(p)) => Ok(Some(p)),
        Ok(Err(RuntimeError::NotFound)) => Ok(None),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

/// The deployment of `generation`, or `None` when it cannot be rebuilt (no stored apply, a
/// spec that does not decode): then no digest can match.
pub(super) async fn deployment(
    run: &Run<'_>,
    generation: fort_core::Generation,
) -> Result<Option<fort_core::runtime::AgentDeployment>, ReconcileError> {
    match agent::deployment(run, generation).await {
        Ok(d) => Ok(Some(d)),
        Err(ReconcileError::Store(StoreError::NotFound | StoreError::Corrupt)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A start is still wanted: present and not stopped, `restarting` or `creating` at the
/// sandbox's generation, or a row-17c last-known-good start.
pub(super) fn start_wanted(d: &DesiredAgent, sbx: &SandboxRecord) -> bool {
    let r = &d.record;
    let lkg = r.status == AgentStatus::Failed
        && matches!(
            r.status_reason.as_str(),
            "policy_update_failed" | "deploy_failed"
        );
    let restarting = matches!(r.status, AgentStatus::Restarting | AgentStatus::Creating);
    d.present && d.stop.is_none() && r.generation == Some(sbx.generation) && (restarting || lkg)
}

/// Start-up: every key with an open op is queued, after the stop dispatcher started; each key
/// settles its own ops in its pass, before it is planned.
pub(crate) fn resume_open_ops(deps: &ReconcilerDeps, queue: &std::sync::Arc<KeyedQueue>) {
    let (ops, queue) = (
        std::sync::Arc::clone(&deps.ops),
        std::sync::Arc::clone(queue),
    );
    deps.tasks.spawn(async move {
        let Ok(open) = ops.open_ops().await else {
            tracing::warn!("open ops not read at start-up; the resync settles them");
            return;
        };
        let now = tokio::time::Instant::now();
        for op in open.into_iter().filter(|op| settles(op.kind)) {
            let key = match (op.agent_id, op.project_id) {
                (Some(a), _) => QueueKey::Agent(a),
                (None, Some(p)) => QueueKey::Project(p),
                (None, None) => continue,
            };
            queue.push(key, now);
        }
    });
}
