//! The executor (design/06 §3.11): carries out one key's plan against the runtime, the store,
//! the gate registry and the ledger, exactly once per write.
//!
//! Every runtime write is journalled: (1) the `runtime_ops` row (for a create, issued by
//! `begin_generation`), (2) its intent entry, awaited durable, (2a) the plan's `next`, written
//! before the plan's first runtime call, (3) the attempt, then the call with `request_id` = op
//! id, (4) the sandbox-map change, (5) the result entry, (6) the op's outcome, last. An open op
//! therefore means "outcome or result not yet recorded". The first failure ends the pass with
//! the rest undone; the key is retried with backoff.
//!
//! The pieces: [`guard`] (fence, stop, governance), [`ops`] (the journal, digest, post-link
//! step), [`agent`] (the agent writes), [`results`] (result entries, record, commit),
//! [`ledger_events`] (the entries' fields), [`project`] (workspaces, providers, tool servers),
//! [`settle`], [`settle_create`] and [`settle_observe`] (open ops, before a key is planned),
//! [`classify`] (failed calls), [`calls`] (the calls and stop ids this process knows) and
//! [`stop`] (the stop dispatcher, outside the worker pool).

mod agent;
mod calls;
mod classify;
pub(crate) mod enforcer;
pub(crate) mod evidence;
mod guard;
pub(crate) mod ledger_events;
pub(crate) mod ops;
pub(crate) mod permit;
mod probe_delete;
mod probe_identity;
mod probe_run;
mod project;
mod results;
mod settle;
mod settle_create;
mod settle_delete;
mod settle_observe;

#[cfg(test)]
#[path = "ledger_events_tests.rs"]
mod ledger_events_tests;
#[cfg(test)]
#[path = "permit_tests.rs"]
mod permit_tests;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::RuntimeWrite;
use fort_core::runtime::{OpId, RuntimeError, SandboxRef};
use fort_core::{AgentId, Generation};
use fort_store::StoreError;
use fort_store::types::{AgentRecord, AgentStatus, OpKind, OpOutcome, RuntimeOp, SandboxRecord};

pub(crate) use calls::StopState;
pub(crate) use guard::{FENCE_DELAY, Fence};
pub(crate) use ledger_events::LEDGER_TIMEOUT;
pub(crate) use ops::{Bound, rebind};
pub(crate) use probe_delete::{
    delete as delete_probe, finish_deletes as finish_probe_deletes,
    guard_open_deletes as guard_open_probe_deletes,
};
pub(crate) use probe_identity::{Expected, ready as probe_ready};
pub(crate) use probe_run::{
    ProbeAgent, ProbeStep, Revision, create as create_probe,
    ensure_workspace as ensure_probe_workspace, finalize as finalize_probe,
};
pub(crate) use project::settle as settle_project;
pub(crate) use results::finish_reported;
pub(crate) use settle::{Settlement, resume_open_ops, settle};

use self::ledger_events::{Common, Facts};
use crate::model::{DesiredAgent, ObservedAgent};
use crate::plan::{Action, AgentPlan, Next};
use crate::worker::Work;
use crate::{QueueKey, ReconcileError, ReconcilerDeps};

/// What one pass runs against.
pub(crate) struct Exec<'a> {
    /// The collaborators.
    pub deps: &'a ReconcilerDeps,
    /// Sandboxes whose post-link step completed in this process.
    pub bound: &'a Bound,
    /// The Stop calls and stop ids this process knows.
    pub stops: &'a std::sync::Arc<StopState>,
    /// `H`, read before the key's rows were loaded.
    pub fence: Fence,
    /// Identity/token of the actual leased pass, never a manufactured token.
    pub stop_pass: Option<std::sync::Arc<crate::queue::StopPass>>,
}

/// How a pass ended, when it did not fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Carried out.
    Done,
    /// Held by the bundle fence: tried again after [`FENCE_DELAY`], not a failure.
    Fenced,
    /// Not finished for a reason that is no failure (a stop or ungoverned runtime met by the
    /// guard, a write still in flight): planned again shortly.
    Again,
}

/// One agent's plan with the snapshot it was made from.
#[derive(Debug)]
pub(crate) struct AgentWork {
    /// The plan.
    pub plan: AgentPlan,
    /// The desired state.
    pub d: DesiredAgent,
    /// The observed state.
    pub o: ObservedAgent,
    /// The agent's ops open after settlement.
    pub open: Vec<RuntimeOp>,
    /// Stop ops whose `agent_stopped` settlement wrote this pass (the plan's is skipped).
    pub reported: Vec<OpId>,
    /// Settlement holds permissive writes (a fenced replay, an open Start): a plan with a
    /// create, update or start ends with this outcome, and only restrictive plans run.
    pub held: Option<Outcome>,
}

/// Carries out `work` for `key`.
pub(crate) async fn execute(
    x: &Exec<'_>,
    key: QueueKey,
    work: Work,
) -> Result<Outcome, ReconcileError> {
    match (key, work) {
        (QueueKey::Agent(_), Work::Agent(w)) => run_agent(x, &w).await,
        (key, Work::Other(p)) => project::run(x, key, &p).await,
        (_, Work::Agent(_)) => Err(ops::missing("an agent plan for another key")),
    }
}

/// Whether the write creates, updates or starts a sandbox (the guarded writes).
fn permissive(a: &Action) -> bool {
    matches!(
        a,
        Action::CreateAgent { .. } | Action::UpdatePolicy { .. } | Action::Start
    )
}

/// A runtime write that only takes capability away (a Stop, a Delete): what a held or failed
/// pass still sends.
pub(crate) fn restrictive_write(a: &Action) -> bool {
    matches!(a, Action::Stop | Action::Delete)
}

/// A plan with a restrictive write and no permissive one: what may run before a failed append is
/// retried (a Stop–Start or a recreate waits).
pub(crate) fn restrictive_only(actions: &[Action]) -> bool {
    actions.iter().any(restrictive_write) && !actions.iter().any(permissive)
}

/// Walks the plan's actions in order. A row kind that carries an op right before a write is
/// that write's intent; a `Stop` directly followed by a `Start` runs as one Stop–Start.
async fn run_agent(x: &Exec<'_>, w: &AgentWork) -> Result<Outcome, ReconcileError> {
    let mut run = Run::new(x, &w.d, &w.o, &w.plan);
    run.reported.clone_from(&w.reported);
    let actions = &w.plan.actions;
    let dropped = drops(x.deps, w).await;
    let flag = |k: usize| dropped.get(k).copied().unwrap_or(false);
    if let Some(out) = before_writes(&run, w, &dropped).await? {
        return Ok(out);
    }
    let (mut i, mut cause) = (0, None);
    while let Some(action) = actions.get(i) {
        let mut write = action.is_runtime_write().then_some((action, None));
        if let Action::Ledger { kind, .. } = action {
            let next = actions.get(i + 1).filter(|a| a.is_runtime_write());
            if let Some(next) = next.filter(|_| ledger_events::is_requested(kind)) {
                write = Some((next, Some(*kind)));
                i += 1;
            }
            cause = Some(*kind);
        }
        let alone = actions.get(i + 1) != Some(&Action::Start);
        let pair = matches!(write, Some((Action::Stop, _))) && !alone;
        if write.is_some() && flag(i) {
            // An open op of its kind stands for it: dropped with its intent (a Stop–Start
            // whole).
            i += if pair { 2 } else { 1 };
            continue;
        }
        let step = match write {
            Some((Action::Stop, intent)) if pair => {
                i += 1;
                agent::stop_start(&mut run, intent, cause).await?
            }
            Some((a, intent)) => agent::write(&mut run, a, intent, cause).await?,
            None => results::bookkeeping(&mut run, action).await?,
        };
        if let Step::Halt(out) = step {
            return Ok(out);
        }
        i += 1;
    }
    run.ensure_next(None).await?;
    Ok(Outcome::Done)
}

/// Before the first action: a plan dropped whole ends here, then the guard before a create,
/// update or start, then a removed sandbox's create result.
async fn before_writes(
    run: &Run<'_>,
    w: &AgentWork,
    dropped: &[bool],
) -> Result<Option<Outcome>, ReconcileError> {
    if dropped_whole(w, dropped) {
        return Ok(Some(Outcome::Done));
    }
    let actions = &w.plan.actions;
    let kept = |a: &Action| actions.iter().zip(dropped).any(|(b, d)| !d && b == a);
    if actions.iter().any(|a| permissive(a) && kept(a)) {
        if let Some(out) = w.held {
            return Ok(Some(out));
        }
        if let Some(out) = run.guard().await {
            return Ok(Some(out));
        }
    }
    if kept(&Action::Delete) {
        let deps = run.deps();
        results::removed_before_ready(deps, &w.plan, &w.o, run.f.common).await?;
    }
    Ok(None)
}

/// Every write is dropped: the plan described them, so none of it runs. Behind a stop, the
/// dispatcher's Stop writes no status, so the planner's `next` still does.
fn dropped_whole(w: &AgentWork, dropped: &[bool]) -> bool {
    let actions = &w.plan.actions;
    let behind_stop = w.d.stop.is_some() && actions.contains(&Action::Stop);
    let mut writes = actions
        .iter()
        .zip(dropped)
        .filter(|(a, _)| a.is_runtime_write());
    w.plan.writes() && writes.all(|(_, d)| *d) && !behind_stop
}

/// Per action: a Delete, Stop, Start or `UpdatePolicy` with an open op of its kind on the
/// sandbox. Read fresh (the dispatcher issues Stops without the lease); a failed read drops no
/// Stop and falls back to settlement's list for the rest.
async fn drops(deps: &ReconcilerDeps, w: &AgentWork) -> Vec<bool> {
    let Some(sbx) = w.o.sandbox.as_ref() else {
        return vec![false; w.plan.actions.len()];
    };
    let fresh = deps.ops.open_ops().await.ok();
    let open = |kind: OpKind| {
        let ops = match (kind, fresh.as_deref()) {
            (_, Some(ops)) => ops,
            (OpKind::StopSandbox, None) => &[],
            (_, None) => w.open.as_slice(),
        };
        let on =
            |op: &RuntimeOp| op.agent_id == Some(sbx.agent_id) && op.target == sbx.name.as_str();
        ops.iter().any(|op| op.kind == kind && on(op))
    };
    let kind = |a: &Action| match a {
        Action::Stop => Some(OpKind::StopSandbox),
        Action::Start => Some(OpKind::StartSandbox),
        Action::Delete => Some(OpKind::DeleteSandbox),
        Action::UpdatePolicy { .. } => Some(OpKind::UpdatePolicy),
        _ => None,
    };
    let actions = &w.plan.actions;
    let mut dropped: Vec<bool> = actions.iter().map(|a| kind(a).is_some_and(open)).collect();
    // A Stop–Start runs whole or not at all (its Start follows its own Stop), so both halves
    // carry the flag: `dropped_whole`, the guard and `next` all read it.
    for k in 1..actions.len() {
        let pair =
            actions.get(k - 1) == Some(&Action::Stop) && actions.get(k) == Some(&Action::Start);
        let flag = |j: usize| dropped.get(j).copied().unwrap_or(false);
        if pair && (flag(k - 1) || flag(k)) {
            dropped
                .iter_mut()
                .skip(k - 1)
                .take(2)
                .for_each(|f| *f = true);
        }
    }
    dropped
}

/// After one action: go on, or end the pass here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Go on.
    Continue,
    /// End the pass with this outcome (the rest is left to a later pass).
    Halt(Outcome),
}

/// One agent plan in progress.
pub(crate) struct Run<'a> {
    pub x: &'a Exec<'a>,
    pub f: Facts<'a>,
    /// The row's status and generation as last written (the CAS expectations).
    pub status: AgentStatus,
    pub generation: Option<Generation>,
    /// The plan's `next` is written (step 2a).
    pub next_written: bool,
    /// Stop ops whose `agent_stopped` settlement already wrote.
    pub reported: Vec<OpId>,
    /// Exact row returned by the plan CAS, retained for fresh Stop-purpose checks.
    pub after_transition: Option<AgentRecord>,
    pub pending_stops:
        std::sync::Mutex<std::collections::HashMap<OpId, std::sync::Arc<enforcer::journal::Job>>>,
}

impl<'a> Run<'a> {
    pub(super) fn new(
        x: &'a Exec<'a>,
        d: &'a DesiredAgent,
        o: &'a ObservedAgent,
        plan: &'a AgentPlan,
    ) -> Self {
        Self {
            x,
            f: Facts {
                d,
                o,
                plan,
                crash_loop_limit: x.deps.config.crash_loop_limit,
                common: Common::of(&d.record),
            },
            status: d.record.status,
            generation: d.record.generation,
            next_written: false,
            reported: Vec::new(),
            after_transition: None,
            pending_stops: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub fn deps(&self) -> &'a ReconcilerDeps {
        self.x.deps
    }

    pub fn agent(&self) -> AgentId {
        self.f.d.record.agent.id
    }

    pub fn stream(&self) -> StreamRef {
        StreamRef::Agent(self.agent())
    }

    /// The live sandbox the plan acts on.
    pub fn sandbox(&self) -> Result<&'a SandboxRecord, ReconcileError> {
        self.f
            .o
            .sandbox
            .as_ref()
            .ok_or(ReconcileError::Store(StoreError::NotFound))
    }

    pub fn sandbox_ref(sbx: &SandboxRecord) -> SandboxRef {
        SandboxRef {
            workspace: sbx.workspace.clone(),
            name: sbx.name.clone(),
            id: Some(sbx.sandbox_id.clone()),
        }
    }

    /// `Runtime.stop` for `op` on `sbx`, in its own task (a cancelled pass never takes it).
    pub async fn send_stop(&self, sbx: &SandboxRecord, op: OpId) -> Result<(), RuntimeError> {
        let actor = self
            .deps()
            .control
            .enforcer()
            .ok_or(RuntimeError::Unavailable {
                retry_after: std::time::Duration::ZERO,
            })?;
        let offer = self
            .stop_offer(sbx, op)
            .await
            .map_err(|_| RuntimeError::Unavailable {
                retry_after: std::time::Duration::ZERO,
            })?;
        match actor.submit_worker_stop(offer).await {
            Ok(crate::control::stop_call::StopCallCompletion::Returned(result)) => result,
            _ => Err(RuntimeError::Unavailable {
                retry_after: std::time::Duration::ZERO,
            }),
        }
    }

    /// The guard before a create, update or start: `None` when it passes.
    pub async fn guard(&self) -> Option<Outcome> {
        let deps = self.deps();
        // No start while the gateway's extension auth is degraded (design/06 §3.16), under a drift
        // hold, or unless the revision in force is Fort's own; no create under a drift hold.
        let actions = &self.f.plan.actions;
        if (actions.contains(&Action::Start) && !permit::start(deps, self.f.d, self.f.o))
            || (actions
                .iter()
                .any(|a| matches!(a, Action::CreateAgent { .. }))
                && permit::drift_held(self.f.d))
        {
            return Some(Outcome::Again);
        }
        guard::check(deps, self.x.fence, self.agent(), self.f.o.governance)
            .await
            .outcome()
    }

    /// The cause a `runtime_write_requested` names: the row kind before the write, else the
    /// plan's reason.
    pub fn cause(&self, kind: Option<&'static str>) -> &'static str {
        let reason = self.f.plan.next.as_ref().map(|n| n.reason);
        kind.or(reason.filter(|r| !r.is_empty()))
            .unwrap_or("reconcile")
    }

    /// The `runtime_write_requested` intent of `op`.
    pub async fn write_requested(
        &self,
        op: OpId,
        write: RuntimeWrite,
        target: &str,
        cause: &str,
    ) -> Result<(), ReconcileError> {
        let body = ledger_events::write_requested(Some(self.f.common), op, write, target, cause);
        ledger_events::intent(self.deps(), self.stream(), body).await
    }

    /// Step 2a: the plan's `next`, before the plan's first runtime call. A CAS conflict means
    /// the row moved: no call, and `op` (if any) is abandoned.
    pub async fn ensure_next(&mut self, op: Option<OpId>) -> Result<(), ReconcileError> {
        if self.next_written {
            return Ok(());
        }
        let Some(n) = self.f.plan.next.as_ref() else {
            self.next_written = true;
            return Ok(());
        };
        if n.status == AgentStatus::Deleted {
            self.deps().gate.remove_agent(self.agent()).await;
        }
        match self.transition(n, n.status).await {
            Err(ReconcileError::Store(StoreError::Conflict)) => {
                if let Some(op) = op {
                    ops::finish(self.deps(), op, OpOutcome::Abandoned).await?;
                }
                Err(ReconcileError::Store(StoreError::Conflict))
            }
            other => other,
        }
    }

    /// Writes `n` with `status` (a create keeps `pending` here: `begin_generation` moves it).
    /// A plan writes its `next` once, before `begin_generation`, so the row this pass read is
    /// the compare-and-swap expectation.
    pub async fn transition(
        &mut self,
        n: &Next,
        status: AgentStatus,
    ) -> Result<(), ReconcileError> {
        let now = self.deps().clock.now();
        let t = agent::transition_from(&self.f.d.record, n, status, now);
        let rec = self.deps().agents.transition(t).await?;
        self.after_transition = Some(rec.clone());
        self.status = rec.status;
        self.generation = rec.generation;
        self.next_written = true;
        Ok(())
    }
}
