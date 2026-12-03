//! `plan()`: one agent's rows of design/06 §3.5, in priority order. Probe rows are never
//! planned (R74). Restrictive rows come first and need only the restrictive inputs: removal
//! (24, 27), ungoverned (29), the stop switch (19, 20, 23), and `deleting` (25); so a stop always
//! beats a start row (M0 decision 3) and no failed optional read can hold one back (STP-006).
//! Every other row needs a governed runtime and every readiness input.

use fort_core::TimestampMs;
use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use fort_store::types::{AgentRecord, AgentStatus as S};

use super::{Action, AgentPlan, Next, PlanConfig, failure, lifecycle, live, runtime_upgrade};
use crate::model::{DesiredAgent, Governance, ObservedAgent, Readiness, is_probe_sandbox};

/// Everything a row looks at.
pub(super) struct Ctx<'a> {
    pub d: &'a DesiredAgent,
    pub o: &'a ObservedAgent,
    pub now: TimestampMs,
    pub cfg: &'a PlanConfig,
}

impl Ctx<'_> {
    pub fn r(&self) -> &AgentRecord {
        &self.d.record
    }

    pub fn phase(&self) -> Option<SandboxPhase> {
        self.o.runtime.as_ref().map(|s| s.phase)
    }

    /// The mapped sandbox is confirmed gone: the runtime answered (readiness known) without it,
    /// or its name holds another sandbox.
    pub fn gone(&self) -> bool {
        let answered = self.o.runtime.is_none() && self.o.readiness == Readiness::Known;
        self.o.sandbox.is_some() && (answered || self.o.name_reused.is_some())
    }

    /// The live sandbox is running or about to (a stop or delete is not yet needed otherwise);
    /// with no observation it counts as up (a stop is safe), unless it is confirmed gone.
    pub fn up(&self) -> bool {
        match self.phase() {
            Some(
                SandboxPhase::Stopped
                | SandboxPhase::Stopping
                | SandboxPhase::Deleting
                | SandboxPhase::Completed,
            ) => false,
            Some(_) => true,
            None => !self.gone(),
        }
    }

    /// The sandbox runs or is starting: a stop that already went out is repeated only for these
    /// (row 23), not every pass for a failed or unknown one.
    pub fn runs(&self) -> bool {
        matches!(
            self.phase(),
            Some(SandboxPhase::Ready | SandboxPhase::Starting | SandboxPhase::Provisioning)
        )
    }

    /// Into `restarting`: the attempt's deadline rides in `next_attempt_at`, so another write
    /// to the row (an apply, a restart request) does not move it.
    pub fn restarting(&self, reason: &'static str) -> Next {
        let mut next = self.to(S::Restarting, reason);
        next.next_attempt_at = Some(self.now.saturating_add(self.cfg.ready_timeout));
        next
    }

    /// Into `stopped`: a deadline (a restart's, a stop's) ends with it; only a `pending` agent's
    /// backoff survives, so a release resumes it (§3.7). A `stopped` row with a sandbox never
    /// carries `next_attempt_at`.
    pub fn to_stopped(&self, reason: &'static str) -> Next {
        let mut next = self.to(S::Stopped, reason);
        if self.r().status != S::Pending {
            next.next_attempt_at = None;
        }
        next
    }

    /// The `restarting` attempt, or a released stop, has had its `ready_timeout` (rows 15, 17a,
    /// 17b). A row written before its deadline was kept counts from its last write.
    pub fn attempt_expired(&self) -> bool {
        match self.r().next_attempt_at {
            Some(deadline) => self.now > deadline,
            None => failure::past(self.now, self.r().updated_at, self.cfg.ready_timeout),
        }
    }

    /// The row's next values: `status`, same counters. A stable-run wait (RTM-015) survives
    /// only into a status that keeps the run (`running`, `updating`, `failed` with its
    /// last-known-good sandbox) while the sandbox stays Ready: any other transition (a stop, a
    /// start, a restart, a lost sandbox) drops it, so a new run waits its own 10 s. A plan that
    /// interrupts the run drops it too ([`end_interrupted_wait`]).
    pub fn to(&self, status: S, reason: &'static str) -> Next {
        let r = self.r();
        let ready = self.phase() == Some(SandboxPhase::Ready)
            && matches!(status, S::Running | S::Updating | S::Failed);
        Next {
            status,
            reason,
            failure_count: r.failure_count,
            failure_window_start: r.failure_window_start,
            next_attempt_at: r.next_attempt_at,
            restart_consumed: false,
            last_restart_count: r.last_restart_count,
            stable_restart_count: r.stable_restart_count.filter(|_| ready),
            stable_since: r.stable_since.filter(|_| ready),
        }
    }

    pub fn plan(&self, next: Next, actions: Vec<Action>) -> AgentPlan {
        let r = self.r();
        let changed = next.status != r.status
            || next.reason != r.status_reason
            || next.restart_consumed
            || next.last_restart_count != r.last_restart_count
            || next.stable_restart_count != r.stable_restart_count
            || next.stable_since != r.stable_since
            || next.failure_count != r.failure_count
            || next.failure_window_start != r.failure_window_start
            || next.next_attempt_at != r.next_attempt_at;
        AgentPlan {
            next: changed.then_some(next),
            actions,
        }
    }
}

/// The agent's next transition and actions (pure).
pub fn plan(d: &DesiredAgent, o: &ObservedAgent, now: TimestampMs, cfg: &PlanConfig) -> AgentPlan {
    let c = Ctx { d, o, now, cfg };
    spare_reused_name(&c, end_interrupted_wait(&c, rules(&c)))
}

/// A reused name (the mapped sandbox lost, another in its place) is never written to (RTM-003),
/// and its stale mapping always ends:
/// - the plan's Delete, which there only ends the mapping, becomes [`Action::ForgetSandbox`],
///   in place of the write intent recorded before it (a removal's `agent_removal_requested`);
/// - a plan with no Delete (a `crashed`, `failed` or `completed` agent plans none, so a forget
///   that failed after its status was written is retried) gains one at its end;
/// - a plan that would stop, start or update the name keeps only its transition and the forget.
///
/// `sandbox_lost` goes before the first forget unless the plan records it already. The forget
/// waits for a plan that leaves the agent in a status that needs no sandbox row: a `running`,
/// `updating`, `restarting` or `creating` agent whose plan does not move it (a failed read
/// plans nothing) does nothing this pass, since without the row its next pass could not record
/// the loss and would be stuck.
fn spare_reused_name(c: &Ctx<'_>, p: AgentPlan) -> AgentPlan {
    if c.o.name_reused.is_none() || c.o.sandbox.is_none() {
        return p;
    }
    let after = p.next.as_ref().map_or(c.r().status, |n| n.status);
    if matches!(
        after,
        S::Running | S::Updating | S::Restarting | S::Creating
    ) {
        return AgentPlan::default();
    }
    let names_it = |a: &Action| {
        matches!(
            a,
            Action::Stop | Action::Start | Action::UpdatePolicy { .. }
        )
    };
    // The status the plan moves to stands: a sandbox that is gone needs no Stop to be stopped.
    let p = if p.actions.iter().any(names_it) {
        AgentPlan {
            next: p.next,
            actions: Vec::new(),
        }
    } else {
        p
    };
    let lost = |a: &Action| {
        matches!(
            a,
            Action::Ledger {
                kind: SANDBOX_LOST,
                ..
            }
        )
    };
    let mut recorded = p.actions.iter().any(lost);
    let mut forgets = false;
    let mut actions: Vec<Action> = Vec::with_capacity(p.actions.len() + 2);
    for a in p.actions.into_iter().chain(std::iter::once(Action::Delete)) {
        if a != Action::Delete {
            actions.push(a);
            continue;
        }
        if forgets {
            continue;
        }
        actions.pop_if(|b| matches!(b, Action::Ledger { .. }) && !lost(b));
        if !recorded {
            actions.push(Action::ledger(SANDBOX_LOST));
            recorded = true;
        }
        actions.push(Action::ForgetSandbox);
        forgets = true;
    }
    AgentPlan {
        next: p.next,
        actions,
    }
}

const SANDBOX_LOST: &str = "sandbox_lost";

/// A run the plan stops, starts or replaces, or one the runtime shows out of Ready (a gateway
/// restart, an out-of-band stop, on any path, a failed read elsewhere included), never ends a
/// crash-loop streak (RTM-015): its stable-run wait is dropped, so the next run waits its own
/// 10 s. Only that bookkeeping changes; no action is added. A plan with no transition gets one
/// that keeps the row's status and reason; a row with a wait always carries a reason the
/// planner writes ([`Ctx::to`], `streak_reset`).
fn end_interrupted_wait(c: &Ctx<'_>, mut p: AgentPlan) -> AgentPlan {
    let interrupts = p.actions.iter().any(|a| {
        matches!(
            a,
            Action::Stop | Action::Start | Action::Delete | Action::CreateAgent { .. }
        )
    });
    let out_of_ready = c.phase().is_some_and(|ph| ph != SandboxPhase::Ready);
    if !(interrupts || out_of_ready) {
        return p;
    }
    let waiting = c.r().stable_restart_count.is_some() || c.r().stable_since.is_some();
    if p.next.is_none() && waiting {
        p.next = live::kept_reason(c).map(|reason| c.to(c.r().status, reason));
    }
    if let Some(n) = p.next.as_mut() {
        n.stable_restart_count = None;
        n.stable_since = None;
    }
    p
}

fn rules(c: &Ctx<'_>) -> AgentPlan {
    let (d, o) = (c.d, c.o);
    let probe_sandbox = o
        .runtime
        .as_ref()
        .is_some_and(|s| is_probe_sandbox(&s.labels));
    if d.is_probe() || probe_sandbox || d.record.status == S::Deleted {
        return AgentPlan::default();
    }
    if d.record.status == S::Deleting {
        return lifecycle::deleting(c);
    }
    if !d.present {
        return removal(c);
    }
    let restricted = o.governance == Governance::Ungoverned || d.stop.is_some();
    // A `creating` agent keeps its status too, so a release returns to rows 5–9 and row 6
    // (deployed, superseding the old generation) is never skipped; so does a `pending` one with
    // a leftover sandbox, which a release replaces rather than starts (rows 2–3).
    let held = matches!(
        d.record.status,
        S::Crashed | S::Failed | S::Completed | S::Creating
    ) || (d.record.status == S::Pending && o.sandbox.is_some());
    if restricted && held {
        return gated_stop(c);
    }
    if o.governance == Governance::Ungoverned {
        return ungoverned(c);
    }
    if d.stop.is_some() {
        return stop_switch(c);
    }
    if o.governance != Governance::Governed || o.readiness != Readiness::Known || d.intent.is_none()
    {
        // A stop needs no readiness: a confirmed old-runtime sandbox never keeps running (M26a).
        return runtime_upgrade::restrictive_stop(c).unwrap_or_default();
    }
    if o.runtime_stale && o.sandbox.is_some() {
        return runtime_upgrade::plan(c);
    }
    match d.record.status {
        S::Pending => lifecycle::pending(c),
        S::Creating => lifecycle::creating(c),
        S::Running | S::Updating | S::Restarting => live::plan(c),
        S::Stopping | S::Stopped => lifecycle::stopped(c),
        S::Crashed | S::Failed | S::Completed => lifecycle::gated(c),
        S::Deleting | S::Deleted => AgentPlan::default(),
    }
}

/// Rows 24, 27: stop and delete the live sandbox, or finish the agent.
fn removal(c: &Ctx<'_>) -> AgentPlan {
    if c.o.sandbox.is_some() {
        let mut actions = vec![Action::ledger("agent_removal_requested")];
        if c.up() {
            actions.push(Action::Stop);
        }
        actions.push(Action::Delete);
        // Only a `pending` agent's backoff is kept: a stop's or a restart's deadline is not
        // waited out as one if the agent is added back mid-delete.
        let mut next = c.to(S::Deleting, "removed");
        next.next_attempt_at = c.r().next_attempt_at.filter(|_| c.r().status == S::Pending);
        return c.plan(next, actions);
    }
    // `deleted` is absorbing: finish only once the op journal was read (a failed read leaves
    // `open_op` empty) and no create is still in flight. Other reads do not matter here, so an
    // agent whose spec does not decode is removed too.
    if c.o.open_op.is_some() || c.o.journal != Readiness::Known {
        return AgentPlan::default();
    }
    c.plan(
        c.to(S::Deleted, "removed"),
        vec![Action::ledger("agent_deleted")],
    )
}

/// Rows 19/29 for an operator-gated (`crashed`, `failed`), `completed`, `creating` or `pending`
/// agent: stop a sandbox that still runs (a failed update's last-known-good one, a new
/// generation not yet deployed, a leftover), but keep the status: a gated agent is never
/// started again by a release (row 26 stays the only way out), a `creating` one goes back to
/// rows 5–9 and remembers the stop (STP-008: restarted in place), a `pending` one to rows 2–3.
fn gated_stop(c: &Ctx<'_>) -> AgentPlan {
    let creating = c.r().status == S::Creating;
    if c.o.sandbox.is_none() {
        // A stop with no sandbox and no create in flight leaves nothing to resume (row 4).
        let idle = c.o.open_op.is_none() && c.o.journal == Readiness::Known;
        return if creating && idle && c.d.stop.is_some() {
            c.plan(stop_next(c, S::Stopped), vec![])
        } else {
            AgentPlan::default()
        };
    }
    // A failed sandbox needs no stop, and is not sent one every pass.
    let actions = if c.up() && c.phase() != Some(SandboxPhase::Error) {
        vec![Action::ledger("agent_stop_requested"), Action::Stop]
    } else {
        vec![]
    };
    if creating {
        return c.plan(
            c.to(S::Creating, lifecycle::STOPPED_WHILE_CREATING),
            actions,
        );
    }
    AgentPlan {
        next: None,
        actions,
    }
}

/// Into `stopping`/`stopped` for a stop or an ungoverned runtime. `stopping` carries the stop's
/// deadline, `ready_timeout` from this Stop (a repeated Stop restarts it), so another write to
/// the row does not move it (row 15). `stopped` drops any deadline ([`Ctx::to_stopped`]).
fn stop_next(c: &Ctx<'_>, status: S) -> Next {
    let why = if c.d.stop.is_some() {
        "stopped"
    } else {
        "runtime_not_governed"
    };
    if status != S::Stopping {
        return c.to_stopped(why);
    }
    let mut next = c.to(S::Stopping, why);
    next.next_attempt_at = Some(c.now.saturating_add(c.cfg.ready_timeout));
    next
}

/// A stop (or an ungoverned runtime) found the sandbox already stopping or stopped, or gone:
/// the status follows (rows 19, 20), so a release starts it again (21) or, with no sandbox,
/// creates a new generation (22).
fn settle_stop(c: &Ctx<'_>) -> AgentPlan {
    match c.phase() {
        Some(SandboxPhase::Stopped) => c.plan(
            stop_next(c, S::Stopped),
            vec![Action::ledger("agent_stopped")],
        ),
        Some(SandboxPhase::Stopping) => c.plan(stop_next(c, S::Stopping), vec![]),
        _ => AgentPlan::default(),
    }
}

/// Row 29: an ungoverned runtime (or an active global policy) stops the agent, not as a
/// persistent stop.
fn ungoverned(c: &Ctx<'_>) -> AgentPlan {
    const WHY: &str = "runtime_not_governed";
    let stop = || {
        let actions = vec![Action::ledger("runtime_ungoverned_stop"), Action::Stop];
        c.plan(stop_next(c, S::Stopping), actions)
    };
    match (c.o.sandbox.is_some(), c.r().status) {
        // Once stopping or stopped, stopped again only if it runs (as row 23).
        (true, S::Stopping | S::Stopped) if c.runs() => stop(),
        (true, S::Stopping) if c.phase() == Some(SandboxPhase::Stopped) => {
            c.plan(c.to_stopped(WHY), vec![])
        }
        (true, S::Stopping | S::Stopped) => AgentPlan::default(),
        (true, _) if c.up() => stop(),
        (true, _) => settle_stop(c),
        (false, S::Pending) => c.plan(c.to(S::Pending, WHY), vec![]),
        (false, S::Stopping | S::Running | S::Updating | S::Restarting) => {
            c.plan(stop_next(c, S::Stopped), vec![])
        }
        _ => AgentPlan::default(),
    }
}

/// Rows 19, 20, 23 and 4: the stop switch is set.
fn stop_switch(c: &Ctx<'_>) -> AgentPlan {
    let st = c.r().status;
    if c.o.sandbox.is_none() {
        // A stop with nothing left to stop is done (rows 4, 20).
        return match st {
            S::Pending | S::Stopping | S::Running | S::Updating | S::Restarting => {
                c.plan(stop_next(c, S::Stopped), vec![])
            }
            _ => AgentPlan::default(),
        };
    }
    if c.gone() {
        // End the stale mapping (an idempotent delete); the stop is done, and a release
        // creates a new generation (row 22, STP-008).
        let actions = vec![Action::ledger("sandbox_lost"), Action::Delete];
        return c.plan(stop_next(c, S::Stopped), actions);
    }
    match st {
        // Row 23: running again despite the stop (started out of band, before or after the
        // stop settled): stop it again (an idempotent Stop).
        S::Stopped | S::Stopping if c.runs() => c.plan(
            stop_next(c, S::Stopping),
            vec![Action::ledger("stop_violation_corrected"), Action::Stop],
        ),
        S::Stopping if c.phase() == Some(SandboxPhase::Stopped) => c.plan(
            c.to_stopped("stopped"),
            vec![Action::ledger("agent_stopped")],
        ),
        S::Stopping | S::Stopped => AgentPlan::default(),
        _ if c.up() => c.plan(
            stop_next(c, S::Stopping),
            vec![Action::ledger("agent_stop_requested"), Action::Stop],
        ),
        _ => settle_stop(c),
    }
}

/// §3.11: nothing to write. A live row of the agent's generation with the desired intent
/// hashes, the recorded policy hash loaded, phase Ready, and no stop.
pub fn converged(d: &DesiredAgent, o: &ObservedAgent) -> bool {
    let (Some(sbx), Some(rt), Some(pol)) = (&o.sandbox, &o.runtime, &o.policy) else {
        return false;
    };
    Some(sbx.generation) == d.record.generation
        && sbx.hashes == d.record.hashes
        && pol.latest.policy_hash == sbx.policy_hash
        && pol.latest.status == PolicyLoadStatus::Loaded
        && rt.phase == SandboxPhase::Ready
        && d.stop.is_none()
        && d.record.status == S::Running
}
