//! Rows 2–9, 20–22, 25 and 26: an agent without a running incarnation, or between
//! incarnations. `CreateAgent` is emitted only with no live sandbox row and no open op, so two
//! incarnations of one agent never run together (RTM-008, D6).

use fort_core::Generation;
use fort_core::runtime::{PolicyLoadStatus, PolicyObservation, SandboxPhase};
use fort_store::types::{AgentStatus as S, SandboxRecord};

use super::agent::Ctx;
use super::{Action, AgentPlan, failure};
use crate::model::Governance;

/// A `creating` agent's reason once a stop or an ungoverned runtime stopped its sandbox: a
/// release starts it again in place with a fresh `ready_timeout` (STP-008), however long the
/// stop lasted.
pub(super) const STOPPED_WHILE_CREATING: &str = "stopped_while_creating";

/// Rows 2–3, and a `pending` agent left with a sandbox (row 16's stopped one or row 12's
/// last-known-good one after a row 26 reset): stop and delete it first.
pub(super) fn pending(c: &Ctx<'_>) -> AgentPlan {
    if c.o.sandbox.is_some() {
        let mut actions = Vec::new();
        if c.up() {
            actions.push(Action::Stop);
        }
        actions.push(Action::Delete);
        return c.plan(c.to(S::Deleting, "replace_leftover"), actions);
    }
    let waiting = c.r().next_attempt_at.is_some_and(|t| t > c.now);
    if c.o.open_op.is_some() || waiting {
        return AgentPlan::default();
    }
    let reason = if !c.o.project_ready {
        "waiting_for_project"
    } else if !c.o.tools_ready {
        "waiting_for_tool_server"
    } else if !c.o.providers_present {
        "waiting_for_provider"
    } else {
        ""
    };
    if !reason.is_empty() {
        return c.plan(c.to(S::Pending, reason), vec![]);
    }
    let next_gen = c.r().generation.map_or(1, |g| g.get().saturating_add(1));
    let Ok(generation) = Generation::new(next_gen) else {
        return AgentPlan::default();
    };
    // A new sandbox starts counting its own restarts (row 14), and satisfies any restart
    // request made before it.
    let mut next = c.to(S::Creating, "");
    next.last_restart_count = 0;
    next.restart_consumed = c.d.restart.is_some();
    // `creating` keeps its own deadline here only after a stop (below); the backoff is spent.
    next.next_attempt_at = None;
    c.plan(next, vec![Action::CreateAgent { generation }])
}

/// Rows 5–9: wait for Ready with the policy loaded, or give up after `ready_timeout`.
pub(super) fn creating(c: &Ctx<'_>) -> AgentPlan {
    let Some(sbx) = c.o.sandbox.as_ref() else {
        // The executor resumes an open create op with the same id (row 8); with none left,
        // the create never landed.
        return if c.o.open_op.is_some() {
            AgentPlan::default()
        } else {
            // A failure like any other (§3.7): counted, with backoff, so a persistent cause
            // ends in `crashed` rather than an endless run of generations.
            failed(c, "create_lost", vec![])
        };
    };
    // Row 18: the sandbox is confirmed gone; no need to wait out `ready_timeout` for row 9.
    if c.gone() {
        return super::live::lost(c);
    }
    // A new sandbox that crash-loops before it is ever ready is capped too.
    if let Some(p) = super::live::crash_loop(c) {
        return p;
    }
    // Row 6: the policy recorded for this sandbox is loaded and in force. A sandbox linked
    // with nothing recorded yet takes revision 1, the create's own (M0 L-G1), which the
    // transition records (`RecordPolicy`).
    let recorded = !sbx.policy_hash.is_empty();
    let loaded = c.o.policy.as_ref().filter(|p| {
        p.latest.status == PolicyLoadStatus::Loaded
            && p.active_version == p.latest.version
            && if recorded {
                p.latest.policy_hash == sbx.policy_hash
            } else {
                p.latest.version == 1
            }
    });
    if c.phase() == Some(SandboxPhase::Ready)
        && let Some(p) = loaded
    {
        let actions = deployed(sbx, Some(p), recorded);
        let mut next = c.to(S::Running, "");
        // The fresh sandbox satisfies a restart requested while it was being created.
        next.restart_consumed = c.d.restart.is_some();
        next.next_attempt_at = None;
        return c.plan(next, actions);
    }
    // Row 17 before row 6 was seen: a short workload can finish between two loads. It ran, so
    // it is not replaced (that would repeat its side effects); `deployed` needs the revision.
    // An apply since the create still deploys (row 13), whatever the old workload's exit.
    if super::live::superseded(c)
        && matches!(
            c.phase(),
            Some(SandboxPhase::Completed | SandboxPhase::Error)
        )
        && let Some(p) = super::live::recreate(c)
    {
        return p;
    }
    // A non-zero exit before Ready was seen is a failure all the same (row 17's exit 0).
    if super::live::exited_with_error(c) {
        return super::live::exit_failed(c, deployed(sbx, loaded, recorded));
    }
    if c.phase() == Some(SandboxPhase::Completed) {
        let mut actions = deployed(sbx, loaded, recorded);
        actions.push(Action::ledger("agent_completed"));
        let mut next = c.to(S::Completed, "completed");
        next.restart_consumed = c.d.restart.is_some();
        next.next_attempt_at = None;
        return c.plan(next, actions);
    }
    if let Some(p) = super::live::admission_rejected(c) {
        return p;
    }
    not_ready_yet(c, sbx)
}

/// Rows 5, 9 and a release: wait for Ready, start a stopped sandbox again, or give up after the
/// deadline.
fn not_ready_yet(c: &Ctx<'_>, sbx: &fort_store::types::SandboxRecord) -> AgentPlan {
    let stopped = c.phase() == Some(SandboxPhase::Stopped);
    // Stopped by a stop or an ungoverned runtime, now released: start it again in place with
    // a fresh deadline (STP-008); while the gateway's extension auth is degraded, wait.
    if stopped && c.r().status_reason == STOPPED_WHILE_CREATING {
        if c.o.extension_auth.degraded {
            return AgentPlan::default();
        }
        let mut next = c.to(S::Creating, "start_requested");
        next.next_attempt_at = Some(c.now.saturating_add(c.cfg.ready_timeout));
        let actions = vec![Action::ledger("agent_start_requested"), Action::Start];
        return c.plan(next, actions);
    }
    // The deadline: `ready_timeout` from the create, or from the start after a stop.
    let timed_out = match c.r().next_attempt_at {
        Some(deadline) => c.now > deadline,
        None => failure::past(c.now, sbx.created_at, c.cfg.ready_timeout),
    };
    if c.phase() == Some(SandboxPhase::Error) || timed_out {
        return failed(c, "not_ready", vec![Action::Delete]);
    }
    // Stopped on its own before it was ever ready: start it again within the deadline.
    if stopped && !c.o.extension_auth.degraded {
        return AgentPlan {
            next: None,
            actions: vec![Action::ledger("agent_start_requested"), Action::Start],
        };
    }
    AgentPlan::default()
}

/// Row 6's bookkeeping for a sandbox that went live: ledger `deployed` and the revision with
/// `loaded` (recorded on the row if it had none yet, with the intent and bundle the sandbox was
/// created with: an apply since then is still to come, rows 10 and 13), then the previous
/// generation superseded.
fn deployed(
    sbx: &SandboxRecord,
    loaded: Option<&PolicyObservation>,
    recorded: bool,
) -> Vec<Action> {
    let generation = sbx.generation;
    let mut actions = Vec::new();
    if let Some(p) = loaded {
        actions.push(Action::ledger("deployed"));
        if !recorded {
            actions.push(Action::RecordPolicy {
                version: u64::from(p.latest.version),
                policy_hash: p.latest.policy_hash.clone(),
                bundle_hash: sbx.bundle_hash,
                hashes: sbx.hashes,
            });
        }
    }
    let previous = generation
        .get()
        .checked_sub(1)
        .and_then(|g| Generation::new(g).ok());
    actions.extend(previous.map(Action::SupersedeGeneration));
    actions
}

/// A failed create (rows 7, 9): counted in the recreate window, then `pending` with backoff
/// or `crashed` (§3.7).
fn failed(c: &Ctx<'_>, reason: &'static str, actions: Vec<Action>) -> AgentPlan {
    let f = failure::record(c.r(), c.now, c.cfg);
    let mut next = c.to(if f.crashed { S::Crashed } else { S::Pending }, reason);
    next.failure_count = f.count;
    next.failure_window_start = f.window_start;
    next.next_attempt_at = f.retry_at;
    c.plan(next, actions)
}

/// Rows 20–22 once no stop covers the agent (the switch was released or the runtime is
/// governed again). No start while the gateway's extension auth is degraded. A sandbox that
/// never reached `Stopped` goes to the row its phase calls for, so no phase is a dead end.
pub(super) fn stopped(c: &Ctx<'_>) -> AgentPlan {
    use SandboxPhase as P;
    if c.r().status == S::Stopping && c.phase() == Some(P::Stopped) {
        return c.plan(c.to_stopped(""), vec![Action::ledger("agent_stopped")]);
    }
    // A RECREATE asked for before the stop, or an apply since the sandbox was created, is not
    // satisfied by starting the old sandbox: row 13.
    if c.o.runtime.is_some()
        && let Some(p) = super::live::recreate(c)
    {
        return p;
    }
    match (c.r().status, c.o.sandbox.is_some(), c.phase()) {
        (S::Stopped, true, Some(P::Stopped)) if !c.o.extension_auth.degraded => {
            let mut next = c.restarting("start_requested");
            next.restart_consumed = c.d.restart.is_some();
            let actions = vec![Action::ledger("agent_start_requested"), Action::Start];
            c.plan(next, actions)
        }
        // Running (started out of band, or the stop never took): row 15 takes it from here.
        (S::Stopping | S::Stopped, true, Some(P::Ready | P::Starting | P::Provisioning)) => {
            c.plan(c.restarting("started"), vec![])
        }
        (S::Stopping | S::Stopped, true, Some(P::Error)) => super::live::lost_or_exited(c),
        // A stop that never settles is a lost sandbox once its deadline passes (row 18).
        (S::Stopping | S::Stopped, true, Some(P::Stopping)) if c.attempt_expired() => {
            super::live::lost(c)
        }
        (S::Stopping | S::Stopped, true, Some(P::Completed)) => {
            super::live::completed_or_restart(c)
        }
        // Row 22; a backoff the stop interrupted still applies (§3.7).
        (S::Stopped, false, _) => c.plan(c.to(S::Pending, ""), vec![]),
        // Nothing left to stop (its mapping already ended): the stop is done.
        (S::Stopping, false, _) => c.plan(c.to_stopped(""), vec![]),
        // The sandbox vanished while stopping or stopped: end the stale mapping, then row 22.
        (S::Stopping | S::Stopped, true, None) if c.gone() => c.plan(
            c.to_stopped("sandbox_lost"),
            vec![Action::ledger("sandbox_lost"), Action::Delete],
        ),
        _ => AgentPlan::default(),
    }
}

/// Row 25: delete the live sandbox (idempotent, same op), then `pending` or `deleted`. A stop
/// or an ungoverned runtime still stops a sandbox that runs meanwhile (rows 19, 29), even while
/// the delete is blocked or in flight.
pub(super) fn deleting(c: &Ctx<'_>) -> AgentPlan {
    if c.o.sandbox.is_some() {
        let restricted = c.d.stop.is_some() || c.o.governance == Governance::Ungoverned;
        let mut actions = Vec::new();
        // Not for a failed sandbox, which would be sent one every pass.
        if restricted && c.up() && c.phase() != Some(SandboxPhase::Error) {
            actions.extend([Action::ledger("agent_stop_requested"), Action::Stop]);
        }
        if c.o.open_op.is_none() {
            actions.push(Action::Delete);
        }
        return AgentPlan {
            next: None,
            actions,
        };
    }
    if c.d.present {
        c.plan(c.to(S::Pending, ""), vec![])
    } else {
        c.plan(
            c.to(S::Deleted, "removed"),
            vec![Action::ledger("agent_deleted")],
        )
    }
}

/// Row 26: `crashed`, `failed` and `completed` leave only on `RestartAgent` (an apply that
/// changes the intent resets them to `pending` in its own transaction, SPA-331). A `failed`
/// agent's last-known-good sandbox keeps running (row 12): capped if it crash-loops (row 16),
/// started again once a stop or an out-of-band stop no longer holds it (STP-008).
/// The reasons of a `failed` agent whose sandbox is the last-known-good one, kept running after a
/// failed update (§4), and so started again when found stopped. A failed workload
/// (`exited_with_error`) never is: it stays failed until a `RestartAgent` (owner decision on
/// #106).
const LAST_KNOWN_GOOD: [&str; 2] = ["policy_update_failed", "deploy_failed"];

pub(super) fn gated(c: &Ctx<'_>) -> AgentPlan {
    let asked = c.d.restart.is_some();
    if c.r().status == S::Failed && c.o.sandbox.is_some() && !asked {
        if let Some(p) = super::live::crash_loop(c).or_else(|| super::live::streak_reset(c)) {
            return p;
        }
        let last_known_good = LAST_KNOWN_GOOD.contains(&c.r().status_reason.as_str());
        if last_known_good
            && c.phase() == Some(SandboxPhase::Stopped)
            && !c.o.extension_auth.degraded
        {
            return AgentPlan {
                next: None,
                actions: vec![Action::ledger("agent_start_requested"), Action::Start],
            };
        }
    }
    if !asked {
        return AgentPlan::default();
    }
    let mut next = c.to(S::Pending, "restart_requested");
    next.failure_count = 0;
    next.failure_window_start = None;
    next.next_attempt_at = None;
    next.restart_consumed = true;
    c.plan(next, vec![])
}
