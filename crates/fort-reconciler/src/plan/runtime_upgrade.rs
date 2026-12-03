//! No sandbox keeps running on another OpenShell than the pinned one (M26a; design/11 §3.15.2,
//! mixed supervisor and gateway versions are not qualified). A sandbox whose `fort.io/openshell`
//! label is missing or differs (`ObservedAgent::runtime_stale`) is never started again: it is
//! stopped, and recreated under a new generation when the agent should run. The restrictive rows
//! (removal, ungoverned, the stop switch, `deleting`) run before this one, unchanged.

use fort_core::runtime::SandboxPhase;
use fort_store::types::AgentStatus as S;

use super::agent::Ctx;
use super::{Action, AgentPlan};

/// Before the governed-and-readiness check: a confirmed old sandbox is stopped whatever an
/// unrelated read said, with the agent's status unchanged. `None` when there is nothing to stop.
pub(super) fn restrictive_stop(c: &Ctx<'_>) -> Option<AgentPlan> {
    if !c.o.runtime_stale || c.o.sandbox.is_none() {
        return None;
    }
    Some(stop_only(c))
}

/// The upgrade's plan once governance and readiness are known (design/06 §3.5 row 13's
/// recreate for every status that may run again; operator gating kept for the others).
pub(super) fn plan(c: &Ctx<'_>) -> AgentPlan {
    let asked = c.d.restart.is_some();
    match c.r().status {
        // Only a `RestartAgent` brings these back; until then their old sandbox stays stopped,
        // and `lifecycle::gated`'s last-known-good start never sees it.
        S::Crashed | S::Failed | S::Completed if !asked => stop_only(c),
        _ => recreate(c, asked),
    }
}

/// `agent_stop_requested` and a Stop while the sandbox is up; nothing for one already stopped
/// or failed (not sent one every pass), and no status change.
fn stop_only(c: &Ctx<'_>) -> AgentPlan {
    let actions = if c.up() && c.phase() != Some(SandboxPhase::Error) {
        vec![Action::ledger("agent_stop_requested"), Action::Stop]
    } else {
        Vec::new()
    };
    AgentPlan {
        next: None,
        actions,
    }
}

/// Row 13's recreate: `redeploy_requested` (cause `runtime_upgraded`), Stop if up, Delete; the
/// `deleting` row then creates the next generation. A persisted `RestartAgent` is consumed here,
/// with the failure count reset as `lifecycle::gated` does: an in-place restart never runs on an
/// old sandbox.
fn recreate(c: &Ctx<'_>, asked: bool) -> AgentPlan {
    let mut actions = vec![Action::ledger("redeploy_requested")];
    if c.up() {
        actions.push(Action::Stop);
    }
    actions.push(Action::Delete);
    let mut next = c.to(S::Deleting, "redeploy");
    next.next_attempt_at = None; // not a failure: no backoff
    if asked {
        next.restart_consumed = true;
        next.failure_count = 0;
        next.failure_window_start = None;
    }
    c.plan(next, actions)
}
