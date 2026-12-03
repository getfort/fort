//! Row 17d (SPA-640): a live sandbox in `Error` because its supervisor exited, as after a
//! forward clock step expired its sandbox token, is restarted in place (design/06 §3.5).

use fort_core::runtime::SandboxPhase;

use super::agent::Ctx;
use super::live::{RESTART_AFTER_GATEWAY, exited_with_error, lost};
use super::{Action, AgentPlan, failure};

/// The Docker driver's reason once the sandbox's supervisor has exited (OpenShell v0.1.5 and
/// v0.1.9). No other reason triggers row 17d.
const SUPERVISOR_EXITED: &str = "ControlSupervisorExited";
/// `sandbox_restart_after_gateway`'s cause for this row.
const SUPERVISOR_EXIT: &str = "supervisor_exited";

/// Row 17d, if it applies: phase `Error` with reason `ControlSupervisorExited`, and not a
/// non-zero workload exit under `restart: never` (row 17c).
pub(super) fn row_17d(c: &Ctx<'_>) -> Option<AgentPlan> {
    let exited = c.phase() == Some(SandboxPhase::Error)
        && c.o
            .runtime
            .as_ref()
            .is_some_and(|s| s.conditions.iter().any(|x| x.reason == SUPERVISOR_EXITED));
    (exited && !exited_with_error(c)).then(|| restart(c))
}

/// Row 17d (SPA-640): the supervisor exited, for instance because a forward clock step expired
/// its sandbox token. `StartSandbox` mints a fresh one, so Stop then Start, same sandbox and
/// generation, instead of row 18's delete and recreate. It counts as a sandbox failure (§3.7),
/// so a supervisor that keeps exiting still ends in `crashed`. Its start would fail while the
/// gateway's extension credential is expired, so it waits as row 17b does: while degraded, and
/// after an unconfirmed (quiet) exit until it has been held for an hour; one attempt, then
/// row 18.
fn restart(c: &Ctx<'_>) -> AgentPlan {
    if supervisor_held(c) {
        return AgentPlan::default();
    }
    let f = failure::record(c.r(), c.now, c.cfg);
    if f.crashed {
        return lost(c);
    }
    let actions = vec![
        Action::ledger_with(
            "sandbox_restart_after_gateway",
            &[("cause", SUPERVISOR_EXIT.to_owned())],
        ),
        Action::Stop,
        Action::Start,
    ];
    let mut next = c.restarting(RESTART_AFTER_GATEWAY);
    next.failure_count = f.count;
    next.failure_window_start = f.window_start;
    c.plan(next, actions)
}

/// Row 17d waits: degraded now, or the outage ended unconfirmed and this sandbox has not been
/// held for an hour yet (from the exit when it was never seen held).
fn supervisor_held(c: &Ctx<'_>) -> bool {
    let auth = &c.o.extension_auth;
    if auth.degraded {
        return true;
    }
    let Some(exit) = auth.exit.filter(|e| !e.confirmed) else {
        return false;
    };
    let from = auth.held_since.unwrap_or(exit.at);
    c.now
        .duration_since(from)
        .is_none_or(|d| d < c.cfg.quiet_exit_after)
}
