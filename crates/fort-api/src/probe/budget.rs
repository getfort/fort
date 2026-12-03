//! The run's time budget (design/16 §3.3, Fable's final review on #209): everything after the
//! attempts is bounded, so a run answers with its report before the `RunProbe` deadline.

use std::time::Duration;

use tokio::time::Instant;

/// How long a decision still being made may take once the agents are done.
pub(super) const DECISION_WAIT: Duration = Duration::from_millis(500);
/// How long the run waits for its cleanup; past it the run is unclean and the cleanup carries on.
pub(super) const CLEANUP_TIMEOUT: Duration = Duration::from_secs(20);
/// How long the deploy may wait for the probe tool server to be Healthy before the sandboxes'
/// `ready_timeout_secs` starts (the reconciler's cap, design/16 §3.2 step 3).
pub(super) const TOOL_HEALTHY_WAIT: Duration = Duration::from_mins(1);
/// Room for the coverage reads and scheduling after the attempts.
pub(super) const TAIL_SLACK: Duration = Duration::from_secs(1);

/// When the attempts end: `run_timeout` less everything after them, each bounded (the decision,
/// the cleanup's budget, the ledger entry and its checkpoint), so the run answers before the
/// RPC deadline (`run_timeout`).
pub(super) fn attempts_deadline(
    started: Instant,
    run_timeout: Duration,
    cleanup: Duration,
    durable: Duration,
) -> Instant {
    let tail = DECISION_WAIT + cleanup + durable * 2 + TAIL_SLACK;
    started + run_timeout.saturating_sub(tail)
}

/// The deploy's whole wait: the tool server's (≤ [`TOOL_HEALTHY_WAIT`]), then the sandboxes'
/// `ready_timeout_secs`, so a slow tool start does not eat into the sandboxes' budget. The
/// caller still caps it at the attempts' end.
pub(super) fn ready_wait(ready_timeout_secs: u32) -> Duration {
    TOOL_HEALTHY_WAIT + Duration::from_secs(u64::from(ready_timeout_secs))
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;
