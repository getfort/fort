//! Sandbox-level failures (design/06 §3.7): count them in the recreate window; past
//! `recreate_limit` the agent is `crashed`, otherwise it retries after the backoff. And the age
//! of a failure or a deadline when the clock may have stepped back.

use std::time::Duration;

use fort_core::TimestampMs;
use fort_store::types::AgentRecord;

use super::PlanConfig;

/// One more failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub count: u32,
    pub window_start: Option<TimestampMs>,
    pub retry_at: Option<TimestampMs>,
    pub crashed: bool,
}

/// How far a start may sit ahead of `now` and still read as no time passed: an NTP step
/// (design/06 §3.2's `clock_skew_tolerance` default, a fixed value here).
const CLOCK_STEP: Duration = Duration::from_mins(1);

/// The time since `since`. A `since` up to [`CLOCK_STEP`] ahead of `now` is no time passed;
/// further ahead, `None`: the clock stepped back, and the age is unknown.
pub(super) fn age(now: TimestampMs, since: TimestampMs) -> Option<Duration> {
    match now.duration_since(since) {
        Some(d) => Some(d),
        None => since
            .duration_since(now)
            .filter(|ahead| *ahead <= CLOCK_STEP)
            .map(|_| Duration::ZERO),
    }
}

/// `limit` has passed since `since`. After a large step back it has: a create or restart gives
/// up once (one retry) rather than wait out the step.
pub(super) fn past(now: TimestampMs, since: TimestampMs, limit: Duration) -> bool {
    age(now, since).is_none_or(|d| d > limit)
}

/// One more failure. A window that starts ahead of `now` counts it (the crash cap trips sooner,
/// never later) and restarts from `now`, so it never reaches past one `recreate_window`.
pub(crate) fn record(r: &AgentRecord, now: TimestampMs, cfg: &PlanConfig) -> Failure {
    let in_window = r
        .failure_window_start
        .is_some_and(|start| age(now, start).is_none_or(|d| d < cfg.recreate_window));
    let (count, window_start) = if in_window {
        (
            r.failure_count.saturating_add(1),
            r.failure_window_start.map(|start| start.min(now)),
        )
    } else {
        (1, Some(now))
    };
    let crashed = count > cfg.recreate_limit;
    let retry_at =
        (!crashed).then(|| now.saturating_add(cfg.backoff.delay(count, cfg.jitter_unit)));
    Failure {
        count,
        window_start,
        retry_at,
        crashed,
    }
}
