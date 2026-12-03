//! Expiry and clock-regression detection (design/03 §3.10, §3.16; APR-005, APR-018).

use std::collections::VecDeque;
use std::sync::PoisonError;
use std::time::Duration;

use fort_core::approval::RefusalReason;
use fort_core::ledger::payload::ClockAnomaly;
use fort_core::{MonotonicInstant, OrgId, TimestampMs};
use fort_store::types::ApprovalFilter;

use crate::book::{ApprovalBook, BookError, SweepReport};
use crate::outbox::{clock_anomaly, clock_record};

/// A wall-clock jump beyond this, against the monotonic clock, is an anomaly (APR-018).
const MAX_DRIFT_MS: i64 = 5_000;
/// How long the sweeper waits for the ledger to accept a `clock_anomaly`.
const LEDGER_TIMEOUT: Duration = Duration::from_secs(5);

/// The sweeper's memory between ticks.
#[derive(Debug, Default)]
pub(crate) struct ClockMark {
    /// The wall and monotonic times the drift is measured from: set at the first tick and
    /// after each anomaly, so a regression slewed in below 5 s per tick still adds up.
    anchor: Option<(TimestampMs, MonotonicInstant)>,
    /// The last tick's wall and monotonic times, so a jump is seen even when an earlier,
    /// tolerated drift the other way hides it from the anchor.
    last: Option<(TimestampMs, MonotonicInstant)>,
    /// A regression whose refusal is not handed to its task yet: kept across ticks, so a sweep
    /// cancelled while it waits for the barriers leaves it for the next tick (the anchor has
    /// already moved past it).
    regression: Option<i64>,
    /// `clock_anomaly` entries the ledger has not accepted yet, retried every tick. The front
    /// one leaves only once the ledger accepted it, so a sweep cancelled mid-write loses none.
    unrecorded: VecDeque<(ClockAnomaly, TimestampMs)>,
    /// A sweep is writing the front entry: another sweep leaves it alone.
    writing: bool,
}

/// Clears [`ClockMark::writing`] however the write ends, cancellation included.
struct Writing<'a>(&'a std::sync::Mutex<ClockMark>);

impl Drop for Writing<'_> {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .writing = false;
    }
}

impl ApprovalBook {
    /// One sweeper tick at wall time `now` (design/03 §3.10): checks the clock, then expires
    /// what is due. A wall clock more than 5 s behind its anchor (the monotonic clock's
    /// account of it) refuses every pending approval and revokes every active grant (all
    /// created before the regression), out of memory first, and records `clock_anomaly`
    /// (APR-018); so does a first tick that finds approvals opened more than 5 s in its future
    /// (the clock went back while fortd was down). A forward jump is only recorded (items
    /// expire early, which fails closed by nature). Correctness never depends on the tick:
    /// lookups and decisions compare `expires_at` with `now` themselves.
    pub async fn sweep(&self, now: TimestampMs) -> Result<SweepReport, BookError> {
        if !self.is_ready() {
            return Err(BookError::Internal);
        }
        if let Some(drift) = self.drift(now) {
            let mut mark = self.mark();
            if drift < -MAX_DRIFT_MS {
                mark.regression = Some(mark.regression.map_or(drift, |d| d.min(drift)));
            } else {
                tracing::warn!(drift_ms = drift, "wall clock jumped forward");
                mark.unrecorded
                    .push_back((clock_anomaly(drift, 0, 0)?, now));
            }
        }
        let regression = self.mark().regression;
        if let Some(drift) = regression {
            self.refuse_all(drift, now).await?;
        }
        self.record_anomalies().await;
        self.expire_due(now).await
    }

    fn mark(&self) -> std::sync::MutexGuard<'_, ClockMark> {
        self.clock_mark
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The wall clock's drift when it exceeds 5 s either way, in ms, measured as
    /// `wall_now − (wall_then + (mono_now − mono_then))` from the anchor and from the last
    /// tick. The first tick anchors, and reports a regression when a pending approval or a
    /// grant is newer than `now`.
    fn drift(&self, now: TimestampMs) -> Option<i64> {
        let mono = self.deps.clock.monotonic();
        let mut mark = self.mark();
        let last = mark.last.replace((now, mono));
        let Some(anchor) = mark.anchor else {
            mark.anchor = Some((now, mono));
            drop(mark);
            return self.downtime_drift(now);
        };
        // Against the anchor (a slow slew adds up) and against the last tick (a jump is not
        // hidden by an earlier tolerated drift the other way); the larger one that is over 5 s.
        let since = |(wall0, mono0): (TimestampMs, MonotonicInstant)| {
            let elapsed = mono.saturating_duration_since(mono0).as_millis();
            let elapsed = i64::try_from(elapsed).unwrap_or(i64::MAX);
            now.as_millis()
                .saturating_sub(wall0.as_millis().saturating_add(elapsed))
        };
        let over = |d: &i64| d.unsigned_abs() > MAX_DRIFT_MS.unsigned_abs();
        let drift = [Some(anchor), last]
            .into_iter()
            .flatten()
            .map(since)
            .filter(over)
            .max_by_key(|d| d.unsigned_abs());
        if drift.is_some() {
            mark.anchor = Some((now, mono));
        }
        drift
    }

    /// At the first tick: `now` minus the latest opening time of a pending approval or creation
    /// time of a grant (as stored, so a lifetime changed in the config since does not count),
    /// when that is more than 5 s in the future.
    fn downtime_drift(&self, now: TimestampMs) -> Option<i64> {
        let opened = self
            .pending
            .snapshot(&all_approvals())
            .iter()
            .map(|a| a.requested_at)
            .collect::<Vec<_>>();
        let granted = self
            .grants
            .snapshot()
            .into_iter()
            .map(|(_, g)| g.created_at);
        let latest = opened.into_iter().chain(granted).max()?;
        let drift = now.as_millis().saturating_sub(latest.as_millis());
        (drift < -MAX_DRIFT_MS).then_some(drift)
    }

    /// Clock regression `drift`: everything pending and granted leaves memory under every
    /// agent's barrier, then the store refuses and revokes it `clock_regression` (retried in the
    /// background until it succeeds). The regression is cleared and its `clock_anomaly` queued
    /// with no await between them and the refusal's own task, so a cancelled sweep either did
    /// none of it or all of it.
    async fn refuse_all(&self, drift: i64, now: TimestampMs) -> Result<(), BookError> {
        let barriers = self.agent_barriers(self.known_agents()).await;
        let approvals = self.pending.snapshot(&all_approvals());
        for a in &approvals {
            self.pending.refuse(a.id);
        }
        let grants: Vec<_> = self
            .grants
            .snapshot()
            .into_iter()
            .map(|(_, g)| g.id)
            .collect();
        self.grants.remove(&grants);
        let (refused, revoked) = (approvals.len(), grants.len());
        tracing::warn!(drift_ms = drift, refused, revoked, "wall clock jumped back");
        let anomaly = clock_anomaly(drift, refused, revoked);
        {
            let mut mark = self.mark();
            mark.regression = None;
            if let Ok(anomaly) = &anomaly {
                mark.unrecorded.push_back((anomaly.clone(), now));
            }
        }
        let reason = RefusalReason::ClockRegression;
        self.refusal(&approvals, grants, reason, now).write().await;
        drop(barriers);
        anomaly.map(drop)
    }

    /// Hands the pending `clock_anomaly` entries to the ledger, oldest first; what it refuses,
    /// or a cancelled sweep did not finish writing, stays queued for the next tick.
    async fn record_anomalies(&self) {
        loop {
            let (anomaly, at) = {
                let mut mark = self.mark();
                let Some(front) = mark.unrecorded.front().cloned().filter(|_| !mark.writing) else {
                    return;
                };
                mark.writing = true;
                front
            };
            let _writing = Writing(&self.clock_mark);
            let Ok(rec) = clock_record(anomaly, at) else {
                unfit();
                self.mark().unrecorded.pop_front();
                continue;
            };
            let ledger = &self.deps.ledger;
            if ledger.record_durable(rec, LEDGER_TIMEOUT).await.is_err() {
                not_yet();
                return;
            }
            self.mark().unrecorded.pop_front();
        }
    }
}

fn unfit() {
    tracing::error!("clock_anomaly does not fit the ledger's rules; dropped");
}

fn not_yet() {
    tracing::warn!("clock_anomaly not recorded yet; retrying next tick");
}

fn all_approvals() -> ApprovalFilter {
    ApprovalFilter {
        org: OrgId::default(),
        project: None,
        agent: None,
        state: None,
    }
}

#[cfg(test)]
#[path = "sweeper_tests.rs"]
mod tests;
