//! The writer's health for `GetStats` (design/04 §2.7, §3.2, §4): flags the task publishes and
//! the handle reads without a lock. Observation only: nothing here admits or refuses a record.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use fort_core::ledger::{LedgerError, WriterHealth, WriterHealthSource, WriterState};
use fort_store::repos::LedgerRepo;
use fort_store::types::TimestampMs;
use tokio::sync::watch;

use super::supervisor::Phase;
use super::{LedgerWriter, Shared};
use crate::checkpoint::Checkpointer;

/// No progress for longer than this reads as degraded: the watchdog's bound for the writer
/// (`PROGRESS`, design/06 §3.2).
pub(super) const STALLED: Duration = Duration::from_secs(15);

/// `Health::oldest` when every stream is covered.
const COVERED: i64 = i64::MIN;

/// What the task publishes for the handle.
#[derive(Debug)]
pub(super) struct Health {
    /// The last commit attempt failed and is being retried.
    failing: AtomicBool,
    /// When the oldest uncovered entry committed, ms; [`COVERED`] when there is none.
    oldest: AtomicI64,
}

impl Default for Health {
    fn default() -> Self {
        Self {
            failing: AtomicBool::new(false),
            oldest: AtomicI64::new(COVERED),
        }
    }
}

impl Health {
    /// The last commit attempt failed (`true`) or succeeded (`false`).
    pub(super) fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    /// The checkpointer's oldest uncovered time, as it stands now.
    pub(super) fn set_oldest(&self, at: Option<TimestampMs>) {
        let ms = at.map_or(COVERED, TimestampMs::as_millis);
        self.oldest.store(ms, Ordering::SeqCst);
    }

    fn oldest(&self) -> Option<TimestampMs> {
        let ms = self.oldest.load(Ordering::SeqCst);
        (ms != COVERED).then_some(TimestampMs::from_millis(ms))
    }
}

/// The task has ended: it said so, or its sender was dropped without a word (it panicked).
fn ended(done: &watch::Receiver<bool>) -> bool {
    *done.borrow() || done.has_changed().is_err()
}

/// The worst state that holds (design/04 §3.2, §4).
fn state(s: &Shared) -> WriterState {
    if s.closed.load(Ordering::SeqCst) || s.phase.get() == Phase::Down || ended(&s.done) {
        WriterState::Down
    } else if s.phase.get() == Phase::Restarting {
        // Restarting after the one allowed restart: refusing calls, not down yet.
        WriterState::Degraded
    } else if s.disk.critical() {
        WriterState::DiskCritical
    } else if s.health.failing.load(Ordering::SeqCst) || s.beat.age() > STALLED {
        WriterState::Degraded
    } else if s.disk.low() {
        WriterState::DiskLow
    } else {
        WriterState::Ok
    }
}

impl WriterHealthSource for LedgerWriter {
    /// Always a reading: a closed or dead writer is `Down`, never unknown.
    fn writer_health(&self) -> Option<WriterHealth> {
        let s = &self.shared;
        let capacity = s.decisions.max_capacity();
        let depth = capacity.saturating_sub(s.decisions.capacity());
        let n = |v: usize| u32::try_from(v).unwrap_or(u32::MAX);
        Some(WriterHealth {
            state: state(s),
            decision_queue_depth: n(depth),
            decision_queue_capacity: n(capacity),
            oldest_uncovered: s.health.oldest(),
        })
    }
}

/// At start, each stream left uncovered (an unclean stop) takes the time of its first
/// uncovered entry, or `now` when the read finds none. A store error fails start.
pub(super) async fn first_uncovered_ts(
    ledger: &dyn LedgerRepo,
    cps: &mut Checkpointer,
    now: TimestampMs,
) -> Result<(), LedgerError> {
    for (stream, from) in cps.uncovered_from() {
        let first = ledger
            .range(&stream, from, from)
            .await
            .map_err(|_| LedgerError::Storage)?;
        cps.set_oldest(&stream, first.first().map_or(now, |e| e.core.ts));
    }
    Ok(())
}
