//! The ledger writer's health, for `GetStats` (design/04 §2.7, §3.2, §4): a plain reading the
//! writer publishes and the API reports. Observation only: nothing here decides or enforces.

use crate::time::TimestampMs;

/// The ledger writer's state, worst first when several hold (design/04 §3.2, §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriterState {
    /// Closed, or its task ended or panicked: every record is refused (LED-005).
    Down,
    /// Free disk below `ledger.critical_free_bytes`, or the store said full: decisions refused
    /// (LED-019).
    DiskCritical,
    /// The last commit attempt failed and is being retried, or the task made no progress for
    /// 15 s.
    Degraded,
    /// Free disk below `ledger.min_free_bytes`: OCSF ingest refused, decisions recorded
    /// (LED-019).
    DiskLow,
    /// None of the above.
    Ok,
}

/// One reading of the writer's health.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterHealth {
    /// The worst state that holds.
    pub state: WriterState,
    /// Decision-queue slots in use, reserved ones included.
    pub decision_queue_depth: u32,
    /// `ledger.decision_queue_capacity`.
    pub decision_queue_capacity: u32,
    /// When the oldest entry not covered by a checkpoint committed; `None` when every stream is
    /// covered.
    pub oldest_uncovered: Option<TimestampMs>,
}

/// Reports the writer's health (`GetStats`); fortd passes its `LedgerWriter`.
pub trait WriterHealthSource: Send + Sync {
    /// `None` when the health cannot be read: the caller reports it as unknown, never as `Ok`.
    fn writer_health(&self) -> Option<WriterHealth>;
}
