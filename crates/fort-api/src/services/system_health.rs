//! `GetStats.ledger_writer` (FU-SPA-461; design/04 §2.7, design/06 §2.4): the ledger writer's
//! health reading as the API reports it. A reading that could not be taken leaves the message
//! absent, never `OK`, and the enum's zero value is never sent.

use fort_core::TimestampMs;
use fort_core::ledger::{WriterHealth, WriterState};
use fort_proto::v1::{LedgerWriterHealth, LedgerWriterState};

/// The API's value for the writer's state; never `UNSPECIFIED`.
fn state(s: WriterState) -> LedgerWriterState {
    match s {
        WriterState::Down => LedgerWriterState::Down,
        WriterState::DiskCritical => LedgerWriterState::DiskCritical,
        WriterState::Degraded => LedgerWriterState::Degraded,
        WriterState::DiskLow => LedgerWriterState::DiskLow,
        WriterState::Ok => LedgerWriterState::Ok,
    }
}

/// How long ago `at` was, ms; zero when the clock stepped back past it, never a wrapped value.
fn age_ms(now: TimestampMs, at: TimestampMs) -> u64 {
    let ms = now.as_millis().saturating_sub(at.as_millis()).max(0);
    u64::try_from(ms).unwrap_or(0)
}

/// `ledger_writer` from a reading taken at `now`; an unreadable writer (`None`) stays absent.
pub(crate) fn writer(health: Option<WriterHealth>, now: TimestampMs) -> Option<LedgerWriterHealth> {
    let h = health?;
    Some(LedgerWriterHealth {
        state: state(h.state).into(),
        decision_queue_depth: h.decision_queue_depth,
        decision_queue_capacity: h.decision_queue_capacity,
        oldest_uncovered_age_ms: h.oldest_uncovered.map(|at| age_ms(now, at)),
    })
}
