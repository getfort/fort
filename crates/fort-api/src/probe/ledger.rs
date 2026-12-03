//! The run's evidence (design/16 §3.2 step 8, TRU-004): one `probe_run` entry on `system`, then
//! a forced signed checkpoint that covers it.

use std::time::Duration;

use fort_core::TimestampMs;
use fort_core::ledger::{Actor, DurableSink, LedgerRecord, StreamRef};
use fort_core::ledger_payload::{EntryBody, ProbeRun};

/// What the response carries: the entry's sequence number and the checkpoint's head, each `0`
/// when it could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Recorded {
    pub ledger_seq: u64,
    pub checkpoint_seq: u64,
}

impl Recorded {
    /// Both the entry and the checkpoint covering it were written (TRU-004).
    pub(crate) const fn complete(self) -> bool {
        self.ledger_seq != 0 && self.checkpoint_seq != 0
    }
}

/// Where writing stopped: the entry itself, or the checkpoint after entry `seq`.
enum Stopped {
    Entry,
    Checkpoint(u64),
}

async fn write(
    sink: &dyn DurableSink,
    rec: LedgerRecord,
    timeout: Duration,
) -> Result<Recorded, Stopped> {
    let entry = sink
        .record_durable(rec, timeout)
        .await
        .map_err(|_| Stopped::Entry)?;
    let ledger_seq = entry.seq.get();
    let cp = sink
        .force_checkpoint(&StreamRef::System.id(), timeout)
        .await
        .map_err(|_| Stopped::Checkpoint(ledger_seq))?;
    Ok(Recorded {
        ledger_seq,
        checkpoint_seq: cp.head_seq.get(),
    })
}

/// Records `run` durably, then forces a checkpoint of `system`. A failure of either is never an
/// error of the run: the finished report still goes back to the caller, with `0` for what was
/// not written, and the run is then never a pass (TRU-004 not met; the caller's rule).
pub(crate) async fn record(
    sink: &dyn DurableSink,
    now: TimestampMs,
    by: Actor,
    run: ProbeRun,
    timeout: Duration,
) -> Recorded {
    let written = match LedgerRecord::new(
        StreamRef::System,
        now,
        by,
        None,
        EntryBody::ProbeRun(run),
        None,
    ) {
        Ok(rec) => write(sink, rec, timeout).await,
        Err(_) => Err(Stopped::Entry),
    };
    written.unwrap_or_else(|stopped| {
        let ledger_seq = match stopped {
            Stopped::Entry => 0,
            Stopped::Checkpoint(seq) => seq,
        };
        tracing::warn!(
            ledger_seq,
            "doctor --probe: the run is not fully recorded (ledger unavailable); never a pass"
        );
        Recorded {
            ledger_seq,
            checkpoint_seq: 0,
        }
    })
}

#[cfg(test)]
#[path = "ledger_tests.rs"]
mod tests;
