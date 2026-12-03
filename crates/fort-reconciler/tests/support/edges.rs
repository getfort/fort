//! The edge that opens the system stream, made durable before a test arms a ledger fault.
use super::exec::{ExecWorld, FIVE_S, within};
use fort_core::ledger::payload::EntryBody;

impl ExecWorld {
    /// Attach the control, wait until its first contact edge (`runtime_connected`) is on the
    /// ledger, so a following `fail_next_append` lands on the write under test and not on that
    /// edge. Call it once per control lifetime, before the first `spawn` (which attaches the
    /// same control again), and after `prepare_restart` for a restarted one: it waits for one
    /// more `runtime_connected` record than the ledger held when it was called.
    pub async fn connected_durable(&self) {
        let before = self.connected_records();
        self.w.deps.control.bootstrap(&self.w.deps).unwrap();
        tokio::time::timeout(FIVE_S, self.w.deps.control.ready())
            .await
            .unwrap()
            .unwrap();
        within(FIVE_S, "runtime_connected durable", async || {
            self.connected_records() > before
        })
        .await;
    }

    fn connected_records(&self) -> usize {
        self.ledger
            .records()
            .iter()
            .filter(|r| matches!(r.body(), EntryBody::RuntimeConnected(_)))
            .count()
    }
}
