//! Free-disk levels (LED-019, R35): below `critical_free_bytes` decisions are refused, below
//! `min_free_bytes` ingest is. Shared between the handle (which reads it on every call) and the
//! task (which measures it).

use std::sync::atomic::{AtomicU8, Ordering};

use fort_config::ledger::LedgerConfig;

const OK: u8 = 0;
const LOW: u8 = 1;
const CRITICAL: u8 = 2;

/// The current level. Starts critical: nothing is accepted before the first measurement.
#[derive(Debug)]
pub(crate) struct Disk(AtomicU8);

impl Default for Disk {
    fn default() -> Self {
        Self(AtomicU8::new(CRITICAL))
    }
}

impl Disk {
    /// Sets the level from a `free_bytes` reading; `None` (the reading failed) is critical: the
    /// check is on the decision path, so it fails closed (ENF-011).
    pub(crate) fn measure(&self, free: Option<u64>, cfg: &LedgerConfig) {
        let level = match free {
            Some(b) if b >= cfg.min_free_bytes => OK,
            Some(b) if b >= cfg.critical_free_bytes => LOW,
            Some(_) | None => CRITICAL,
        };
        self.0.store(level, Ordering::SeqCst);
    }

    /// The store reported a full disk (`SQLITE_FULL`): critical until the next measurement.
    pub(crate) fn full(&self) {
        self.0.store(CRITICAL, Ordering::SeqCst);
    }

    /// Decisions must be refused.
    pub(crate) fn critical(&self) -> bool {
        self.0.load(Ordering::SeqCst) == CRITICAL
    }

    /// Ingest must be refused.
    pub(crate) fn low(&self) -> bool {
        self.0.load(Ordering::SeqCst) != OK
    }
}
