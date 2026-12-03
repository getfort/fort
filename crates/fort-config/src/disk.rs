//! `[disk]`, owned by design/11 §5.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;

/// `[disk]`: free-space warnings (the gate's disk rule is LED-019, `ledger.critical_free_bytes`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DiskConfig {
    /// Warn below this many free bytes; > `ledger.min_free_bytes`.
    pub warn_free_bytes: u64,
    /// Check cadence, 1..=300 s.
    pub check_interval_secs: u32,
}

impl Default for DiskConfig {
    fn default() -> Self {
        Self {
            warn_free_bytes: 5 << 30,
            check_interval_secs: 10,
        }
    }
}

impl DiskConfig {
    pub(crate) fn validate(&self, c: &mut Checker, ledger_min_free: u64) {
        c.require(
            self.warn_free_bytes > ledger_min_free,
            "disk.warn_free_bytes",
            "must be greater than ledger.min_free_bytes",
        );
        c.range("disk.check_interval_secs", self.check_interval_secs, 1, 300);
    }
}
