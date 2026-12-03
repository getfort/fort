//! What `fort ledger verify B --baseline A` must report after `led_e2e_rollback` restored an
//! older `ledger.db` (LED-015, SEC-007; coordinator decision #8 C on #432, SPA-681). fortd may
//! append entries after the restore before B is exported, so B differs from A at seqs A already
//! saw: under design/04's compare order that is a fork, not a shorter chain. Either code says B
//! is not a continuation of A, so either counts, but only as an `error` finding on a stream fortd
//! itself reported behind its recorded head. No other code counts.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::ledger::{Entry, of_kind};

/// The codes that say B is not a continuation of A.
pub const CAUGHT: [&str; 2] = ["baseline_rollback", "baseline_fork"];

/// The streams fortd reported behind their recorded heads (`ledger_rollback_suspected`): the
/// restored streams.
pub fn rolled_streams(all: &[Entry]) -> BTreeSet<String> {
    of_kind(all, "ledger_rollback_suspected")
        .iter()
        .flat_map(|e| e.payload["streams"].as_array().cloned().unwrap_or_default())
        .filter(|s| {
            s["state_db_seq"].as_u64().unwrap_or(0)
                > s["ledger_db_seq"].as_u64().unwrap_or(u64::MAX)
        })
        .filter_map(|s| s["stream_id"].as_str().map(str::to_owned))
        .collect()
}

/// Whether the verify report (`{"report": {"findings": [...]}}`) holds a [`CAUGHT`] code as an
/// `error` on one of `rolled`.
pub fn caught(report: &Value, rolled: &BTreeSet<String>) -> bool {
    let findings = report
        .pointer("/report/findings")
        .or_else(|| report.get("findings"))
        .and_then(Value::as_array);
    findings.into_iter().flatten().any(|f| {
        f["severity"] == "error"
            && f["code"].as_str().is_some_and(|c| CAUGHT.contains(&c))
            && f["streamId"].as_str().is_some_and(|s| rolled.contains(s))
    })
}
