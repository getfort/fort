//! D15's first part (SEC-007, SPA-466): the rollback flag fortd keeps in `state.db`. While it is
//! set, or cannot be read, D15 fails whatever the ledger verifies to. The flag outlives the
//! `ledger_rollback_suspected` entry, which retention may purge.

use fort_core::ledger::ts;

use super::ids::D15;
use super::store::FIX_STORE;
use super::{Check, Run};

const FIX: &str =
    "see the ledger_rollback_suspected entry; do not trust this ledger until resolved";

/// D15's failure while a ledger rollback is suspected or the flag cannot be read; `None` when
/// the flag is clear.
pub(super) fn rollback(r: &Run<'_>) -> Option<Check> {
    let unreadable = |e: String| {
        let detail = format!("the ledger rollback flag cannot be read: {e}");
        Some(D15.fail(detail, FIX_STORE))
    };
    let store = match r.store() {
        Ok(s) => s,
        Err(e) => return unreadable(e),
    };
    match r.block_on(store.heads.rollback_suspected()) {
        Ok(None) => None,
        Ok(Some(t)) => {
            let since = ts::format(t).unwrap_or_else(|_| t.as_millis().to_string());
            Some(D15.fail(format!("ledger rollback suspected since {since}"), FIX))
        }
        Err(e) => unreadable(e.to_string()),
    }
}
