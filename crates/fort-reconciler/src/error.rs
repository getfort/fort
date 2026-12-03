//! Why a reconciler step failed (design/06 §3.5.1).

use fort_core::ledger::LedgerError;
use fort_core::runtime::RuntimeError;
use fort_store::StoreError;
use fort_toolhost::ToolHostError;

/// A reconciler step failed; the step is retried with backoff, never treated as done.
#[derive(thiserror::Error, Debug)]
pub enum ReconcileError {
    /// The runtime refused or failed.
    #[error("runtime: {0}")]
    Runtime(#[from] RuntimeError),
    /// The state store failed.
    #[error("store: {0}")]
    Store(#[from] StoreError),
    /// The tool host failed.
    #[error("tool host: {0}")]
    ToolHost(#[from] ToolHostError),
    /// The ledger could not record the step's intent or result (RTM-011).
    #[error("ledger: {0}")]
    Ledger(#[from] LedgerError),
    /// The deadline passed.
    #[error("deadline exceeded")]
    Deadline,
    /// The step has no implementation yet (build-plan §1.5 rule 4); never treated as success.
    #[error("not implemented: {what}")]
    NotImplemented {
        /// The step, e.g. `Handle::deploy_probe`.
        what: &'static str,
    },
}
