//! The SQLite repository types; each must pass `fort_store::conformance` unchanged. Approvals,
//! grants, step-up challenges, stops and the outbox are in their own modules (M05c), `LedgerRepo`
//! in `ledger` (M06c), tool secrets in `tool_secrets` (M12a1), identity in `principals` and its
//! siblings (M07e), providers in `providers` (M10c), and the agent lifecycle, sandboxes, the op
//! journal and probe rows in theirs (M08f2).

use std::sync::Arc;

use super::pool::{Db, SqliteDb};
use crate::error::StoreError;

/// The `state.db` repositories. `ledger` is read only by `MetaRepo::schema_versions`, and is
/// absent in a [`state_only`](Self::state_only) store.
#[derive(Clone, Debug)]
pub struct SqliteStore {
    pub(super) state: Arc<SqliteDb>,
    pub(super) ledger: Option<Arc<SqliteDb>>,
}

impl SqliteStore {
    /// The repositories over open, migrated databases; swapped databases are
    /// `Constraint("database_kind")`.
    pub fn new(state: Arc<SqliteDb>, ledger: Arc<SqliteDb>) -> Result<Self, StoreError> {
        if state.db() != Db::State || ledger.db() != Db::Ledger {
            return Err(StoreError::Constraint("database_kind"));
        }
        Ok(Self {
            state,
            ledger: Some(ledger),
        })
    }

    /// The repositories over `state.db` alone, for `fort doctor` when `ledger.db` cannot be
    /// opened. A diagnosis never changes what it inspects, so `state` must have been opened with
    /// [`SqliteDb::open_read_only`] (anything else is `Constraint("not_read_only")`; a
    /// `ledger.db` handle is `Constraint("database_kind")`): the store opens nothing, creates
    /// nothing, migrates nothing and every write through it fails. `MetaRepo::schema_versions`
    /// needs `ledger.db` and returns `StoreError::Io`.
    pub fn state_only(state: Arc<SqliteDb>) -> Result<Self, StoreError> {
        if state.db() != Db::State {
            return Err(StoreError::Constraint("database_kind"));
        }
        if !state.is_read_only() {
            return Err(StoreError::Constraint("not_read_only"));
        }
        Ok(Self {
            state,
            ledger: None,
        })
    }
}

/// The `ledger.db` repository.
#[derive(Clone, Debug)]
pub struct SqliteLedger {
    pub(super) db: Arc<SqliteDb>,
}

impl SqliteLedger {
    /// The repository over an open, migrated `ledger.db`; `state.db` is
    /// `Constraint("database_kind")`.
    pub fn new(db: Arc<SqliteDb>) -> Result<Self, StoreError> {
        if db.db() != Db::Ledger {
            return Err(StoreError::Constraint("database_kind"));
        }
        Ok(Self { db })
    }
}
