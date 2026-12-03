//! Reading a stopped install's ledger across every stream (SPA-464), as `Install::system` does
//! for the `system` stream.

use std::sync::Arc;

use fort_core::ledger::SealedEntry;
use fort_core::ledger::payload::EntryKind;
use fort_store::repos::{LedgerOutboxRepo, LedgerRepo, RuntimeOpRepo};
use fort_store::sqlite::{Db, SqliteDb, SqliteLedger, SqliteOptions, SqliteStore};
use fort_store::types::EntryQuery;

use super::support::Install;

/// Every entry of `kinds` in every stream (all kinds when empty), oldest first.
pub(crate) async fn entries(install: &Install, kinds: Vec<EntryKind>) -> Vec<SealedEntry> {
    let path = install.path("data/ledger.db");
    let db = SqliteDb::open_read_only(Db::Ledger, &path, &SqliteOptions::default()).await;
    let db = Arc::new(db.unwrap());
    let repo = SqliteLedger::new(db.clone()).unwrap();
    let q = EntryQuery {
        streams: None,
        kinds,
        limit: 1000,
        ..EntryQuery::default()
    };
    let page = repo.query(&q).await.unwrap();
    db.close().await;
    page.entries
}

/// The install's two databases opened read-only, which works while the daemon runs.
async fn read_only(install: &Install) -> (SqliteStore, Arc<SqliteDb>, Arc<SqliteDb>) {
    let o = SqliteOptions::default();
    let (state_path, ledger_path) = (
        install.path("data/state.db"),
        install.path("data/ledger.db"),
    );
    let state = SqliteDb::open_read_only(Db::State, &state_path, &o).await;
    let ledger = SqliteDb::open_read_only(Db::Ledger, &ledger_path, &o).await;
    let (state, ledger) = (Arc::new(state.unwrap()), Arc::new(ledger.unwrap()));
    (
        SqliteStore::new(state.clone(), ledger.clone()).unwrap(),
        state,
        ledger,
    )
}

/// How many `runtime_ops` rows are still `issued`.
pub(crate) async fn open_ops(install: &Install) -> usize {
    let (store, state, ledger) = read_only(install).await;
    let n = RuntimeOpRepo::open_ops(&store).await.unwrap().len();
    state.close().await;
    ledger.close().await;
    n
}

/// How many rows wait in `state.db`'s ledger outbox.
pub(crate) async fn outbox_pending(install: &Install) -> usize {
    let (store, state, ledger) = read_only(install).await;
    let n = LedgerOutboxRepo::pending(&store, 1000).await.unwrap().len();
    state.close().await;
    ledger.close().await;
    n
}
