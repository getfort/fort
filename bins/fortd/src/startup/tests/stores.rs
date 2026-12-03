//! M08i1's store start-up (OPS-004, OPS-009, OPS-018, design/15 §3.1 and §4), now through the
//! whole start-up: the stores open at step 4, after the lock and the key check. The old- and
//! newer-schema databases are the fixtures `tests/fixtures/make.sh` builds, since fortd's tests
//! hold no SQL (ARC-009).

use std::path::Path;
use std::sync::Arc;

use fort_core::ledger::payload::{EntryBody, EntryKind};
use fort_store::repos::{LedgerOutboxRepo, MetaRepo};
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore, shipped_version};
use fort_store::types::MetaKey;

use super::support::Install;
use crate::startup::EX_CONFIG;

fn fixture(name: &str, to: &Path) {
    let from = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::copy(from, to).unwrap();
}

async fn open(path: &Path, db: Db) -> Arc<SqliteDb> {
    let o = SqliteDb::open_read_only(db, path, &SqliteOptions::default()).await;
    Arc::new(o.unwrap())
}

async fn version(path: &Path, db: Db) -> i64 {
    let opened = open(path, db).await;
    let v = opened.applied_version().await.unwrap();
    opened.close().await;
    v
}

/// The kinds waiting in `state.db`'s ledger outbox.
async fn outbox(data: &Path) -> Vec<EntryKind> {
    let state = open(&data.join("state.db"), Db::State).await;
    let ledger = open(&data.join("ledger.db"), Db::Ledger).await;
    let store = SqliteStore::new(state.clone(), ledger.clone()).unwrap();
    let pending = store.pending(100).await.unwrap();
    state.close().await;
    ledger.close().await;
    pending.iter().map(|i| i.draft.kind()).collect()
}

fn backups(data: &Path, prefix: &str) -> Vec<String> {
    let Ok(read) = std::fs::read_dir(data.join("backups")) else {
        return Vec::new();
    };
    let mut v: Vec<String> = read
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| {
            n.starts_with(prefix)
                && Path::new(n)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("db"))
        })
        .collect();
    v.sort();
    v
}

fn migrated(system: &[EntryBody]) -> usize {
    system
        .iter()
        .filter(|e| matches!(e, EntryBody::SchemaMigrated(_)))
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_startup_first_start() {
    let install = Install::new().await;
    let data = install.path("data");
    install.cycle().await;
    assert!(!data.join("backups").exists());
    assert_eq!(
        version(&data.join("state.db"), Db::State).await,
        shipped_version(Db::State)
    );
    assert_eq!(
        version(&data.join("ledger.db"), Db::Ledger).await,
        shipped_version(Db::Ledger)
    );
    let state = open(&data.join("state.db"), Db::State).await;
    let ledger = open(&data.join("ledger.db"), Db::Ledger).await;
    let store = SqliteStore::new(state.clone(), ledger.clone()).unwrap();
    let id = store.get(MetaKey::InstallId).await.unwrap();
    assert!(id.is_some_and(|id| id.len() == 26));
    state.close().await;
    ledger.close().await;
    assert_eq!(outbox(&data).await, Vec::new());
    assert_eq!(migrated(&install.system().await), 0);
}

// contract: OPS-004
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_004_backup_then_migrate_fortd() {
    let install = Install::new().await;
    let data = install.path("data");
    fixture("state-v4.db", &data.join("state.db"));
    install.cycle().await;
    let made = backups(&data, "state-4-");
    assert_eq!(made.len(), 1, "{made:?}");
    assert_eq!(
        version(&data.join("backups").join(&made[0]), Db::State).await,
        4
    );
    assert_eq!(
        version(&data.join("state.db"), Db::State).await,
        shipped_version(Db::State)
    );
    // The outbox carried `schema_migrated` into the ledger once the writer ran.
    assert_eq!(outbox(&data).await, Vec::new());
    assert_eq!(migrated(&install.system().await), 1);
}

// contract: OPS-009
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_009_backup_failure_exit_78() {
    let install = Install::new().await;
    let data = install.path("data");
    fixture("state-v4.db", &data.join("state.db"));
    std::fs::write(data.join("backups"), b"a file, not a directory").unwrap();
    assert_eq!(install.refused(install.options()).await.exit, EX_CONFIG);
    assert_eq!(version(&data.join("state.db"), Db::State).await, 4);
}

// contract: OPS-018
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_018_exit_78_schema() {
    let install = Install::new().await;
    let data = install.path("data");
    fixture("state-v999.db", &data.join("state.db"));
    assert_eq!(install.refused(install.options()).await.exit, EX_CONFIG);
    assert_eq!(version(&data.join("state.db"), Db::State).await, 999);
    assert!(!data.join("backups").exists());
}

// contract: OPS-004
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_004_migration_failure_exit_78() {
    let install = Install::new().await;
    let data = install.path("data");
    fixture("state-v4-broken.db", &data.join("state.db"));
    assert_eq!(install.refused(install.options()).await.exit, EX_CONFIG);
    assert_eq!(version(&data.join("state.db"), Db::State).await, 4);
    assert_eq!(backups(&data, "state-4-").len(), 1);
}

// contract: OPS-004
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_004_state_record_survives_ledger_failure() {
    let install = Install::new().await;
    let data = install.path("data");
    fixture("state-v4.db", &data.join("state.db"));
    fixture("ledger-v999.db", &data.join("ledger.db"));
    assert_eq!(install.refused(install.options()).await.exit, EX_CONFIG);
    assert_eq!(
        version(&data.join("state.db"), Db::State).await,
        shipped_version(Db::State)
    );
    assert_eq!(outbox(&data).await, [EntryKind::SchemaMigrated]);
    // The operator restores a good ledger.db; the retry finds state.db current, and the
    // waiting record reaches the ledger once.
    for side in ["ledger.db", "ledger.db-wal", "ledger.db-shm"] {
        let _ = std::fs::remove_file(data.join(side));
    }
    install.cycle().await;
    assert_eq!(outbox(&data).await, Vec::new());
    assert_eq!(migrated(&install.system().await), 1);
}
