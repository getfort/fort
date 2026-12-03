//! M15d: `SqliteDb::open_read_only`, the opener `fort doctor` reads both databases with
//! (design/11 §3.6, owner decision Q5): it never creates, migrates or writes the database.
#![allow(
    clippy::disallowed_methods,
    reason = "tests probe the file with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_store::StoreError;
use fort_store::repos::MetaRepo;
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore, shipped_version};
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

static STATE: Migrator = sqlx::migrate!("migrations/state");
static LEDGER: Migrator = sqlx::migrate!("migrations/ledger");

/// A fresh directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fort-m15d-ro-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Creates and migrates `<db>.db` with the normal opener, then closes it.
async fn migrated(dir: &Scratch, db: Db) -> PathBuf {
    let path = dir.0.join(format!("{}.db", db.name()));
    let opened = SqliteDb::open(db, &path, &SqliteOptions::default())
        .await
        .unwrap();
    opened.close().await;
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(&path))
        .await
        .unwrap();
    let migrator = match db {
        Db::State => &STATE,
        Db::Ledger => &LEDGER,
    };
    migrator.run(&pool).await.unwrap();
    pool.close().await;
    path
}

fn side_file(db: &Path, suffix: &str) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Gives `db` a mode other than the default (so the side-file check means something) and
/// checks that its last close removed both side files.
fn no_side_files_with_mode(db: &Path, mode: u32) {
    std::fs::set_permissions(db, std::fs::Permissions::from_mode(mode)).unwrap();
    for side in ["-wal", "-shm"] {
        assert!(
            !side_file(db, side).exists(),
            "a clean close removes {side}"
        );
    }
}

/// Any `-wal` or `-shm` side file next to `db` has `db`'s owner and mode.
fn assert_side_files_like(db: &Path) {
    let db_meta = std::fs::metadata(db).unwrap();
    for side in ["-wal", "-shm"] {
        if let Ok(m) = std::fs::metadata(side_file(db, side)) {
            let owner = (m.uid(), m.gid());
            assert_eq!(owner, (db_meta.uid(), db_meta.gid()), "{side} owner");
            assert_eq!(m.mode() & 0o7777, db_meta.mode() & 0o7777, "{side} mode");
        }
    }
}

#[tokio::test]
async fn open_read_only_refuses_a_missing_file() {
    let dir = Scratch::new();
    // A missing file is an error, and none is created.
    let missing = dir.0.join("missing.db");
    let err = SqliteDb::open_read_only(Db::State, &missing, &SqliteOptions::default()).await;
    assert!(err.is_err(), "a missing database must not open");
    assert!(!missing.exists(), "the read-only opener created a file");
}

#[tokio::test]
async fn open_read_only_never_writes() {
    let dir = Scratch::new();

    let state = migrated(&dir, Db::State).await;
    let ledger = migrated(&dir, Db::Ledger).await;
    no_side_files_with_mode(&state, 0o640);
    let before = std::fs::read(&state).unwrap();

    let s = Arc::new(
        SqliteDb::open_read_only(Db::State, &state, &SqliteOptions::default())
            .await
            .unwrap(),
    );
    let l = Arc::new(
        SqliteDb::open_read_only(Db::Ledger, &ledger, &SqliteOptions::default())
            .await
            .unwrap(),
    );
    let store = SqliteStore::new(Arc::clone(&s), Arc::clone(&l)).unwrap();

    // Reads work: the applied versions are the shipped ones.
    let versions = store.schema_versions().await.unwrap();
    assert_eq!(versions.state, shipped_version(Db::State));
    assert_eq!(versions.ledger, shipped_version(Db::Ledger));

    // Each database answers its own version (M15d Q8).
    assert_eq!(
        s.applied_version().await.unwrap(),
        shipped_version(Db::State)
    );
    assert_eq!(
        l.applied_version().await.unwrap(),
        shipped_version(Db::Ledger)
    );

    // A write through a repository is refused.
    let write = store.record_opened("doctor").await;
    assert!(
        matches!(write, Err(StoreError::Io | StoreError::Busy)),
        "a write through the read-only opener succeeded: {write:?}"
    );

    s.close().await;
    l.close().await;

    // The file and its journal mode are unchanged. SQLite may have created its `-wal` and
    // `-shm` side files; any that exist carry the database file's owner and mode.
    assert_eq!(std::fs::read(&state).unwrap(), before);
    assert_side_files_like(&state);
    let opened = SqliteDb::open(Db::State, &state, &SqliteOptions::default())
        .await
        .unwrap();
    let raw = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=ro", state.display()))
        .await
        .unwrap();
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&raw)
        .await
        .unwrap();
    assert_eq!(mode, "wal");
    let last: Option<String> =
        sqlx::query_scalar("SELECT value FROM schema_meta WHERE key = 'last_opened_by_version'")
            .fetch_optional(&raw)
            .await
            .unwrap();
    assert_ne!(last.as_deref(), Some("doctor"));
    raw.close().await;
    opened.close().await;
}

/// design/11 §3.6: `fort doctor` reads `state.db` alone when `ledger.db` cannot be opened. The
/// state-only store is read-only by construction: it takes only a read-only handle, serves the
/// state repositories, refuses every write, and leaves the file as it was.
#[tokio::test]
async fn state_only_store_is_read_only() {
    let dir = Scratch::new();
    let state = migrated(&dir, Db::State).await;
    let ledger = migrated(&dir, Db::Ledger).await;
    let before = std::fs::read(&state).unwrap();
    let before_mtime = std::fs::metadata(&state).unwrap().modified().unwrap();
    let ro = |db: Db, path: PathBuf| async move {
        Arc::new(
            SqliteDb::open_read_only(db, &path, &SqliteOptions::default())
                .await
                .unwrap(),
        )
    };

    let s = ro(Db::State, state.clone()).await;
    let store = SqliteStore::state_only(Arc::clone(&s)).unwrap();
    // The state repositories answer; the ledger's version cannot be asked.
    assert_eq!(
        store
            .get(fort_store::types::MetaKey::InstallId)
            .await
            .unwrap(),
        None
    );
    assert_eq!(store.schema_versions().await, Err(StoreError::Io));
    // A write is refused (nothing is created or migrated, and the file is read-only).
    let write = store.record_opened("doctor").await;
    assert!(
        matches!(write, Err(StoreError::Io | StoreError::Busy)),
        "a write through a state-only store succeeded: {write:?}"
    );

    // Only a read-only `state.db` handle is accepted.
    let l = ro(Db::Ledger, ledger).await;
    assert_eq!(
        SqliteStore::state_only(l).unwrap_err(),
        StoreError::Constraint("database_kind")
    );
    let writable = Arc::new(
        SqliteDb::open(Db::State, &state, &SqliteOptions::default())
            .await
            .unwrap(),
    );
    assert_eq!(
        SqliteStore::state_only(Arc::clone(&writable)).unwrap_err(),
        StoreError::Constraint("not_read_only")
    );
    writable.close().await;
    s.close().await;

    // The database file's bytes and modification time are unchanged by all of it.
    assert_eq!(std::fs::read(&state).unwrap(), before);
    assert_eq!(
        std::fs::metadata(&state).unwrap().modified().unwrap(),
        before_mtime
    );
}
