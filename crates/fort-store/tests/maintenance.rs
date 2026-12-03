//! M08j: the SQLite `MetaRepo` and `Maintenance` (design/15 §3.1, §3.2, OPS-004).
#![allow(
    clippy::disallowed_methods,
    reason = "tests fill and corrupt databases with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_store::repos::MetaRepo;
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::{InstallId, MetaKey, TimestampMs};
use fort_store::{Maintenance, StoreError};
use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

static STATE: Migrator = sqlx::migrate!("migrations/state");
static LEDGER: Migrator = sqlx::migrate!("migrations/ledger");

/// A fresh directory under the system temp dir.
fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fort-m08j-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A plain connection to `path`, for filling and inspecting it.
async fn raw(path: &Path) -> SqlitePool {
    let connect = SqliteConnectOptions::new().filename(path);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(connect)
        .await
        .unwrap()
}

/// `db` opened in `dir` as fortd opens it, then migrated.
async fn open(db: Db, dir: &Path) -> Arc<SqliteDb> {
    let path = dir.join(format!("{}.db", db.name()));
    let opened = SqliteDb::open(db, &path, &SqliteOptions::default())
        .await
        .unwrap();
    let pool = raw(&path).await;
    match db {
        Db::State => STATE.run(&pool).await.unwrap(),
        Db::Ledger => LEDGER.run(&pool).await.unwrap(),
    }
    pool.close().await;
    Arc::new(opened)
}

async fn store(dir: &Path) -> SqliteStore {
    SqliteStore::new(open(Db::State, dir).await, open(Db::Ledger, dir).await).unwrap()
}

// contract: conformance (engineering-standards §2)
#[tokio::test]
async fn conformance_meta_sqlite() {
    let dir = scratch("meta");
    let n = AtomicU32::new(0);
    let fresh = async || {
        let sub = dir.join(n.fetch_add(1, Ordering::Relaxed).to_string());
        std::fs::create_dir_all(&sub).unwrap();
        store(&sub).await
    };
    assert_eq!(fort_store::conformance::meta::run(fresh).await, Ok(()));
    let _ = std::fs::remove_dir_all(&dir);
}

// contract: OPS-004
#[tokio::test]
async fn ops_004_vacuum_into_backup_verifies() {
    let dir = scratch("backup");
    let (state, ledger) = (open(Db::State, &dir).await, open(Db::Ledger, &dir).await);
    let s = SqliteStore::new(state.clone(), ledger.clone()).unwrap();
    let id = InstallId::from_ulid(ulid::Ulid::from_parts(7, 7));
    s.init(id, "0.1.0", TimestampMs::from_millis(1))
        .await
        .unwrap();
    let copy = dir.join("state-backup.db");
    state.backup_into(&copy).await.unwrap();
    assert_eq!(state.backup_into(&copy).await, Err(StoreError::Conflict));

    let restored = SqliteDb::open(Db::State, &copy, &SqliteOptions::default())
        .await
        .unwrap();
    assert_eq!(restored.integrity_check().await, Ok(()));
    let from_copy = SqliteStore::new(Arc::new(restored), ledger).unwrap();
    let got = from_copy.get(MetaKey::InstallId).await.unwrap();
    assert_eq!(got, Some(id.to_string()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn incremental_vacuum_shrinks_free_pages() {
    let dir = scratch("vacuum");
    let state = open(Db::State, &dir).await;
    let pool = raw(state.path()).await;
    for i in 0..200 {
        sqlx::query("INSERT INTO schema_meta (key, value) VALUES (?1, ?2)")
            .bind(format!("filler-{i}"))
            .bind("x".repeat(4000))
            .execute(&pool)
            .await
            .unwrap();
    }
    sqlx::query("DELETE FROM schema_meta WHERE key LIKE 'filler-%'")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let before = state.page_counts().await.unwrap();
    assert!(before.free >= 150, "{before:?}");
    state.incremental_vacuum(4000).await.unwrap();
    let after = state.page_counts().await.unwrap();
    assert_eq!(after.free, 0, "{after:?}");
    assert_eq!(after.total, before.total - before.free);
    state.optimize().await.unwrap();
    state.wal_truncate().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn integrity_check_detects_corruption() {
    let dir = scratch("corrupt");
    let state = open(Db::State, &dir).await;
    let copy = dir.join("copy.db");
    state.backup_into(&copy).await.unwrap();
    let pool = raw(&copy).await;
    let root: i64 =
        sqlx::query_scalar("SELECT rootpage FROM sqlite_schema WHERE name = 'schema_meta'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let page: i64 = sqlx::query_scalar("PRAGMA page_size")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    let mut file = std::fs::OpenOptions::new().write(true).open(&copy).unwrap();
    let offset = u64::try_from((root - 1) * page).unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(&vec![0xAB; usize::try_from(page).unwrap()])
        .unwrap();
    drop(file);

    let broken = SqliteDb::open(Db::State, &copy, &SqliteOptions::default())
        .await
        .unwrap();
    assert_eq!(broken.integrity_check().await, Err(StoreError::Corrupt));
    let _ = std::fs::remove_dir_all(&dir);
}
