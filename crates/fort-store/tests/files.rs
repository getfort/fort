//! M15e: maintenance on a database file by path (design/11 §3.15.4): a snapshot that includes
//! uncheckpointed WAL writes, the integrity checks, and the schema version.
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
use std::sync::atomic::{AtomicU32, Ordering};

use fort_store::StoreError;
use fort_store::sqlite::Db;
use fort_store::sqlite::files::{Check, backup_file, check_file, schema_version_file};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{ConnectOptions, SqlitePool};

fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fort-m15e-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A WAL database whose last writes stay in the `-wal` (no checkpoint): the pool is kept open.
async fn wal_db(path: &Path, rows: i64) -> SqlitePool {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .disable_statement_logging();
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .unwrap();
    sqlx::query("PRAGMA wal_autocheckpoint = 0")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("CREATE TABLE t (n INTEGER NOT NULL)")
        .execute(&pool)
        .await
        .unwrap();
    for n in 0..rows {
        sqlx::query("INSERT INTO t (n) VALUES (?1)")
            .bind(n)
            .execute(&pool)
            .await
            .unwrap();
    }
    pool
}

async fn count(path: &Path) -> i64 {
    let pool = SqlitePoolOptions::new()
        .connect_with(SqliteConnectOptions::new().filename(path).read_only(true))
        .await
        .unwrap();
    let n = sqlx::query_scalar("SELECT COUNT(*) FROM t")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    n
}

#[tokio::test]
async fn backup_file_includes_uncheckpointed_wal() {
    let dir = scratch("wal");
    let src = dir.join("live.db");
    let live = wal_db(&src, 50).await;
    assert!(
        std::fs::metadata(dir.join("live.db-wal")).unwrap().len() > 0,
        "the rows are still in the WAL"
    );
    let dst = dir.join("snap.db");
    backup_file(&src, &dst).await.unwrap();
    assert_eq!(count(&dst).await, 50);
    check_file(&dst, Check::Integrity).await.unwrap();
    // The snapshot is a single file: no sidecars beside it.
    assert!(!dir.join("snap.db-wal").exists());
    // An existing target is refused rather than overwritten.
    assert_eq!(backup_file(&src, &dst).await, Err(StoreError::Conflict));
    live.close().await;
}

#[tokio::test]
async fn check_file_finds_damage() {
    let dir = scratch("corrupt");
    let path = dir.join("db.db");
    let pool = wal_db(&path, 2_000).await;
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    check_file(&path, Check::Integrity).await.unwrap();
    check_file(&path, Check::Quick).await.unwrap();
    // Overwrite the middle of the file: the table's pages no longer parse.
    let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let len = f.metadata().unwrap().len();
    f.seek(SeekFrom::Start(len / 2)).unwrap();
    f.write_all(&[0xA5; 8192]).unwrap();
    drop(f);
    assert_eq!(
        check_file(&path, Check::Integrity).await,
        Err(StoreError::Corrupt)
    );
    assert_eq!(
        check_file(&path, Check::Quick).await,
        Err(StoreError::Corrupt)
    );
    // Not a database at all.
    let junk = dir.join("junk.db");
    std::fs::write(&junk, vec![7u8; 4096]).unwrap();
    assert_eq!(
        check_file(&junk, Check::Integrity).await,
        Err(StoreError::Corrupt)
    );
    // A missing file is not created.
    assert!(
        check_file(&dir.join("absent.db"), Check::Quick)
            .await
            .is_err()
    );
    assert!(!dir.join("absent.db").exists());
}

// RUSTSEC-2026-0459: a database from outside Fort is never opened beside a `-wal` or `-shm`.
#[tokio::test]
async fn check_file_refuses_side_files() {
    let dir = scratch("side");
    let path = dir.join("state.db");
    let pool = wal_db(&path, 10).await;
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    // Its own side files are removed, so checking twice passes.
    check_file(&path, Check::Integrity).await.unwrap();
    check_file(&path, Check::Quick).await.unwrap();
    for suffix in ["-wal", "-shm"] {
        let planted = dir.join(format!("state.db{suffix}"));
        std::fs::write(&planted, vec![0x5A; 4096]).unwrap();
        assert_eq!(
            check_file(&path, Check::Integrity).await,
            Err(StoreError::Corrupt),
            "{suffix} beside the database"
        );
        assert_eq!(
            std::fs::read(&planted).unwrap(),
            vec![0x5A; 4096],
            "{suffix} left untouched"
        );
        std::fs::remove_file(&planted).unwrap();
    }
    // A symlink counts too.
    let link = dir.join("state.db-wal");
    std::os::unix::fs::symlink(dir.join("elsewhere"), &link).unwrap();
    assert_eq!(
        check_file(&path, Check::Quick).await,
        Err(StoreError::Corrupt)
    );
}

#[tokio::test]
async fn schema_version_file_reads_fort_databases_only() {
    let dir = scratch("schema");
    let state = dir.join("state.db");
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&state)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::migrate!("migrations/state").run(&pool).await.unwrap();
    pool.close().await;
    let found = schema_version_file(&state).await.unwrap();
    assert_eq!(found, Some(fort_store::sqlite::shipped_version(Db::State)));
    // A database that is not Fort's has no version.
    let other = dir.join("other.db");
    wal_db(&other, 1).await.close().await;
    assert_eq!(schema_version_file(&other).await.unwrap(), None);
}
