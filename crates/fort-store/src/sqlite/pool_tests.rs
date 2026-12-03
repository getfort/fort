#![allow(
    clippy::disallowed_methods,
    reason = "tests read pragmas with plain SQL; ARC-010 governs store code"
)]

use std::path::PathBuf;

use sqlx::SqliteConnection;
use sqlx::pool::PoolConnection;
use sqlx::sqlite::Sqlite;

use super::{Db, SqliteDb, SqliteOptions, driver_error};
use crate::error::StoreError;

/// A fresh directory per test, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("fort-pool-{}-{name}", std::process::id()));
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

async fn int(conn: &mut SqliteConnection, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(conn).await.unwrap()
}

async fn text(conn: &mut SqliteConnection, sql: &'static str) -> String {
    sqlx::query_scalar(sql).fetch_one(conn).await.unwrap()
}

/// Every runtime pragma of design/15 §2.1.3 that lives on the connection.
async fn assert_runtime_pragmas(conn: &mut SqliteConnection, cache_size: i64) {
    assert_eq!(text(conn, "PRAGMA journal_mode").await, "wal");
    let expected = [
        ("PRAGMA synchronous", 2), // FULL
        ("PRAGMA foreign_keys", 1),
        ("PRAGMA busy_timeout", 5000),
        ("PRAGMA wal_autocheckpoint", 1000),
        ("PRAGMA auto_vacuum", 2), // INCREMENTAL
        ("PRAGMA trusted_schema", 0),
        ("PRAGMA temp_store", 2), // MEMORY
        ("PRAGMA cache_size", cache_size),
        ("PRAGMA recursive_triggers", 1),
    ];
    for (sql, value) in expected {
        assert_eq!(int(conn, sql).await, value, "{sql}");
    }
}

async fn check_every_connection(db: Db, cache_size: i64) {
    let scratch = Scratch::new(db.name());
    let path = scratch.0.join(format!("{}.db", db.name()));
    let store = SqliteDb::open(db, &path, &SqliteOptions::default())
        .await
        .unwrap();
    assert!(path.exists(), "the opener creates a missing file");
    assert_eq!((store.db(), store.path()), (db, path.as_path()));

    let mut writer = store.writer().acquire().await.unwrap();
    assert_runtime_pragmas(&mut writer, cache_size).await;

    // Hold all eight readers at once so every pooled connection is checked.
    let mut readers: Vec<PoolConnection<Sqlite>> = Vec::new();
    for _ in 0..8 {
        readers.push(store.reader().acquire().await.unwrap());
    }
    assert_eq!(store.reader().size(), 8);
    for reader in &mut readers {
        assert_runtime_pragmas(reader, cache_size).await;
    }
    drop(readers);
    drop(writer);
    store.close().await;
}

#[tokio::test]
async fn state_pragmas_on_every_connection() {
    check_every_connection(Db::State, -16384).await;
}

#[tokio::test]
async fn ledger_pragmas_on_every_connection() {
    check_every_connection(Db::Ledger, -32768).await;
}

#[tokio::test]
async fn one_writer_and_read_only_readers() {
    let scratch = Scratch::new("roles");
    let path = scratch.0.join("state.db");
    let store = SqliteDb::open(Db::State, &path, &SqliteOptions::default())
        .await
        .unwrap();
    assert_eq!(store.writer().options().get_max_connections(), 1);

    sqlx::query("CREATE TABLE t (x INTEGER) STRICT")
        .execute(store.writer())
        .await
        .unwrap();
    let denied = sqlx::query("INSERT INTO t (x) VALUES (1)")
        .execute(store.reader())
        .await;
    let Err(sqlx::Error::Database(err)) = denied else {
        panic!("a reader wrote: {denied:?}");
    };
    assert_eq!(err.code().as_deref(), Some("8"), "SQLITE_READONLY");
    store.close().await;
}

#[tokio::test]
async fn reopen_keeps_incremental_vacuum() {
    let scratch = Scratch::new("reopen");
    let path = scratch.0.join("ledger.db");
    let first = SqliteDb::open(Db::Ledger, &path, &SqliteOptions::default())
        .await
        .unwrap();
    sqlx::query("CREATE TABLE t (x INTEGER) STRICT")
        .execute(first.writer())
        .await
        .unwrap();
    first.close().await;

    let second = SqliteDb::open(Db::Ledger, &path, &SqliteOptions::default())
        .await
        .unwrap();
    let mut conn = second.reader().acquire().await.unwrap();
    assert_eq!(int(&mut conn, "PRAGMA auto_vacuum").await, 2);
    drop(conn);
    second.close().await;
}

#[tokio::test]
async fn unreadable_file_is_corrupt() {
    let scratch = Scratch::new("garbage");
    let path = scratch.0.join("state.db");
    std::fs::write(&path, vec![0x5a_u8; 8192]).unwrap();
    let err = SqliteDb::open(Db::State, &path, &SqliteOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Corrupt), "got {err:?}");
}

// design/15 §2.1.3: a writer that stays taken gives `Busy` after the busy timeout.
#[tokio::test]
async fn writer_contention_is_busy() {
    let scratch = Scratch::new("busy");
    let path = scratch.0.join("state.db");
    // The pools' acquire timeout also bounds connection set-up in `open`, so it needs
    // headroom on a slow CI disk (a new WAL file with `synchronous = FULL`).
    let options = SqliteOptions {
        busy_timeout_ms: 1000,
        ..SqliteOptions::default()
    };
    let store = SqliteDb::open(Db::State, &path, &options).await.unwrap();
    let held = store.writer().acquire().await.unwrap();
    let started = std::time::Instant::now();
    let err = store.writer().acquire().await.unwrap_err();
    assert!(matches!(driver_error(&err), StoreError::Busy), "{err:?}");
    assert!(started.elapsed() >= std::time::Duration::from_secs(1));
    drop(held);
    store.close().await;
}

#[test]
fn db_names() {
    assert_eq!((Db::State.name(), Db::Ledger.name()), ("state", "ledger"));
}

#[tokio::test]
async fn close_closes_both_pools() {
    let scratch = Scratch::new("close");
    let store = SqliteDb::open(
        Db::State,
        &scratch.0.join("state.db"),
        &SqliteOptions::default(),
    )
    .await
    .unwrap();
    store.close().await;
    assert!(store.writer().is_closed() && store.reader().is_closed());
}

/// A driver error with only a result code, as SQLite reports it.
#[derive(Debug)]
struct Coded(&'static str);

impl std::fmt::Display for Coded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Coded {}

impl sqlx::error::DatabaseError for Coded {
    fn message(&self) -> &str {
        self.0
    }

    fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
        Some(self.0.into())
    }

    fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self
    }

    fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
        self
    }

    fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
        self
    }

    fn kind(&self) -> sqlx::error::ErrorKind {
        sqlx::error::ErrorKind::Other
    }
}

// design/15 §2.5.2: primary result codes (the low byte) pick the error.
#[test]
fn driver_error_maps_result_codes() {
    let cases = [
        ("5", StoreError::Busy),
        ("517", StoreError::Busy), // SQLITE_BUSY_SNAPSHOT
        ("6", StoreError::Busy),
        ("13", StoreError::Full),
        ("11", StoreError::Corrupt),
        ("26", StoreError::Corrupt),
        ("1", StoreError::Io),
        ("x", StoreError::Io),
    ];
    // `StoreError` has no `PartialEq`; its unit variants print as their names.
    for (code, expected) in cases {
        let err = sqlx::Error::Database(Box::new(Coded(code)));
        assert_eq!(
            format!("{:?}", driver_error(&err)),
            format!("{expected:?}"),
            "code {code}"
        );
    }
    let pool_timeout = driver_error(&sqlx::Error::PoolTimedOut);
    assert!(matches!(pool_timeout, StoreError::Busy), "{pool_timeout:?}");
    let closed = driver_error(&sqlx::Error::PoolClosed);
    assert!(matches!(closed, StoreError::Io), "{closed:?}");
}
