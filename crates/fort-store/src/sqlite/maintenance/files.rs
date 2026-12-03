//! Maintenance on a database file by path, for `fort backup` and `fort upgrade` (design/11
//! §3.15.4): a consistent snapshot, an integrity check and the schema version. Each call opens
//! one read-only connection of its own and closes it, so a running fortd keeps its file and the
//! caller never opens a live database for writing. Backend statements, allowed here only (P010
//! maintenance exception, R109).

use std::path::{Path, PathBuf};

use sqlx::migrate::{Migrate, MigrateError};
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{ConnectOptions, Connection, SqliteConnection};

use crate::error::StoreError;
use crate::sqlite::pool::driver_error;

/// Which check [`check_file`] runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    /// `PRAGMA integrity_check`: every page and index (state.db, openshell.db).
    Integrity,
    /// `PRAGMA quick_check`: the same without index cross-checks (ledger.db, M0 finding 14).
    Quick,
}

/// A read-only connection to an existing file; `-wal` content is read, never written back.
async fn open(path: &Path) -> Result<SqliteConnection, StoreError> {
    SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .create_if_missing(false)
        .connect()
        .await
        .map_err(|e| {
            let mapped = driver_error(&e);
            tracing::warn!(error = ?mapped, "cannot open a database file for maintenance");
            mapped
        })
}

/// Writes a consistent snapshot of `src` to `dst` with `VACUUM INTO` (the WAL included).
/// `dst` must not exist.
#[allow(
    clippy::disallowed_methods,
    reason = "`query!` cannot describe `VACUUM INTO` (STORE_MAINTENANCE)"
)]
pub async fn backup_file(src: &Path, dst: &Path) -> Result<(), StoreError> {
    let target = dst.to_str().ok_or(StoreError::Constraint("backup_path"))?;
    if dst.try_exists().map_err(|_| StoreError::Io)? {
        return Err(StoreError::Conflict);
    }
    let mut conn = open(src).await?;
    let done = sqlx::query("VACUUM INTO ?1")
        .bind(target)
        .execute(&mut conn)
        .await
        .map(|_| ())
        .map_err(|e| driver_error(&e));
    let _ = conn.close().await;
    done
}

/// Runs `check` on `path`, a database file that came from outside Fort (`fort backup verify`):
/// anything but a single `ok` row is `Corrupt`. A `-wal` or `-shm` beside it is refused before
/// anything is opened (`Corrupt`): the bundled SQLite (< 3.54) can return uninitialised memory
/// when it opens a database with a crafted `-wal` (RUSTSEC-2026-0459). The side files the
/// read-only open itself creates are removed afterwards, so a second check sees none.
#[allow(
    clippy::disallowed_methods,
    reason = "a PRAGMA returns no typed column for `query!` to describe (STORE_MAINTENANCE)"
)]
pub async fn check_file(path: &Path, check: Check) -> Result<(), StoreError> {
    let sql = match check {
        Check::Integrity => "PRAGMA integrity_check",
        Check::Quick => "PRAGMA quick_check",
    };
    if has_side_file(path)? {
        tracing::warn!("refused a database file with a -wal or -shm beside it");
        return Err(StoreError::Corrupt);
    }
    let mut conn = open(path).await?;
    let rows: Result<Vec<String>, StoreError> = sqlx::query_scalar(sql)
        .fetch_all(&mut conn)
        .await
        .map_err(|e| driver_error(&e));
    let _ = conn.close().await;
    remove_side_files(path);
    // A file that is not a database at all reads as corrupt, not as an I/O failure.
    match rows {
        Ok(rows) if rows.len() == 1 && rows.first().is_some_and(|r| r == "ok") => Ok(()),
        Ok(_) | Err(StoreError::Corrupt) => Err(StoreError::Corrupt),
        Err(e) => Err(e),
    }
}

/// `path` with `suffix` appended (`state.db` → `state.db-wal`).
fn side(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Whether a `-wal` or `-shm` (of any file type) sits beside `path`; an unreadable directory
/// is an error, never `false`.
fn has_side_file(path: &Path) -> Result<bool, StoreError> {
    for suffix in ["-wal", "-shm"] {
        match std::fs::symlink_metadata(side(path, suffix)) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(StoreError::Io),
        }
    }
    Ok(false)
}

fn remove_side_files(path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(side(path, suffix));
    }
}

/// The highest migration recorded in `path`, or `None` for a database Fort did not migrate
/// (such as `openshell.db`).
#[allow(
    clippy::disallowed_methods,
    reason = "a catalogue query is maintenance SQL (STORE_MAINTENANCE)"
)]
pub async fn schema_version_file(path: &Path) -> Result<Option<i64>, StoreError> {
    let mut conn = open(path).await?;
    let found = schema_version(&mut conn).await;
    let _ = conn.close().await;
    found
}

#[allow(
    clippy::disallowed_methods,
    reason = "a catalogue query is maintenance SQL (STORE_MAINTENANCE)"
)]
async fn schema_version(conn: &mut SqliteConnection) -> Result<Option<i64>, StoreError> {
    let tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(|e| driver_error(&e))?;
    if tables == 0 {
        return Ok(None);
    }
    let applied = conn
        .list_applied_migrations("_sqlx_migrations")
        .await
        .map_err(|e| match e {
            MigrateError::Execute(e) => driver_error(&e),
            _ => StoreError::Io,
        })?;
    Ok(Some(applied.iter().map(|m| m.version).max().unwrap_or(0)))
}
