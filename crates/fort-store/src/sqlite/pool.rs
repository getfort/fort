//! Opening one database: a single writer and a read pool, every connection carrying the
//! runtime pragmas of design/15 §2.1.3 (they are never set in a migration).

use std::path::{Path, PathBuf};
use std::time::Duration;

use sqlx::sqlite::{
    SqliteAutoVacuum, SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteSynchronous,
};

use crate::error::StoreError;

/// One of the two databases Fort keeps (design/15 §2.2, §2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Db {
    /// `state.db`: everything except the ledger.
    State,
    /// `ledger.db`: the hash-chained evidence store.
    Ledger,
}

impl Db {
    /// The name used in file names and logs: `state` or `ledger`.
    pub fn name(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Ledger => "ledger",
        }
    }

    /// Page cache in KiB; negative means KiB rather than pages in SQLite.
    fn cache_size(self) -> &'static str {
        match self {
            Self::State => "-16384",
            Self::Ledger => "-32768",
        }
    }
}

/// The `[store]` settings the opener uses (design/15 §5); `fort-config` validates the ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqliteOptions {
    /// `store.busy_timeout_ms`: how long a statement waits for a lock before `StoreError::Busy`.
    pub busy_timeout_ms: u32,
    /// `store.read_pool_size`: read connections next to the single writer.
    pub read_pool_size: u32,
}

impl Default for SqliteOptions {
    fn default() -> Self {
        Self {
            busy_timeout_ms: 5000,
            read_pool_size: 8,
        }
    }
}

/// One open database: exactly one write connection and a read-only pool. A single writer
/// means a deferred `BEGIN` never has to upgrade its lock against another writer.
#[derive(Debug)]
pub struct SqliteDb {
    db: Db,
    path: PathBuf,
    writer: SqlitePool,
    reader: SqlitePool,
    /// Opened with [`open_read_only`](Self::open_read_only): both pools refuse writes.
    read_only: bool,
}

impl SqliteDb {
    /// Opens `path`, creating the file if it is missing (design/15 §3.1 steps 1–2).
    pub async fn open(db: Db, path: &Path, options: &SqliteOptions) -> Result<Self, StoreError> {
        let connect = connect_options(db, path, options).journal_mode(SqliteJournalMode::Wal);
        let log = |err: sqlx::Error| {
            tracing::error!(db = db.name(), path = %path.display(), error = %err, "cannot open database");
            driver_error(&err)
        };
        // The writer connects first, so a new file exists, is in WAL mode and has
        // `auto_vacuum = INCREMENTAL` before any reader opens it or 0001 creates a table.
        // sqlx issues `auto_vacuum` before `journal_mode`, the order SQLite needs on an
        // empty file. Readers cannot set it (it writes the header); they inherit it.
        let writer = pool_options(1, options)
            .min_connections(1)
            .connect_with(
                connect
                    .clone()
                    .create_if_missing(true)
                    .auto_vacuum(SqliteAutoVacuum::Incremental),
            )
            .await
            .map_err(log)?;
        let reader = pool_options(options.read_pool_size.max(1), options)
            .connect_with(connect.read_only(true))
            .await
            .map_err(log)?;
        Ok(Self {
            db,
            path: path.to_path_buf(),
            writer,
            reader,
            read_only: false,
        })
    }

    /// Opens an existing `path` for reading only, for `fort doctor` (design/11 §3.6): the
    /// database is never created, migrated or written, and its journal mode is left as it is.
    /// Both pools are read-only, so a repository write fails instead of changing the file.
    /// Reading a WAL database may create SQLite's empty `-wal` and `-shm` side files when they
    /// are missing (fortd stopped); SQLite gives them the database file's owner and mode.
    pub async fn open_read_only(
        db: Db,
        path: &Path,
        options: &SqliteOptions,
    ) -> Result<Self, StoreError> {
        let connect = connect_options(db, path, options)
            .create_if_missing(false)
            .read_only(true);
        let log = |err: sqlx::Error| {
            tracing::warn!(db = db.name(), path = %path.display(), error = %err, "cannot open database read-only");
            driver_error(&err)
        };
        let writer = pool_options(1, options)
            .connect_with(connect.clone())
            .await
            .map_err(log)?;
        let reader = pool_options(options.read_pool_size.max(1), options)
            .connect_with(connect)
            .await
            .map_err(log)?;
        Ok(Self {
            db,
            path: path.to_path_buf(),
            writer,
            reader,
            read_only: true,
        })
    }

    /// Which database this is.
    pub fn db(&self) -> Db {
        self.db
    }

    /// Whether it was opened by [`open_read_only`](Self::open_read_only); `SqliteStore::state_only`
    /// takes only such a handle.
    pub(crate) fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// The database file, for the backup name and the free-space check (design/11 §3.10).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The single write connection, for repositories and `migrate`.
    pub(crate) fn writer(&self) -> &SqlitePool {
        &self.writer
    }

    /// The read-only pool, for repository reads.
    pub(crate) fn reader(&self) -> &SqlitePool {
        &self.reader
    }

    /// Closes every connection, waiting for those in use to be returned.
    pub async fn close(&self) {
        self.reader.close().await;
        self.writer.close().await;
    }
}

/// sqlx takes the busy timeout as `i32` milliseconds and panics above that.
const MAX_BUSY_TIMEOUT_MS: u32 = 0x7fff_ffff;

fn busy_timeout(options: &SqliteOptions) -> Duration {
    Duration::from_millis(u64::from(options.busy_timeout_ms.min(MAX_BUSY_TIMEOUT_MS)))
}

/// With one writer, contention waits in the pool queue rather than in SQLite, so the
/// pool gives up after the same time as `busy_timeout` (`StoreError::Busy` after 5 s).
fn pool_options(max: u32, options: &SqliteOptions) -> SqlitePoolOptions {
    SqlitePoolOptions::new()
        .max_connections(max)
        .acquire_timeout(busy_timeout(options))
}

fn connect_options(db: Db, path: &Path, options: &SqliteOptions) -> SqliteConnectOptions {
    SqliteConnectOptions::new()
        .filename(path)
        .synchronous(SqliteSynchronous::Full)
        .foreign_keys(true)
        .busy_timeout(busy_timeout(options))
        .pragma("wal_autocheckpoint", "1000")
        .pragma("trusted_schema", "OFF")
        // Without it, `REPLACE` deletes a ledger row without firing its DELETE trigger.
        .pragma("recursive_triggers", "ON")
        .pragma("temp_store", "MEMORY")
        .pragma("cache_size", db.cache_size())
}

/// Maps the driver failures that are not about one statement's data. Constraint names
/// and the rest of the mapping belong to the repositories (M01e).
pub(crate) fn driver_error(err: &sqlx::Error) -> StoreError {
    let db_err = match err {
        sqlx::Error::Database(db_err) => db_err,
        sqlx::Error::PoolTimedOut => return StoreError::Busy,
        _ => return StoreError::Io,
    };
    let primary = db_err
        .code()
        .and_then(|code| code.parse::<i32>().ok())
        .map(|code| code & 0xff);
    match primary {
        // SQLITE_BUSY, SQLITE_LOCKED
        Some(5 | 6) => StoreError::Busy,
        // SQLITE_FULL
        Some(13) => StoreError::Full,
        // SQLITE_CORRUPT, SQLITE_NOTADB
        Some(11 | 26) => StoreError::Corrupt,
        _ => StoreError::Io,
    }
}

#[cfg(test)]
#[path = "pool_tests.rs"]
mod tests;
