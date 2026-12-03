//! `Maintenance` on one database (design/15 §3.1, §3.2), and the `PRAGMA quick_check` that
//! `LedgerRepo::quick_check` runs before start-up proceeds (design/04 §2.8, §3.7 step 2). These
//! are backend statements, allowed here only (P010 maintenance exception, R109).

use std::path::Path;

use async_trait::async_trait;

pub mod files;

use super::pool::{SqliteDb, driver_error};
use crate::error::StoreError;
use crate::maintenance::{Maintenance, PageCounts};

impl SqliteDb {
    /// Maps a driver error and logs only its kind and the database (SEC-002).
    fn failed(&self, job: &'static str) -> impl Fn(sqlx::Error) -> StoreError + '_ {
        move |err| {
            let mapped = driver_error(&err);
            tracing::warn!(db = self.db().name(), job, error = ?mapped, "maintenance statement failed");
            mapped
        }
    }

    /// The first column of a one-row `PRAGMA`, run on the writer.
    #[allow(
        clippy::disallowed_methods,
        reason = "`query!` cannot describe a `PRAGMA`"
    )]
    async fn pragma(&self, job: &'static str, sql: &'static str) -> Result<i64, StoreError> {
        let v = sqlx::query_scalar(sql).fetch_one(self.writer()).await;
        v.map_err(self.failed(job))
    }
}

#[async_trait]
#[allow(
    clippy::disallowed_methods,
    reason = "`query!` cannot describe a `PRAGMA` or `VACUUM INTO`"
)]
impl Maintenance for SqliteDb {
    async fn optimize(&self) -> Result<(), StoreError> {
        let done = sqlx::query("PRAGMA optimize").execute(self.writer()).await;
        done.map(|_| ()).map_err(self.failed("optimize"))
    }

    async fn incremental_vacuum(&self, max_pages: u32) -> Result<(), StoreError> {
        // A `PRAGMA` argument cannot be bound, so `max_pages` is spent in fixed-size steps.
        const STEPS: [(u32, &str); 4] = [
            (1000, "PRAGMA incremental_vacuum(1000)"),
            (100, "PRAGMA incremental_vacuum(100)"),
            (10, "PRAGMA incremental_vacuum(10)"),
            (1, "PRAGMA incremental_vacuum(1)"),
        ];
        let mut left = max_pages;
        for (n, sql) in STEPS {
            while left >= n {
                let done = sqlx::query(sql).execute(self.writer()).await;
                done.map_err(self.failed("incremental_vacuum"))?;
                left -= n;
            }
        }
        Ok(())
    }

    async fn backup_into(&self, path: &Path) -> Result<(), StoreError> {
        let target = path.to_str().ok_or(StoreError::Constraint("backup_path"))?;
        // SQLite refuses an existing file too, as `Io`; this names the case.
        if path.try_exists().map_err(|_| StoreError::Io)? {
            return Err(StoreError::Conflict);
        }
        // On a reader: its read transaction is a consistent snapshot, and the writer stays free.
        let done = sqlx::query("VACUUM INTO ?1")
            .bind(target)
            .execute(self.reader())
            .await;
        done.map(|_| ()).map_err(self.failed("backup_into"))
    }

    async fn integrity_check(&self) -> Result<(), StoreError> {
        let rows: Vec<String> = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_all(self.reader())
            .await
            .map_err(self.failed("integrity_check"))?;
        if rows != ["ok"] {
            tracing::error!(db = self.db().name(), "integrity check failed");
            return Err(StoreError::Corrupt);
        }
        Ok(())
    }

    async fn wal_truncate(&self) -> Result<(), StoreError> {
        // The first column is 1 when a reader kept the checkpoint from finishing.
        match self
            .pragma("wal_truncate", "PRAGMA wal_checkpoint(TRUNCATE)")
            .await?
        {
            0 => Ok(()),
            _ => Err(StoreError::Busy),
        }
    }

    async fn page_counts(&self) -> Result<PageCounts, StoreError> {
        let count = |v: i64| u64::try_from(v).map_err(|_| StoreError::Corrupt);
        let free = self.pragma("page_counts", "PRAGMA freelist_count").await?;
        let total = self.pragma("page_counts", "PRAGMA page_count").await?;
        Ok(PageCounts {
            free: count(free)?,
            total: count(total)?,
        })
    }
}

/// `PRAGMA quick_check` on `db`: anything but a single `ok` row is `Corrupt`.
#[allow(
    clippy::disallowed_methods,
    reason = "a PRAGMA returns no typed column for `query!` to describe (STORE_MAINTENANCE)"
)]
pub(crate) async fn quick_check(db: &SqliteDb) -> Result<(), StoreError> {
    let rows: Vec<String> = sqlx::query_scalar("PRAGMA quick_check")
        .fetch_all(db.writer())
        .await
        .map_err(|e| {
            let mapped = driver_error(&e);
            tracing::error!(db = db.db().name(), error = ?mapped, "quick_check failed");
            mapped
        })?;
    if rows.len() == 1 && rows.first().is_some_and(|r| r == "ok") {
        Ok(())
    } else {
        tracing::error!(
            db = db.db().name(),
            problems = rows.len(),
            "quick_check found damage"
        );
        Err(StoreError::Corrupt)
    }
}
