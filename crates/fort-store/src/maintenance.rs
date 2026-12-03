//! Store-level maintenance: not a repository; called by the daemon's maintenance task on one
//! database at a time (design/15 §3.2), with times from the injected `Clock`.

use std::path::Path;

use async_trait::async_trait;

use crate::error::StoreError;

/// Housekeeping on one database.
#[async_trait]
pub trait Maintenance: Send + Sync {
    /// Refreshes the query planner's statistics.
    async fn optimize(&self) -> Result<(), StoreError>;
    /// Returns up to `max_pages` free pages to the file system.
    async fn incremental_vacuum(&self, max_pages: u32) -> Result<(), StoreError>;
    /// Writes a consistent copy of the database to `path`, which must not exist (OPS-004).
    async fn backup_into(&self, path: &Path) -> Result<(), StoreError>;
    /// Full integrity check (`Corrupt` when it fails).
    async fn integrity_check(&self) -> Result<(), StoreError>;
    /// Checkpoints the write-ahead log and truncates it to zero bytes (the daily WAL job).
    async fn wal_truncate(&self) -> Result<(), StoreError>;
    /// Free and total pages; the caller decides from config whether to vacuum.
    async fn page_counts(&self) -> Result<PageCounts, StoreError>;
}

/// The page counts of one database ([`Maintenance::page_counts`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageCounts {
    /// Pages on the free list.
    pub free: u64,
    /// Pages in the file.
    pub total: u64,
}
