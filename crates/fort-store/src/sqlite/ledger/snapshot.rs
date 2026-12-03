//! A read-only view of `ledger.db` for export: one read transaction on a reader connection,
//! pinned when the snapshot is taken (WAL readers see the database as of their first read).

use async_trait::async_trait;
use fort_core::ledger::{SealedEntry, Seq, StreamId};
use sqlx::{Sqlite, Transaction};
use tokio::sync::Mutex;

use super::super::pool::SqliteDb;
use super::read;
use super::rows::db_error;
use crate::error::StoreError;
use crate::types::{Checkpoint, LedgerKey, LedgerSnapshot, StreamSummary};

pub(super) struct SqliteSnapshot(Mutex<Transaction<'static, Sqlite>>);

impl SqliteSnapshot {
    pub(super) async fn take(db: &SqliteDb) -> Result<Self, StoreError> {
        let mut tx = db.reader().begin().await.map_err(db_error)?;
        // The first read starts the snapshot: later commits stay invisible to it.
        sqlx::query_scalar!("SELECT count(*) AS \"n!: i64\" FROM streams")
            .fetch_one(&mut *tx)
            .await
            .map_err(db_error)?;
        Ok(Self(Mutex::new(tx)))
    }
}

#[async_trait]
impl LedgerSnapshot for SqliteSnapshot {
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        read::streams(&mut **self.0.lock().await).await
    }

    async fn range(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<SealedEntry>, StoreError> {
        read::range(&mut **self.0.lock().await, s, from, to).await
    }

    async fn checkpoints(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        read::checkpoints(&mut **self.0.lock().await, s, from, to).await
    }

    async fn keys(&self) -> Result<Vec<LedgerKey>, StoreError> {
        read::keys(&mut **self.0.lock().await).await
    }
}
