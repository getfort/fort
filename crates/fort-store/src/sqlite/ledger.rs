//! `LedgerRepo` over `ledger.db` (design/04 §2.8, design/15 §2.3, M06c). The single ledger
//! writer is the only caller of the write methods (LED-010); entries and checkpoints are never
//! updated, and only the retention purge deletes entries (LED-002, enforced by triggers).

mod append;
mod query;
mod read;
mod rows;
mod slice;
mod snapshot;

use std::collections::BTreeMap;

use async_trait::async_trait;
use fort_core::ledger::payload::LedgerId;
use fort_core::ledger::{SealedEntry, Seq, StreamId};

use self::rows::db_error;
use self::snapshot::SqliteSnapshot;
use super::shells::SqliteLedger;
use super::{disk, maintenance};
use crate::error::StoreError;
use crate::repos::LedgerRepo;
use crate::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerMeta, LedgerSnapshot,
    StreamHead, StreamSummary, TimestampMs,
};

#[async_trait]
impl LedgerRepo for SqliteLedger {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        let rows = sqlx::query!("SELECT key, value FROM ledger_meta")
            .fetch_all(self.db.reader())
            .await
            .map_err(db_error)?;
        let get = |k: &str| rows.iter().find(|r| r.key == k).map(|r| r.value.as_str());
        let (Some(id), Some(epoch), Some(at)) = (get("ledger_id"), get("epoch"), get("created_at"))
        else {
            return Err(StoreError::NotFound);
        };
        Ok(LedgerMeta {
            ledger_id: id.parse::<LedgerId>().map_err(|_| StoreError::Corrupt)?,
            epoch: epoch.parse().map_err(|_| StoreError::Corrupt)?,
            created_at: TimestampMs::from_millis(at.parse().map_err(|_| StoreError::Corrupt)?),
        })
    }

    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError> {
        let mut tx = self.db.writer().begin().await.map_err(db_error)?;
        let set = sqlx::query_scalar!("SELECT value FROM ledger_meta WHERE key = 'ledger_id'")
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
        if set.is_some() {
            return Err(StoreError::Conflict);
        }
        let (id, epoch, at) = (
            m.ledger_id.to_string(),
            m.epoch.to_string(),
            m.created_at.as_millis().to_string(),
        );
        sqlx::query!(
            "INSERT INTO ledger_meta (key, value) VALUES ('ledger_id', ?1), ('epoch', ?2), ('created_at', ?3)",
            id, epoch, at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        tx.commit().await.map_err(db_error)
    }

    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        Ok(self.streams().await?.into_iter().map(|s| s.head).collect())
    }

    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        let mut out = Vec::new();
        for s in self.streams().await? {
            if let Some(n) = s.last_checkpoint_seq {
                out.extend(read::checkpoints(self.db.reader(), &s.stream_id, n, n).await?);
            }
        }
        Ok(out)
    }

    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        append::append_batch(&self.db, b).await
    }

    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        let mut seen = Vec::new();
        for uid in uids {
            let hit =
                sqlx::query_scalar!("SELECT seen_ms FROM ocsf_seen WHERE metadata_uid = ?1", uid)
                    .fetch_optional(self.db.reader())
                    .await
                    .map_err(db_error)?;
            if hit.is_some() {
                seen.push(uid.clone());
            }
        }
        Ok(seen)
    }

    async fn prune_ocsf_seen(
        &self,
        older_than: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        let (before, limit) = (older_than.as_millis(), i64::from(limit));
        let done = sqlx::query!(
            "DELETE FROM ocsf_seen WHERE metadata_uid IN (SELECT metadata_uid FROM ocsf_seen
               WHERE seen_ms < ?1 ORDER BY seen_ms LIMIT ?2)",
            before,
            limit,
        )
        .execute(self.db.writer())
        .await
        .map_err(db_error)?;
        Ok(done.rows_affected())
    }

    async fn purge_prefix(
        &self,
        s: &StreamId,
        to: Seq,
        purge: &SealedEntry,
    ) -> Result<u64, StoreError> {
        append::purge_prefix(&self.db, s, to, purge).await
    }

    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        query::query(&self.db, q).await
    }

    async fn range(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<SealedEntry>, StoreError> {
        read::range(self.db.reader(), s, from, to).await
    }

    async fn checkpoints(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        read::checkpoints(self.db.reader(), s, from, to).await
    }

    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        read::streams(self.db.reader()).await
    }

    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        Ok(Box::new(SqliteSnapshot::take(&self.db).await?))
    }

    /// `PRAGMA quick_check`, then every stream head against the entries (design/15 §3.1 step 8,
    /// LED-018): the head is the stored `max(seq)` with its hash, `first_seq` the `min(seq)`, and
    /// no entry lies outside a registered stream.
    async fn quick_check(&self) -> Result<(), StoreError> {
        maintenance::quick_check(&self.db).await?;
        let bad = sqlx::query_scalar!(
            "SELECT count(*) AS \"n!: i64\" FROM streams s
             WHERE s.head_seq <> COALESCE((SELECT max(e.seq) FROM entries e WHERE e.stream_id = s.stream_id), 0)
                OR s.first_seq <> COALESCE((SELECT min(e.seq) FROM entries e WHERE e.stream_id = s.stream_id), s.first_seq)
                OR NOT EXISTS (SELECT 1 FROM entries e WHERE e.stream_id = s.stream_id
                               AND e.seq = s.head_seq AND e.hash = s.head_hash)"
        )
        .fetch_one(self.db.reader())
        .await
        .map_err(db_error)?;
        let orphans = sqlx::query_scalar!(
            "SELECT count(*) AS \"n!: i64\" FROM entries e
             WHERE NOT EXISTS (SELECT 1 FROM streams s WHERE s.stream_id = e.stream_id)"
        )
        .fetch_one(self.db.reader())
        .await
        .map_err(db_error)?;
        if bad == 0 && orphans == 0 {
            Ok(())
        } else {
            tracing::error!(
                streams = bad,
                orphan_entries = orphans,
                "ledger heads disagree with entries"
            );
            Err(StoreError::Corrupt)
        }
    }

    /// The free space on the volume holding `ledger.db`, from `statvfs` (SPA-298).
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        disk::free_bytes(self.db.path())
    }
}

/// The stored rows of one table for one stream: `min(seq)`, `max(seq)` and their count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeqSpan {
    /// The lowest stored seq.
    pub min: Seq,
    /// The highest stored seq.
    pub max: Seq,
    /// How many rows.
    pub count: u64,
}

/// What `ledger.db` stores for one stream id, read from the rows themselves rather than the
/// `streams` registry: the pre-migration check compares it with what the verifier walked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamInventory {
    /// The stream id the rows carry.
    pub stream_id: StreamId,
    /// Its entries, if any are stored.
    pub entries: Option<SeqSpan>,
    /// Its checkpoints, if any are stored.
    pub checkpoints: Option<SeqSpan>,
}

impl SqliteLedger {
    /// Every stream id that has a stored entry or checkpoint, ordered by id, read in one read
    /// transaction (decision `M08i1-g2` on #198). Not part of `LedgerRepo`: only fortd's
    /// pre-migration backup check uses it.
    pub async fn entry_inventory(&self) -> Result<Vec<StreamInventory>, StoreError> {
        let mut tx = self.db.reader().begin().await.map_err(db_error)?;
        let (entries, checkpoints) = read::inventory(&mut tx).await?;
        drop(tx);
        let mut by_id: BTreeMap<String, StreamInventory> = BTreeMap::new();
        for (id, min, max, count) in entries {
            slot(&mut by_id, id).entries = Some(SeqSpan { min, max, count });
        }
        for (id, min, max, count) in checkpoints {
            slot(&mut by_id, id).checkpoints = Some(SeqSpan { min, max, count });
        }
        Ok(by_id.into_values().collect())
    }
}

fn slot(by_id: &mut BTreeMap<String, StreamInventory>, id: StreamId) -> &mut StreamInventory {
    by_id
        .entry(id.as_str().to_owned())
        .or_insert(StreamInventory {
            stream_id: id,
            entries: None,
            checkpoints: None,
        })
}
