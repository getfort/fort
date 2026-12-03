//! `CheckpointHeadRepo` over `ledger_checkpoint_heads` (design/15 §2.2, SEC-007): the latest
//! checkpoint head of each ledger stream, read as a whole and saved in one transaction.

use std::collections::BTreeSet;

use async_trait::async_trait;
use fort_core::OrgId;
use fort_core::ledger::{CheckpointRef, Hash32, Seq, StreamId};

use super::approvals::rows::{begin, commit, constraint, db_error};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::CheckpointHeadRepo;
use crate::types::{MetaKey, SavedHeads, TimestampMs};

struct Row {
    stream_id: String,
    head_seq: i64,
    head_hash: Vec<u8>,
}

/// A stored head; a value that fails its `fort-core` validation is `Corrupt`.
impl TryFrom<Row> for CheckpointRef {
    type Error = StoreError;

    fn try_from(r: Row) -> Result<Self, StoreError> {
        let stream_id = StreamId::new(&r.stream_id).map_err(|_| StoreError::Corrupt)?;
        let head_seq = u64::try_from(r.head_seq)
            .ok()
            .and_then(|n| Seq::new(n).ok())
            .ok_or(StoreError::Corrupt)?;
        let head_hash = <[u8; 32]>::try_from(r.head_hash.as_slice())
            .map(Hash32::from_bytes)
            .map_err(|_| StoreError::Corrupt)?;
        Ok(Self {
            stream_id,
            head_seq,
            head_hash,
        })
    }
}

/// A `schema_meta` value as a `u32` (the epoch) or an `i64` (a time); anything else is `Corrupt`.
fn parsed<T: std::str::FromStr>(v: Option<String>) -> Result<Option<T>, StoreError> {
    v.map(|s| s.parse().map_err(|_| StoreError::Corrupt))
        .transpose()
}

#[async_trait]
impl CheckpointHeadRepo for SqliteStore {
    async fn all(&self, org: &OrgId) -> Result<Vec<CheckpointRef>, StoreError> {
        let org = org.as_str();
        let rows = sqlx::query_as!(
            Row,
            "SELECT stream_id, head_seq, head_hash FROM ledger_checkpoint_heads
             WHERE org_id = ?1 ORDER BY stream_id",
            org,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        // One bad row fails the whole read: evidence is never skipped silently.
        rows.into_iter().map(CheckpointRef::try_from).collect()
    }

    async fn save(
        &self,
        org: &OrgId,
        heads: &[CheckpointRef],
        at: TimestampMs,
    ) -> Result<(), StoreError> {
        let mut seen = BTreeSet::new();
        if !heads.iter().all(|h| seen.insert(&h.stream_id)) {
            return Err(StoreError::Constraint("ledger_checkpoint_heads"));
        }
        let (org, at) = (org.as_str(), at.as_millis());
        let mut tx = begin(&self.state).await?;
        for head in heads {
            let stream = head.stream_id.as_str();
            let seq = i64::try_from(head.head_seq.get()).map_err(|_| StoreError::Corrupt)?;
            let hash = head.head_hash.as_bytes().as_slice();
            sqlx::query!(
                "INSERT INTO ledger_checkpoint_heads (org_id, stream_id, head_seq, head_hash, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (org_id, stream_id) DO UPDATE SET
                   head_seq = excluded.head_seq,
                   head_hash = excluded.head_hash,
                   updated_at = excluded.updated_at",
                org,
                stream,
                seq,
                hash,
                at,
            )
            .execute(&mut *tx)
            .await
            .map_err(constraint("ledger_checkpoint_heads"))?;
        }
        commit(tx).await
    }

    async fn saved(&self, org: &OrgId) -> Result<SavedHeads, StoreError> {
        let (org, key) = (org.as_str(), MetaKey::CheckpointHeadsEpoch.as_str());
        // One read transaction: the rows and their epoch come from one snapshot.
        let mut tx = self.state.reader().begin().await.map_err(db_error)?;
        let rows = sqlx::query_as!(
            Row,
            "SELECT stream_id, head_seq, head_hash FROM ledger_checkpoint_heads
             WHERE org_id = ?1 ORDER BY stream_id",
            org,
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(db_error)?;
        let epoch = sqlx::query_scalar!("SELECT value FROM schema_meta WHERE key = ?1", key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
        tx.commit().await.map_err(db_error)?;
        let heads = rows
            .into_iter()
            .map(CheckpointRef::try_from)
            .collect::<Result<_, _>>()?;
        Ok(SavedHeads {
            epoch: parsed(epoch)?,
            heads,
        })
    }

    async fn replace_all(
        &self,
        org: &OrgId,
        epoch: u32,
        heads: &[CheckpointRef],
        at: TimestampMs,
    ) -> Result<(), StoreError> {
        let mut seen = BTreeSet::new();
        if !heads.iter().all(|h| seen.insert(&h.stream_id)) {
            return Err(StoreError::Constraint("ledger_checkpoint_heads"));
        }
        let (org, at) = (org.as_str(), at.as_millis());
        let flag_key = MetaKey::LedgerRollback.as_str();
        let mut tx = begin(&self.state).await?;
        // Never while a rollback is suspected: the evidence must not be lowered.
        let flag = sqlx::query_scalar!("SELECT value FROM schema_meta WHERE key = ?1", flag_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
        if flag.is_some() {
            return Err(StoreError::Constraint("ledger_rollback_suspected"));
        }
        sqlx::query!("DELETE FROM ledger_checkpoint_heads WHERE org_id = ?1", org)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        for head in heads {
            let stream = head.stream_id.as_str();
            let seq = i64::try_from(head.head_seq.get()).map_err(|_| StoreError::Corrupt)?;
            let hash = head.head_hash.as_bytes().as_slice();
            sqlx::query!(
                "INSERT INTO ledger_checkpoint_heads (org_id, stream_id, head_seq, head_hash, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                org,
                stream,
                seq,
                hash,
                at,
            )
            .execute(&mut *tx)
            .await
            .map_err(constraint("ledger_checkpoint_heads"))?;
        }
        let (key, value) = (MetaKey::CheckpointHeadsEpoch.as_str(), epoch.to_string());
        sqlx::query!(
            "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            key,
            value
        )
        .execute(&mut *tx)
        .await
        .map_err(constraint("schema_meta"))?;
        commit(tx).await
    }

    async fn accept_heads(
        &self,
        org: &OrgId,
        epoch: u32,
        heads: &[CheckpointRef],
        at: TimestampMs,
    ) -> Result<(), StoreError> {
        let mut seen = BTreeSet::new();
        if !heads.iter().all(|h| seen.insert(&h.stream_id)) {
            return Err(StoreError::Constraint("ledger_checkpoint_heads"));
        }
        let (org, at) = (org.as_str(), at.as_millis());
        let flag_key = MetaKey::LedgerRollback.as_str();
        let mut tx = begin(&self.state).await?;
        // Only a flagged rollback is accepted: the check is inside the transaction that clears it.
        let flag = sqlx::query_scalar!("SELECT value FROM schema_meta WHERE key = ?1", flag_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_error)?;
        if flag.is_none() {
            return Err(StoreError::Constraint("ledger_rollback_not_suspected"));
        }
        sqlx::query!("DELETE FROM ledger_checkpoint_heads WHERE org_id = ?1", org)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        for head in heads {
            let stream = head.stream_id.as_str();
            let seq = i64::try_from(head.head_seq.get()).map_err(|_| StoreError::Corrupt)?;
            let hash = head.head_hash.as_bytes().as_slice();
            sqlx::query!(
                "INSERT INTO ledger_checkpoint_heads (org_id, stream_id, head_seq, head_hash, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                org,
                stream,
                seq,
                hash,
                at,
            )
            .execute(&mut *tx)
            .await
            .map_err(constraint("ledger_checkpoint_heads"))?;
        }
        let (key, value) = (MetaKey::CheckpointHeadsEpoch.as_str(), epoch.to_string());
        sqlx::query!(
            "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            key,
            value
        )
        .execute(&mut *tx)
        .await
        .map_err(constraint("schema_meta"))?;
        // Last, in the same transaction: the flag goes only with the heads that replace the evidence.
        sqlx::query!("DELETE FROM schema_meta WHERE key = ?1", flag_key)
            .execute(&mut *tx)
            .await
            .map_err(db_error)?;
        commit(tx).await
    }

    async fn mark_rollback_suspected(&self, at: TimestampMs) -> Result<(), StoreError> {
        let (key, value) = (MetaKey::LedgerRollback.as_str(), at.as_millis().to_string());
        // The first time is kept: a later suspicion never moves it.
        sqlx::query!(
            "INSERT INTO schema_meta (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO NOTHING",
            key,
            value
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        Ok(())
    }

    async fn rollback_suspected(&self) -> Result<Option<TimestampMs>, StoreError> {
        let key = MetaKey::LedgerRollback.as_str();
        let value = sqlx::query_scalar!("SELECT value FROM schema_meta WHERE key = ?1", key)
            .fetch_optional(self.state.reader())
            .await
            .map_err(db_error)?;
        Ok(parsed::<i64>(value)?.map(TimestampMs::from_millis))
    }
}
