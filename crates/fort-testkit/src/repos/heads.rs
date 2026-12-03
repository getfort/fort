//! `CheckpointHeadRepo`: the latest checkpoint head of each ledger stream, saved in one
//! transaction as in the SQLite store (SEC-007).

use std::collections::BTreeSet;

use async_trait::async_trait;
use fort_core::OrgId;
use fort_core::ledger::CheckpointRef;
use fort_store::StoreError;
use fort_store::repos::CheckpointHeadRepo;
use fort_store::types::{MetaKey, SavedHeads, TimestampMs};

use super::FakeStore;

#[async_trait]
impl CheckpointHeadRepo for FakeStore {
    async fn all(&self, org: &OrgId) -> Result<Vec<CheckpointRef>, StoreError> {
        self.read(|s| {
            Ok(s.checkpoint_heads
                .iter()
                .filter(|((o, _), _)| o == org)
                .map(|((_, stream_id), (head_seq, head_hash, _))| CheckpointRef {
                    stream_id: stream_id.clone(),
                    head_seq: *head_seq,
                    head_hash: *head_hash,
                })
                .collect())
        })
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
        self.write(|s| {
            for h in heads {
                s.checkpoint_heads.insert(
                    (org.clone(), h.stream_id.clone()),
                    (h.head_seq, h.head_hash, at),
                );
            }
            Ok(())
        })
    }

    async fn saved(&self, org: &OrgId) -> Result<SavedHeads, StoreError> {
        // One read: the rows and their epoch come from one snapshot, as in SQLite.
        self.read(|s| {
            let heads = s
                .checkpoint_heads
                .iter()
                .filter(|((o, _), _)| o == org)
                .map(|((_, stream_id), (head_seq, head_hash, _))| CheckpointRef {
                    stream_id: stream_id.clone(),
                    head_seq: *head_seq,
                    head_hash: *head_hash,
                })
                .collect();
            let epoch = s.meta.get(MetaKey::CheckpointHeadsEpoch.as_str());
            let epoch = epoch
                .map(|v| v.parse().map_err(|_| StoreError::Corrupt))
                .transpose()?;
            Ok(SavedHeads { epoch, heads })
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
        // One lock: the flag check, the replacement and the epoch land together, as in SQLite.
        self.write(|s| {
            if s.meta.contains_key(MetaKey::LedgerRollback.as_str()) {
                return Err(StoreError::Constraint("ledger_rollback_suspected"));
            }
            s.checkpoint_heads.retain(|(o, _), _| o != org);
            for h in heads {
                s.checkpoint_heads.insert(
                    (org.clone(), h.stream_id.clone()),
                    (h.head_seq, h.head_hash, at),
                );
            }
            s.meta
                .insert(MetaKey::CheckpointHeadsEpoch.as_str(), epoch.to_string());
            Ok(())
        })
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
        // One lock: the flag check, the replacement, the epoch and the clear land together.
        self.write(|s| {
            if !s.meta.contains_key(MetaKey::LedgerRollback.as_str()) {
                return Err(StoreError::Constraint("ledger_rollback_not_suspected"));
            }
            s.checkpoint_heads.retain(|(o, _), _| o != org);
            for h in heads {
                s.checkpoint_heads.insert(
                    (org.clone(), h.stream_id.clone()),
                    (h.head_seq, h.head_hash, at),
                );
            }
            s.meta
                .insert(MetaKey::CheckpointHeadsEpoch.as_str(), epoch.to_string());
            s.meta.remove(MetaKey::LedgerRollback.as_str());
            Ok(())
        })
    }

    async fn mark_rollback_suspected(&self, at: TimestampMs) -> Result<(), StoreError> {
        self.write(|s| {
            s.meta
                .entry(MetaKey::LedgerRollback.as_str())
                .or_insert_with(|| at.as_millis().to_string());
            Ok(())
        })
    }

    async fn rollback_suspected(&self) -> Result<Option<TimestampMs>, StoreError> {
        let v = self.read(|s| Ok(s.meta.get(MetaKey::LedgerRollback.as_str()).cloned()))?;
        v.map(|v| {
            v.parse()
                .map(TimestampMs::from_millis)
                .map_err(|_| StoreError::Corrupt)
        })
        .transpose()
    }
}
