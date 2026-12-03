//! `LedgerRepo` over `ledger.db`'s tables: per-stream `seq` is gapless and chained (LED-001,
//! LED-010), a stored `source_ref` is skipped (LED-017), and entries and checkpoints are never
//! updated (LED-002). Queries are in `ledger_query`.

use async_trait::async_trait;
use fort_core::OrgId;
use fort_core::ledger::{SealedEntry, Seq, StreamId};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerKey, LedgerMeta,
    LedgerSnapshot, StreamHead, StreamSummary, TimestampMs,
};

use super::{FakeStore, LedgerTables, StreamRow};

/// What `free_bytes` reports unless a test sets it.
const DEFAULT_FREE_BYTES: u64 = 1 << 40;

impl LedgerTables {
    /// Appends one entry at its stream's head (else `entries_gapless`).
    fn append(&mut self, e: &SealedEntry) -> Result<(), StoreError> {
        let stream = &e.core.stream_id;
        let head = self.streams.get(stream).and_then(|s| s.head);
        let (want_seq, chained) = match head {
            Some((seq, hash, _)) => (seq.next(), e.core.prev_hash == hash),
            // A new stream starts at 1; its genesis `prev_hash` is the writer's.
            None => (Seq::new(1).ok(), true),
        };
        if Some(e.core.seq) != want_seq || !chained {
            return Err(StoreError::Constraint("entries_gapless"));
        }
        let row = self.streams.entry(stream.clone()).or_insert(StreamRow {
            org: OrgId::default(),
            first_seq: e.core.seq,
            head: None,
            created: e.core.ts,
        });
        row.head = Some((e.core.seq, e.hash, e.core.ts));
        self.entries
            .insert((stream.clone(), e.core.seq), (e.clone(), None));
        Ok(())
    }

    fn append_batch(&mut self, b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        let mut out = AppendOutcome::default();
        for (e, source) in &b.entries {
            if let Some(r) = source
                && self.source_refs.contains(r)
            {
                out.skipped.push(r.clone());
                continue;
            }
            self.append(e)?;
            if let Some(r) = source {
                self.source_refs.insert(r.clone());
                if let Some(slot) = self
                    .entries
                    .get_mut(&(e.core.stream_id.clone(), e.core.seq))
                {
                    slot.1 = Some(r.clone());
                }
            }
            out.appended = out.appended.saturating_add(1);
        }
        for (uid, at) in &b.ocsf_seen {
            self.ocsf_seen.insert(uid.clone(), *at);
        }
        for c in &b.checkpoints {
            let key = (c.stream_id.clone(), c.seq);
            if self.checkpoints.contains_key(&key) {
                return Err(StoreError::Constraint("checkpoints_pkey"));
            }
            self.checkpoints.insert(key, c.clone());
        }
        for k in &b.keys {
            if self.keys.iter().any(|x| x.key_id == k.key_id) {
                return Err(StoreError::Constraint("ledger_keys_pkey"));
            }
            self.keys.push(k.clone());
        }
        Ok(out)
    }

    fn purge_prefix(
        &mut self,
        s: &StreamId,
        to: Seq,
        purge: &SealedEntry,
    ) -> Result<u64, StoreError> {
        let row = self.streams.get(s).ok_or(StoreError::NotFound)?;
        let (head, first) = (row.head.map(|h| h.0), row.first_seq);
        let covered = self
            .checkpoints
            .keys()
            .any(|(cs, seq)| cs == s && *seq >= to);
        if head.is_none_or(|h| to >= h) || to < first || !covered {
            return Err(StoreError::Constraint("purge_boundary"));
        }
        if &purge.core.stream_id != s {
            return Err(StoreError::Constraint("entries_gapless"));
        }
        self.append(purge)?;
        let doomed: Vec<_> = self
            .entries
            .range((s.clone(), first)..=(s.clone(), to))
            .map(|(k, _)| k.clone())
            .collect();
        for k in &doomed {
            // `entries_source_ref` is an index on `entries`: a purged key is free again.
            if let Some((_, Some(r))) = self.entries.remove(k) {
                self.source_refs.remove(&r);
            }
        }
        if let (Some(row), Some(next)) = (self.streams.get_mut(s), to.next()) {
            row.first_seq = next;
        }
        Ok(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
    }

    pub(crate) fn range(&self, s: &StreamId, from: Seq, to: Seq) -> Vec<SealedEntry> {
        if from > to {
            return vec![];
        }
        let rows = self.entries.range((s.clone(), from)..=(s.clone(), to));
        rows.map(|(_, (e, _))| e.clone()).collect()
    }

    fn checkpoint_range(&self, s: &StreamId, from: Seq, to: Seq) -> Vec<Checkpoint> {
        if from > to {
            return vec![];
        }
        let rows = self.checkpoints.range((s.clone(), from)..=(s.clone(), to));
        rows.map(|(_, c)| c.clone()).collect()
    }

    fn summaries(&self) -> Vec<StreamSummary> {
        self.streams
            .iter()
            .filter_map(|(id, row)| {
                let (seq, hash, ts) = row.head?;
                let last_checkpoint_seq = self
                    .checkpoints
                    .keys()
                    .filter(|(cs, _)| cs == id)
                    .map(|(_, seq)| *seq)
                    .max();
                Some(StreamSummary {
                    stream_id: id.clone(),
                    org_id: row.org.clone(),
                    first_seq: row.first_seq,
                    head: StreamHead {
                        stream_id: id.clone(),
                        seq: Some(seq),
                        hash,
                        ts,
                    },
                    last_checkpoint_seq,
                    created_ts: row.created,
                })
            })
            .collect()
    }

    /// Every stream's entries are contiguous from `first_seq` and chained.
    fn consistent(&self) -> bool {
        self.streams.iter().all(|(id, row)| {
            let Some((head, hash, _)) = row.head else {
                return false;
            };
            let entries = self.range(id, row.first_seq, head);
            let chained = entries.windows(2).all(|w| match w {
                [a, b] => b.core.prev_hash == a.hash && a.core.seq.next() == Some(b.core.seq),
                _ => false,
            });
            chained
                && entries
                    .last()
                    .is_some_and(|e| e.hash == hash && e.core.seq == head)
        })
    }
}

impl FakeStore {
    /// What `LedgerRepo::free_bytes` reports from now on (disk watermark tests).
    pub fn set_ledger_free_bytes(&self, bytes: u64) {
        if let Ok(mut s) = self.state.lock() {
            s.ledger.free_bytes = Some(bytes);
        }
    }
}

/// A copy of `ledger.db` taken in one read.
struct FakeSnapshot(LedgerTables);

#[async_trait]
impl LedgerSnapshot for FakeSnapshot {
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        Ok(self.0.summaries())
    }

    async fn range(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<SealedEntry>, StoreError> {
        Ok(self.0.range(s, from, to))
    }

    async fn checkpoints(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        Ok(self.0.checkpoint_range(s, from, to))
    }

    async fn keys(&self) -> Result<Vec<LedgerKey>, StoreError> {
        Ok(self.0.keys.clone())
    }
}

#[async_trait]
impl LedgerRepo for FakeStore {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        self.read(|s| s.ledger.meta.clone().ok_or(StoreError::NotFound))
    }

    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError> {
        self.write(|s| {
            if s.ledger.meta.is_some() {
                return Err(StoreError::Conflict);
            }
            s.ledger.meta = Some(m.clone());
            Ok(())
        })
    }

    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        self.read(|s| Ok(s.ledger.summaries().into_iter().map(|x| x.head).collect()))
    }

    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        self.read(|s| {
            let mut last = std::collections::BTreeMap::<&StreamId, &Checkpoint>::new();
            for ((stream, _), c) in &s.ledger.checkpoints {
                last.insert(stream, c);
            }
            Ok(last.into_values().cloned().collect())
        })
    }

    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        self.write(|s| s.ledger.append_batch(b))
    }

    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        self.read(|s| {
            let seen = uids.iter().filter(|u| s.ledger.ocsf_seen.contains_key(*u));
            Ok(seen.cloned().collect())
        })
    }

    async fn prune_ocsf_seen(
        &self,
        older_than: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.write(|s| {
            let doomed: Vec<String> = s
                .ledger
                .ocsf_seen
                .iter()
                .filter(|(_, at)| **at < older_than)
                .map(|(uid, _)| uid.clone())
                .take(usize::try_from(limit).unwrap_or(usize::MAX))
                .collect();
            for uid in &doomed {
                s.ledger.ocsf_seen.remove(uid);
            }
            Ok(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
        })
    }

    async fn purge_prefix(
        &self,
        s: &StreamId,
        to: Seq,
        purge: &SealedEntry,
    ) -> Result<u64, StoreError> {
        self.write(|st| st.ledger.purge_prefix(s, to, purge))
    }

    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        self.read(|s| s.ledger.query(q))
    }

    async fn range(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<SealedEntry>, StoreError> {
        self.read(|st| Ok(st.ledger.range(s, from, to)))
    }

    async fn checkpoints(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        self.read(|st| Ok(st.ledger.checkpoint_range(s, from, to)))
    }

    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.read(|s| Ok(s.ledger.summaries()))
    }

    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        self.read(|s| Ok(Box::new(FakeSnapshot(s.ledger.clone())) as Box<dyn LedgerSnapshot>))
    }

    async fn quick_check(&self) -> Result<(), StoreError> {
        self.read(|s| {
            if s.ledger.consistent() {
                Ok(())
            } else {
                Err(StoreError::Corrupt)
            }
        })
    }

    async fn free_bytes(&self) -> Result<u64, StoreError> {
        self.read(|s| Ok(s.ledger.free_bytes.unwrap_or(DEFAULT_FREE_BYTES)))
    }
}

#[cfg(test)]
#[path = "ledger_tests.rs"]
mod tests;
