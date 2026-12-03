//! A keyed ledger over `FakeStore` for the query tests, sealed and signed with the crate's own
//! code (as the writer does, without its queues), and a repository that rewrites what reads
//! return (tampering, deleted checkpoints), logs read sizes and can append on a query.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::ledger::payload::{
    CheckpointBody, Ed25519Signature, EntryBody, PrevCheckpoint, PurgePayload,
};
use fort_core::ledger::{
    Actor, LedgerId, LedgerRecord, SealedEntry, Seq, SignedCheckpoint, StreamId, StreamRef,
    TimestampMs,
};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerKey as KeyRow, LedgerMeta,
    LedgerSnapshot, StreamHead, StreamSummary,
};
use fort_testkit::repos::FakeStore;
use serde_json::{Value, json};

use crate::keys::LedgerKey;
use crate::seal::{self, StreamHeads};
use crate::{hash, jcs, retention};

pub(crate) const T0: i64 = 1_792_659_600_000;

pub(crate) fn ledger_id() -> LedgerId {
    LedgerId::parse_upper("01JB2K6Y8Q9V3W4X5Y6Z7A8B90").unwrap()
}

pub(crate) fn system() -> StreamId {
    StreamRef::System.id()
}

pub(crate) fn agent() -> StreamId {
    StreamId::new("agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C").unwrap()
}

pub(crate) fn other() -> StreamId {
    StreamId::new("agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9D").unwrap()
}

pub(crate) fn key(n: u8) -> LedgerKey {
    LedgerKey::from_seed(&[n; 32]).unwrap()
}

pub(crate) fn seq(n: u64) -> Seq {
    Seq::new(n).unwrap()
}

/// A `loss` body.
pub(crate) fn loss(dropped: u64) -> EntryBody {
    body(
        json!({"kind": "loss", "payload": {"source": "openshell_otlp",
        "cause": "openshell_reported", "dropped": dropped}}),
    )
}

/// An `ocsf` body with OCSF `metadata.uid` `uid`.
pub(crate) fn ocsf(uid: &str) -> EntryBody {
    body(json!({"kind": "ocsf", "payload": {"origin": "supervisor",
        "routing": "record_attribute", "metadata_uid": uid, "class_uid": 4001,
        "activity_id": 6, "severity_id": 1, "time_ms": T0, "observed_ms": T0,
        "summary": {"provider": "anthropic"}, "body": "{\"class_uid\":4001,\"x\":1.5}",
        "body_sha256": "3333333333333333333333333333333333333333333333333333333333333333"}}))
}

fn body(v: Value) -> EntryBody {
    serde_json::from_value(v).unwrap()
}

pub(crate) fn key_introduced(k: &LedgerKey) -> EntryBody {
    let pk = crate::export::hex(&k.verifying_key().to_bytes());
    body(
        json!({"kind": "key_introduced", "payload": {"key_id": k.key_id().as_str(),
        "alg": "ed25519", "public_key": pk, "purpose": "checkpoint"}}),
    )
}

fn key_row(k: &LedgerKey, introduced: u64, retired: Option<u64>) -> KeyRow {
    KeyRow {
        key_id: k.key_id().clone(),
        alg: "ed25519".to_owned(),
        purpose: "checkpoint".to_owned(),
        public_key: k.verifying_key().to_bytes().to_vec(),
        introduced_seq: seq(introduced),
        retired_seq: retired.map(seq),
    }
}

/// Reads rewritten by tests: an entry or checkpoint replaced (`Some`) or removed (`None`).
#[derive(Default)]
pub(crate) struct Tamper {
    pub(crate) entries: Mutex<BTreeMap<(StreamId, Seq), Option<SealedEntry>>>,
    pub(crate) checkpoints: Mutex<BTreeMap<(StreamId, Seq), Option<Checkpoint>>>,
    /// The number of seqs each entry range read asked for.
    pub(crate) reads: Mutex<Vec<u64>>,
    /// Appended right after the next `query` is answered.
    pub(crate) on_query: Mutex<Option<AppendBatch>>,
    pub(crate) queries: Mutex<u32>,
}

impl Tamper {
    fn entries(&self, from: Seq, to: Seq, mut v: Vec<SealedEntry>) -> Vec<SealedEntry> {
        let asked = (to.get() + 1).saturating_sub(from.get());
        self.reads.lock().unwrap().push(asked);
        let edits = self.entries.lock().unwrap();
        v.retain_mut(
            |e| match edits.get(&(e.core.stream_id.clone(), e.core.seq)) {
                Some(Some(new)) => {
                    *e = new.clone();
                    true
                }
                Some(None) => false,
                None => true,
            },
        );
        v
    }

    fn checkpoints(&self, mut v: Vec<Checkpoint>) -> Vec<Checkpoint> {
        let edits = self.checkpoints.lock().unwrap();
        v.retain_mut(|c| match edits.get(&(c.stream_id.clone(), c.seq)) {
            Some(Some(new)) => {
                *c = new.clone();
                true
            }
            Some(None) => false,
            None => true,
        });
        v
    }
}

/// `FakeStore` behind [`Tamper`].
pub(crate) struct Repo {
    pub(crate) store: FakeStore,
    pub(crate) t: Arc<Tamper>,
}

struct Snap(Box<dyn LedgerSnapshot>, Arc<Tamper>);

#[async_trait]
impl LedgerSnapshot for Snap {
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.0.streams().await
    }
    async fn range(&self, s: &StreamId, a: Seq, b: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        Ok(self.1.entries(a, b, self.0.range(s, a, b).await?))
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        a: Seq,
        b: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        Ok(self.1.checkpoints(self.0.checkpoints(s, a, b).await?))
    }
    async fn keys(&self) -> Result<Vec<KeyRow>, StoreError> {
        self.0.keys().await
    }
}

#[async_trait]
impl LedgerRepo for Repo {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        self.store.meta().await
    }
    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError> {
        self.store.init_meta(m).await
    }
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        self.store.heads().await
    }
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        Ok(self.t.checkpoints(self.store.last_checkpoints().await?))
    }
    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        self.store.append_batch(b).await
    }
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        self.store.ocsf_seen(uids).await
    }
    async fn prune_ocsf_seen(&self, t: TimestampMs, n: u32) -> Result<u64, StoreError> {
        self.store.prune_ocsf_seen(t, n).await
    }
    async fn purge_prefix(
        &self,
        s: &StreamId,
        to: Seq,
        p: &SealedEntry,
    ) -> Result<u64, StoreError> {
        self.store.purge_prefix(s, to, p).await
    }
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        *self.t.queries.lock().unwrap() += 1;
        let page = self.store.query(q).await?;
        let append = self.t.on_query.lock().unwrap().take();
        if let Some(b) = append {
            self.store.append_batch(&b).await?;
        }
        Ok(page)
    }
    async fn range(&self, s: &StreamId, a: Seq, b: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        Ok(self.t.entries(a, b, self.store.range(s, a, b).await?))
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        a: Seq,
        b: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        Ok(self.t.checkpoints(self.store.checkpoints(s, a, b).await?))
    }
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.store.streams().await
    }
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        let inner = self.store.snapshot().await?;
        Ok(Box::new(Snap(inner, Arc::clone(&self.t))))
    }
    async fn quick_check(&self) -> Result<(), StoreError> {
        self.store.quick_check().await
    }
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        self.store.free_bytes().await
    }
}

/// A ledger being built. Writes collect in one batch until [`Self::commit`] (the fake copies
/// its whole state on every write).
pub(crate) struct Fx {
    pub(crate) repo: Repo,
    /// The seed byte of the key that signs checkpoints and purges.
    pub(crate) signer: u8,
    heads: StreamHeads,
    prev: BTreeMap<StreamId, PrevCheckpoint>,
    signed: BTreeMap<(StreamId, Seq), SignedCheckpoint>,
    last_purge: BTreeMap<StreamId, Seq>,
    ms: i64,
    uids: u64,
    batch: AppendBatch,
}

impl Fx {
    /// `system` seq 1 introduces `key(1)`, which signs, and is checkpointed (as the writer
    /// does), so the key history is authenticated.
    pub(crate) async fn new() -> Self {
        let mut fx = Self::empty(1).await;
        fx.push(&system(), key_introduced(&key(1)));
        fx.batch.keys.push(key_row(&key(1), 1, None));
        fx.checkpoint(&system());
        fx.commit().await;
        fx
    }

    /// `system`: seq 1 introduces `key(1)`, seq 2 `key(2)`, seq 3 retires `key(1)`; `key(2)`
    /// signs, and a checkpoint covers the history.
    pub(crate) async fn rotated() -> Self {
        Self::rotate(true).await
    }

    /// [`Self::rotated`] with no `system` checkpoint: the history is an uncovered tail.
    pub(crate) async fn rotated_uncovered() -> Self {
        Self::rotate(false).await
    }

    async fn rotate(covered: bool) -> Self {
        let mut fx = Self::empty(2).await;
        fx.push(&system(), key_introduced(&key(1)));
        fx.push(&system(), key_introduced(&key(2)));
        let retired = json!({"kind": "key_retired", "payload": {
            "key_id": key(1).key_id().as_str(), "successor_key_id": key(2).key_id().as_str()}});
        fx.push(&system(), body(retired));
        fx.batch.keys = vec![key_row(&key(1), 1, Some(3)), key_row(&key(2), 2, None)];
        if covered {
            fx.checkpoint(&system());
        }
        fx.commit().await;
        fx
    }

    async fn empty(signer: u8) -> Self {
        let repo = Repo {
            store: FakeStore::new(),
            t: Arc::new(Tamper::default()),
        };
        let meta = LedgerMeta {
            ledger_id: ledger_id(),
            epoch: 1,
            created_at: TimestampMs::from_millis(T0),
        };
        repo.store.init_meta(&meta).await.unwrap();
        Self {
            repo,
            signer,
            heads: StreamHeads::new(ledger_id(), 1),
            prev: BTreeMap::new(),
            signed: BTreeMap::new(),
            last_purge: BTreeMap::new(),
            ms: 0,
            uids: 0,
            batch: AppendBatch::default(),
        }
    }

    /// The next time, 1 ms on.
    pub(crate) fn now(&mut self) -> TimestampMs {
        self.ms += 1;
        TimestampMs::from_millis(T0 + self.ms)
    }

    /// Moves the clock by `ms` (negative: back).
    pub(crate) fn step(&mut self, ms: i64) {
        self.ms += ms;
    }

    /// Seals `body` as the next entry of `stream`.
    pub(crate) fn push(&mut self, stream: &StreamId, body: EntryBody) -> Seq {
        let e = self.seal(stream, body);
        let at = e.core.seq;
        self.batch.entries.push((e, None));
        at
    }

    /// Seals without storing (for an append the store does later).
    pub(crate) fn seal(&mut self, stream: &StreamId, body: EntryBody) -> SealedEntry {
        let actor = match (StreamRef::from(stream), &body) {
            (StreamRef::System, _) | (_, EntryBody::Purge(_)) => Actor::System {},
            _ => Actor::Runtime {},
        };
        let ts = self.now();
        let rec = LedgerRecord::new(StreamRef::from(stream), ts, actor, None, body, None);
        seal::seal(&mut self.heads, rec.unwrap()).unwrap().0
    }

    /// `n` `ocsf` entries, each with its own uid (nothing to report about them).
    pub(crate) fn add(&mut self, stream: &StreamId, n: u64) {
        for _ in 0..n {
            self.uids += 1;
            let uid = format!("u{}", self.uids);
            self.push(stream, ocsf(&uid));
        }
    }

    /// A checkpoint of `stream`'s head, signed by the fixture's key.
    pub(crate) fn checkpoint(&mut self, stream: &StreamId) -> Seq {
        self.checkpoint_by(stream, &key(self.signer), |_| {})
    }

    /// A checkpoint of the head signed by `k`, its body edited before signing. The row keeps
    /// the head's seq.
    pub(crate) fn checkpoint_by(
        &mut self,
        stream: &StreamId,
        k: &LedgerKey,
        edit: impl FnOnce(&mut CheckpointBody),
    ) -> Seq {
        let head = *self.heads.get(stream).unwrap();
        let ts = self.now();
        let mut body = CheckpointBody {
            v: 1,
            ledger_id: ledger_id(),
            epoch: 1,
            stream_id: stream.clone(),
            seq: head.seq,
            head_hash: head.hash,
            ts,
            key_id: k.key_id().clone(),
            prev_checkpoint: self.prev.get(stream).cloned(),
        };
        edit(&mut body);
        let digest = hash::checkpoint_digest(&body).unwrap();
        let signed = k.sign_checkpoint(body).unwrap();
        self.batch.checkpoints.push(Checkpoint {
            stream_id: stream.clone(),
            seq: head.seq,
            head_hash: head.hash,
            checkpoint_jcs: jcs::to_vec(&signed.body).unwrap(),
            signature: unhex(signed.signature.as_str()),
            key_id: k.key_id().clone(),
            ts,
        });
        let link = PrevCheckpoint {
            seq: head.seq,
            digest,
        };
        self.prev.insert(stream.clone(), link);
        self.signed.insert((stream.clone(), head.seq), signed);
        head.seq
    }

    /// Stores what was sealed since the last commit.
    pub(crate) async fn commit(&mut self) {
        let b = std::mem::take(&mut self.batch);
        self.repo.store.append_batch(&b).await.unwrap();
    }

    /// Purges `stream`'s prefix up to its checkpoint at `to` (retention's payload, signed by
    /// the fixture's key); returns the purge entry's seq.
    pub(crate) async fn purge(&mut self, stream: &StreamId, to: Seq) -> Seq {
        let prior = self.last_purge.get(stream).copied();
        self.purge_with(stream, to, prior, |_| {}, true).await
    }

    /// [`Self::purge`] naming `prior`, with `edit` applied to the payload, then signed again
    /// when `sign` (else its signature no longer verifies).
    pub(crate) async fn purge_with(
        &mut self,
        stream: &StreamId,
        to: Seq,
        prior: Option<Seq>,
        edit: impl FnOnce(&mut PurgePayload),
        sign: bool,
    ) -> Seq {
        self.commit().await;
        let first = self.first(stream).await;
        let mut p = self.purge_payload(stream, to, first, prior);
        edit(&mut p);
        if sign {
            resign(&mut p, &key(self.signer));
        } else {
            p.signature = Ed25519Signature::new("ab".repeat(64)).unwrap();
        }
        let e = self.seal(stream, EntryBody::Purge(p));
        // A function value, for the LED-002 source scan (see `Repo`).
        let purge = <FakeStore as LedgerRepo>::purge_prefix;
        purge(&self.repo.store, stream, to, &e).await.unwrap();
        self.last_purge.insert(stream.clone(), e.core.seq);
        e.core.seq
    }

    /// A signed purge entry of `[1, boundary]` appended without deleting anything (a forged
    /// purge whose boundary is still stored).
    pub(crate) fn forged_purge(&mut self, stream: &StreamId, boundary: Seq) -> Seq {
        let p = self.purge_payload(stream, boundary, Seq::FIRST, None);
        self.push(stream, EntryBody::Purge(p))
    }

    fn purge_payload(
        &self,
        stream: &StreamId,
        to: Seq,
        first: Seq,
        prior: Option<Seq>,
    ) -> PurgePayload {
        let boundary = self.signed[&(stream.clone(), to)].clone();
        let hash = boundary.body.head_hash;
        let k = key(self.signer);
        retention::purge_payload(&k, boundary, hash, first, prior, 30).unwrap()
    }

    pub(crate) async fn first(&self, stream: &StreamId) -> Seq {
        let all = self.repo.store.streams().await.unwrap();
        all.iter()
            .find(|s| &s.stream_id == stream)
            .unwrap()
            .first_seq
    }

    /// The stored entry at `seq`.
    pub(crate) async fn entry(&self, stream: &StreamId, at: Seq) -> SealedEntry {
        let v = self.repo.store.range(stream, at, at).await.unwrap();
        v.into_iter().next().unwrap()
    }

    /// Reads return the entry at `at` with `edit` applied to its JSON and its stored hash
    /// kept: it still parses, and no longer hashes to what it claims.
    pub(crate) async fn tamper(&self, stream: &StreamId, at: Seq, edit: impl FnOnce(&mut Value)) {
        let e = self.entry(stream, at).await;
        let mut v: Value = serde_json::from_slice(&e.jcs).unwrap();
        edit(&mut v);
        let bytes = jcs::to_vec(&v).unwrap();
        let mut forged = seal::open(&bytes).unwrap();
        forged.hash = e.hash;
        let mut edits = self.repo.t.entries.lock().unwrap();
        edits.insert((stream.clone(), at), Some(forged));
    }

    /// Reads no longer return the checkpoint at `at`.
    pub(crate) fn drop_checkpoint(&self, stream: &StreamId, at: Seq) {
        let mut edits = self.repo.t.checkpoints.lock().unwrap();
        edits.insert((stream.clone(), at), None);
    }

    /// Reads return the stored checkpoint row at `at` with `edit` applied.
    pub(crate) async fn forge_checkpoint(
        &self,
        stream: &StreamId,
        at: Seq,
        edit: impl FnOnce(&mut Checkpoint),
    ) {
        let rows = self.repo.store.checkpoints(stream, at, at).await.unwrap();
        let mut row = rows.into_iter().next().unwrap();
        edit(&mut row);
        let mut edits = self.repo.t.checkpoints.lock().unwrap();
        edits.insert((stream.clone(), at), Some(row));
    }

    /// Reads return entries `at..=head` rewritten: `at` edited, every later one re-chained,
    /// each with its hash recomputed (a consistent forged suffix).
    pub(crate) async fn rewrite_from(&self, stream: &StreamId, at: Seq, edit: impl Fn(&mut Value)) {
        let head = self.heads.get(stream).unwrap().seq;
        let stored = self.repo.store.range(stream, at, head).await.unwrap();
        let mut prev = None;
        let mut edits = self.repo.t.entries.lock().unwrap();
        for e in stored {
            let mut v: Value = serde_json::from_slice(&e.jcs).unwrap();
            if e.core.seq == at {
                edit(&mut v);
            }
            if let Some(h) = prev {
                v["prev_hash"] = Value::String(format!("{h}"));
            }
            let forged = seal::open(&jcs::to_vec(&v).unwrap()).unwrap();
            prev = Some(forged.hash);
            edits.insert((stream.clone(), e.core.seq), Some(forged));
        }
    }
}

/// Signs `p` again with `k`, as retention does.
fn resign(p: &mut PurgePayload, k: &LedgerKey) {
    let mut v = serde_json::to_value(&*p).unwrap();
    v.as_object_mut().unwrap().remove("signature");
    p.signature = k
        .sign_tagged(hash::TAG_PURGE, &jcs::to_vec(&v).unwrap())
        .unwrap();
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}
