//! Start-up checks (design/04 §3.7 steps 2–5; LED-018, SEC-007), run by `fortd` (M08i) before
//! the writer starts. Any doubt about `ledger.db` refuses (`Err`): `quick_check`, data without
//! `ledger_meta`, a recent chain that does not re-hash or link, a stored head that disagrees
//! with its entries, a last checkpoint that is missing, does not verify or does not name this
//! ledger, epoch, stream and row, and a key file that is not a current `ledger_keys` row.
//! `EntryCore` has no ledger id: entries are bound to this ledger only by the checkpoint body
//! (which pins the chain up to its head) and by seq 1's genesis `prev_hash` (LED-008), so a
//! stream without a checkpoint is verified from seq 1, whatever `verify_entries` says.
//! A `ledger.db` behind the heads saved in `state.db` does not refuse (owner decision D3 on
//! PR #110): [`StartupReport::healthy`] fails and the report carries the
//! `ledger_rollback_suspected` record for the caller to seal once the writer runs.

use fort_core::ledger::payload::{
    CheckpointBody, EntryBody, LedgerRollbackSuspected, RollbackStream,
};
use fort_core::ledger::{
    Actor, CheckpointRef, Hash32, LedgerError, LedgerRecord, Seq, StreamId, StreamRef, TimestampMs,
    U53,
};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{Checkpoint, LedgerKey as KeyRow, LedgerMeta, StreamSummary};

use crate::export::pages;
use crate::keys::LedgerKey;
use crate::retention::verified_checkpoint;
pub use crate::startup_heads::{HeadsCheck, saved_heads_check};
use crate::{hash, seal};

/// What kind of start this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bootstrap {
    /// No `ledger_meta`, no entries and no keys: the caller creates `ledger_meta`.
    FirstStart,
    /// `ledger_meta` exists but the signing key was never introduced (a crash between the two,
    /// design/04 §3.4): no checkpoint exists yet, and the caller introduces the key again.
    KeyPending,
    /// A keyed ledger.
    Running,
}

/// The result of checks that passed.
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupReport {
    /// What kind of start this is.
    pub bootstrap: Bootstrap,
    /// Streams of `ledger.db` behind the heads saved in `state.db` (SEC-007).
    pub rollback: Vec<RollbackStream>,
}

impl StartupReport {
    /// False while a rollback is suspected (the `doctor` flag).
    pub fn healthy(&self) -> bool {
        self.rollback.is_empty()
    }

    /// The `system` record `ledger_rollback_suspected` the caller seals with `record_durable`
    /// once the writer runs; `None` when no rollback is suspected.
    pub fn rollback_record(&self, now: TimestampMs) -> Result<Option<LedgerRecord>, LedgerError> {
        if self.rollback.is_empty() {
            return Ok(None);
        }
        let body = EntryBody::LedgerRollbackSuspected(LedgerRollbackSuspected {
            streams: self.rollback.clone(),
        });
        LedgerRecord::new(StreamRef::System, now, Actor::System {}, None, body, None).map(Some)
    }
}

/// Why `fortd` must not become ready (LED-018). Every case refuses.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StartupError {
    /// `ledger.db` failed `quick_check`.
    #[error("ledger.db failed its integrity check")]
    QuickCheck,
    /// `ledger.db` holds entries or keys but no `ledger_meta`.
    #[error("ledger.db has data but no ledger_meta")]
    NoMeta,
    /// An entry does not re-hash, link or follow its predecessor.
    #[error("stream {stream} fails its chain at seq {seq}")]
    Chain {
        /// The stream.
        stream: StreamId,
        /// The first bad seq.
        seq: Seq,
    },
    /// The stored head disagrees with the stream's entries.
    #[error("stream {stream}'s stored head disagrees with its entries")]
    Head {
        /// The stream.
        stream: StreamId,
    },
    /// The last checkpoint does not verify, or does not name this ledger, stream and row.
    #[error("stream {stream}'s last checkpoint does not verify")]
    Checkpoint {
        /// The stream.
        stream: StreamId,
    },
    /// The key file is not a current `ledger_keys` row, or checkpoints exist without any key.
    #[error("the ledger key does not match ledger_keys")]
    KeyMismatch,
    /// `ledger.db` could not be read.
    #[error("ledger storage error")]
    Storage,
}

/// What every stream check needs.
struct Ctx<'a> {
    repo: &'a dyn LedgerRepo,
    meta: LedgerMeta,
    keys: &'a [KeyRow],
    verify_entries: u32,
}

/// Runs the start-up checks against the checkpoint heads `saved` in `state.db`.
pub async fn startup_check(
    repo: &dyn LedgerRepo,
    key: &LedgerKey,
    verify_entries: u32,
    saved: &[CheckpointRef],
) -> Result<StartupReport, StartupError> {
    match repo.quick_check().await {
        Ok(()) => {}
        Err(StoreError::Corrupt) => return Err(StartupError::QuickCheck),
        Err(_) => return Err(StartupError::Storage),
    }
    let streams = repo.streams().await.map_err(storage)?;
    // A snapshot holds a reader until dropped (the pool may have one): release it at once.
    let snap = repo.snapshot().await.map_err(storage)?;
    let keys = snap.keys().await.map_err(storage)?;
    drop(snap);
    let meta = match repo.meta().await {
        Ok(m) => m,
        Err(StoreError::NotFound) if streams.is_empty() && keys.is_empty() => {
            let rollback = rollback(repo, &streams, saved).await?;
            let bootstrap = Bootstrap::FirstStart;
            return Ok(StartupReport {
                bootstrap,
                rollback,
            });
        }
        Err(StoreError::NotFound) => return Err(StartupError::NoMeta),
        Err(_) => return Err(StartupError::Storage),
    };
    let last = repo.last_checkpoints().await.map_err(storage)?;
    // No checkpoint can be signed before the key is introduced (design/04 §3.4).
    let bootstrap = match (keys.is_empty(), last.is_empty()) {
        (true, true) => Bootstrap::KeyPending,
        (true, false) => return Err(StartupError::KeyMismatch),
        (false, _) => Bootstrap::Running,
    };
    if let Some(c) = last
        .iter()
        .find(|c| !streams.iter().any(|s| s.stream_id == c.stream_id))
    {
        let stream = c.stream_id.clone();
        return Err(StartupError::Checkpoint { stream });
    }
    let ctx = Ctx {
        repo,
        meta,
        keys: &keys,
        verify_entries,
    };
    for s in &streams {
        check_stream(&ctx, s, last.iter().find(|c| c.stream_id == s.stream_id)).await?;
    }
    if bootstrap == Bootstrap::Running && !current_key(&keys, key) {
        return Err(StartupError::KeyMismatch);
    }
    let rollback = rollback(repo, &streams, saved).await?;
    Ok(StartupReport {
        bootstrap,
        rollback,
    })
}

/// The last checkpoint of every stream, for the caller to save in `state.db` (SEC-007).
pub async fn checkpoint_heads(repo: &dyn LedgerRepo) -> Result<Vec<CheckpointRef>, LedgerError> {
    let last = repo
        .last_checkpoints()
        .await
        .map_err(|_| LedgerError::Storage)?;
    Ok(last
        .into_iter()
        .map(|c| CheckpointRef {
            stream_id: c.stream_id,
            head_seq: c.seq,
            head_hash: c.head_hash,
        })
        .collect())
}

/// One stream: its last checkpoint, then its recent chain up to the stored head.
async fn check_stream(
    ctx: &Ctx<'_>,
    s: &StreamSummary,
    cp: Option<&Checkpoint>,
) -> Result<(), StartupError> {
    let stream = &s.stream_id;
    let head_err = || StartupError::Head {
        stream: stream.clone(),
    };
    let cp_err = || StartupError::Checkpoint {
        stream: stream.clone(),
    };
    let head = s.head.seq.ok_or_else(head_err)?;
    // A checkpoint the stream records but whose row is missing is corruption, not "none yet".
    if cp.map(|c| c.seq) != s.last_checkpoint_seq {
        return Err(cp_err());
    }
    let body = cp
        .map(|c| checked_checkpoint(ctx, s, head, c))
        .transpose()?;
    let first = s.first_seq;
    let tail = head
        .get()
        .saturating_sub(u64::from(ctx.verify_entries))
        .saturating_add(1);
    let start = match &body {
        // A checkpoint-free stream is bound to this ledger only by its genesis link.
        None if first != Seq::FIRST => return Err(chain(stream, first)),
        None => first,
        Some(b) => Seq::new(tail.min(b.seq.get()))
            .map_err(|_| cp_err())?
            .max(first),
    };
    let anchor = match &body {
        _ if start == Seq::FIRST => {
            Some(hash::genesis(&ctx.meta.ledger_id, ctx.meta.epoch, stream))
        }
        Some(b) if b.seq.next() == Some(start) => Some(b.head_hash),
        // Purge always leaves a checkpoint at or after its boundary.
        Some(b) if b.seq.next() < Some(first) => return Err(cp_err()),
        _ => None,
    };
    let cp_seq = body.as_ref().map(|b| b.seq);
    let (last, at_cp) = verify_chain(ctx, stream, (start, head), anchor, cp_seq).await?;
    if last != s.head.hash {
        return Err(head_err());
    }
    match (&body, at_cp) {
        (Some(b), Some(h)) if h != b.head_hash => Err(cp_err()),
        _ => Ok(()),
    }
}

/// The last checkpoint's signature (by the key its `key_id` names) and identity: this
/// ledger and epoch, this stream, the row's seq and head hash, at or below the head.
fn checked_checkpoint(
    ctx: &Ctx<'_>,
    s: &StreamSummary,
    head: Seq,
    row: &Checkpoint,
) -> Result<CheckpointBody, StartupError> {
    let bad = || StartupError::Checkpoint {
        stream: s.stream_id.clone(),
    };
    let signed = verified_checkpoint(row, ctx.keys, &ctx.meta);
    let signed = signed.filter(|c| c.body.stream_id == s.stream_id && c.body.seq <= head);
    Ok(signed.ok_or_else(bad)?.body)
}

/// Re-opens `start..=head` a page at a time: each entry must re-hash to its stored hash, be
/// the next seq of this stream, and link to the one before (the first to `anchor`, if known).
/// Returns the last hash and the hash at `cp_seq` when it is in range.
async fn verify_chain(
    ctx: &Ctx<'_>,
    stream: &StreamId,
    (start, head): (Seq, Seq),
    anchor: Option<Hash32>,
    cp_seq: Option<Seq>,
) -> Result<(Hash32, Option<Hash32>), StartupError> {
    let (mut prev, mut next, mut at_cp) = (anchor, Some(start), None);
    for (a, b) in pages(start, head) {
        let page = ctx.repo.range(stream, a, b).await.map_err(storage)?;
        for e in &page {
            let seq = next.ok_or_else(|| chain(stream, head))?;
            let opened = seal::open(&e.jcs).map_err(|_| chain(stream, seq))?;
            let c = &opened.core;
            let linked = prev.is_none_or(|p| p == c.prev_hash);
            if opened.hash != e.hash || c.seq != seq || &c.stream_id != stream || !linked {
                return Err(chain(stream, seq));
            }
            if cp_seq == Some(seq) {
                at_cp = Some(opened.hash);
            }
            (prev, next) = (Some(opened.hash), seq.next());
        }
    }
    match (prev, next) {
        (Some(last), Some(n)) if head.next() == Some(n) => Ok((last, at_cp)),
        (_, n) => Err(chain(stream, n.unwrap_or(head))),
    }
}

/// True when the key file is a current (not retired) `ledger_keys` row with this public key.
fn current_key(keys: &[KeyRow], key: &LedgerKey) -> bool {
    let public = key.verifying_key().to_bytes();
    keys.iter()
        .any(|k| &k.key_id == key.key_id() && k.retired_seq.is_none() && k.public_key == public)
}

/// Each saved head `ledger.db` does not hold: its stream is missing or behind, or the entry at
/// that seq has another hash (SEC-007). A purged entry is compared through the checkpoint at
/// that seq, which purge keeps.
async fn rollback(
    repo: &dyn LedgerRepo,
    streams: &[StreamSummary],
    saved: &[CheckpointRef],
) -> Result<Vec<RollbackStream>, StartupError> {
    let mut out = Vec::new();
    for c in saved {
        let s = streams.iter().find(|s| s.stream_id == c.stream_id);
        let ledger_seq = s.and_then(|s| s.head.seq);
        let held = match s {
            Some(s) if ledger_seq >= Some(c.head_seq) && c.head_seq >= s.first_seq => {
                let e = repo.range(&c.stream_id, c.head_seq, c.head_seq).await;
                e.map_err(storage)?.iter().any(|e| e.hash == c.head_hash)
            }
            Some(_) if ledger_seq >= Some(c.head_seq) => {
                let cp = repo.checkpoints(&c.stream_id, c.head_seq, c.head_seq).await;
                cp.map_err(storage)?
                    .iter()
                    .any(|r| r.head_hash == c.head_hash)
            }
            _ => false,
        };
        if held {
            continue;
        }
        let u53 = |n| U53::new(n).map_err(|_| StartupError::Storage);
        out.push(RollbackStream {
            stream_id: c.stream_id.clone(),
            state_db_seq: u53(c.head_seq.get())?,
            state_db_head: c.head_hash,
            ledger_db_seq: u53(ledger_seq.map_or(0, Seq::get))?,
        });
    }
    Ok(out)
}

fn chain(stream: &StreamId, seq: Seq) -> StartupError {
    StartupError::Chain {
        stream: stream.clone(),
        seq,
    }
}

fn storage(_: StoreError) -> StartupError {
    StartupError::Storage
}
