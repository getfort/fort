//! Retention purge (design/04 §3.8; LED-002, LED-016), off by default (`max_age_days = 0`,
//! \[decision\] O6); no API or CLI starts one. Each run picks, per stream, the newest checkpoint
//! signed before the cutoff, below the head and within `max_delete_per_run`, and has the single
//! writer (LED-010) seal a signed `purge` entry and delete the prefix in one transaction.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use fort_config::ledger::LedgerRetention;
use fort_core::Clock;
use fort_core::ledger::payload::{
    CheckpointBody, Ed25519Signature, PriorPurge, PurgeBoundary, PurgePayload, Retention, SeqRange,
};
use fort_core::ledger::{
    EntryRef, Hash32, LedgerError, Seq, SignedCheckpoint, StreamId, TimestampMs, U53,
};
use fort_store::repos::LedgerRepo;
use fort_store::types::{Checkpoint, LedgerKey as KeyRow, LedgerMeta, StreamSummary};
use tokio::task::JoinHandle;

use crate::export::{hex, newest_before};
use crate::keys::{self, LedgerKey};
use crate::writer::LedgerWriter;
use crate::{hash, jcs};

/// The first run waits this long after start (design/04 §3.8).
pub const FIRST_RUN_DELAY: Duration = Duration::from_mins(10);
/// How long one stream's purge may take in the writer (its barrier included).
const PURGE_TIMEOUT: Duration = Duration::from_mins(5);
const DAY: Duration = Duration::from_hours(24);

/// A purge the writer committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Purged {
    /// The last deleted seq: the boundary checkpoint's.
    pub to: Seq,
    /// Entries deleted.
    pub entries_deleted: u64,
    /// The `purge` entry.
    pub entry: EntryRef,
}

/// What one run did to one stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PurgeOutcome {
    /// Nothing old enough to delete.
    Nothing(StreamId),
    /// A prefix was deleted.
    Purged(Purged),
    /// The purge failed; nothing was deleted and the next run tries again.
    Failed {
        /// The stream.
        stream_id: StreamId,
        /// Why.
        error: LedgerError,
    },
}

/// Starts the retention job. With `max_age_days == 0` it ends at once and never purges.
/// Otherwise it waits [`FIRST_RUN_DELAY`], then runs every `run_every_secs`.
pub fn spawn(
    writer: LedgerWriter,
    repo: Arc<dyn LedgerRepo>,
    clock: Arc<dyn Clock>,
    cfg: LedgerRetention,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if cfg.max_age_days == 0 {
            return;
        }
        tokio::time::sleep(FIRST_RUN_DELAY).await;
        let every = Duration::from_secs(u64::from(cfg.run_every_secs.max(1)));
        loop {
            for o in run_once(&writer, repo.as_ref(), clock.as_ref(), &cfg).await {
                if let PurgeOutcome::Failed { stream_id, error } = o {
                    tracing::warn!(stream = %stream_id, error = %error, "ledger retention purge failed; retrying next run");
                }
            }
            tokio::time::sleep(every).await;
        }
    })
}

/// One retention run over every stream (design/04 §3.8). Does nothing when
/// `max_age_days == 0`.
pub async fn run_once(
    writer: &LedgerWriter,
    repo: &dyn LedgerRepo,
    clock: &dyn Clock,
    cfg: &LedgerRetention,
) -> Vec<PurgeOutcome> {
    if cfg.max_age_days == 0 {
        return Vec::new();
    }
    let streams = match repo.streams().await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "ledger retention could not list streams; retrying next run");
            return Vec::new();
        }
    };
    let cutoff = clock
        .now()
        .saturating_sub(DAY.saturating_mul(cfg.max_age_days));
    let mut out = Vec::with_capacity(streams.len());
    for s in &streams {
        let stream_id = s.stream_id.clone();
        out.push(match purge_stream(writer, repo, s, cutoff, cfg).await {
            Ok(Some(p)) => PurgeOutcome::Purged(p),
            Ok(None) => PurgeOutcome::Nothing(stream_id),
            Err(error) => PurgeOutcome::Failed { stream_id, error },
        });
    }
    out
}

/// The boundary: the greatest checkpoint seq signed before `cutoff` with
/// `first_seq ≤ seq < head` and `seq ≤ first_seq − 1 + max_delete_per_run`; then the purge.
async fn purge_stream(
    writer: &LedgerWriter,
    repo: &dyn LedgerRepo,
    s: &StreamSummary,
    cutoff: TimestampMs,
    cfg: &LedgerRetention,
) -> Result<Option<Purged>, LedgerError> {
    let Some(head) = s.head.seq else {
        return Ok(None);
    };
    let first = s.first_seq;
    let cap = first
        .get()
        .saturating_sub(1)
        .saturating_add(cfg.max_delete_per_run);
    let high = head.get().saturating_sub(1).min(cap);
    let Ok(high) = Seq::new(high) else {
        return Ok(None);
    };
    if high < first {
        return Ok(None);
    }
    let snap = repo.snapshot().await.map_err(|_| LedgerError::Storage)?;
    // Eligibility uses the signed time, never the row's unsigned `ts` column.
    let signed_before = |c: &Checkpoint| {
        serde_json::from_slice::<CheckpointBody>(&c.checkpoint_jcs).is_ok_and(|b| b.ts < cutoff)
    };
    let found = newest_before(snap.as_ref(), &s.stream_id, (first, high), signed_before).await;
    // The writer's purge reads too: release the snapshot's reader first.
    drop(snap);
    let found = found.map_err(|_| LedgerError::Storage)?;
    let Some(to) = found else {
        return Ok(None);
    };
    let p = writer
        .purge(&s.stream_id, to, cfg.max_age_days, PURGE_TIMEOUT)
        .await?;
    Ok(Some(p))
}

/// The signed payload of a purge of `first_seq..=boundary.seq` (design/04 §3.8): the signature
/// covers `TAG_PURGE ‖ NUL ‖ JCS(payload without signature)`.
pub(crate) fn purge_payload(
    key: &LedgerKey,
    boundary: SignedCheckpoint,
    boundary_hash: Hash32,
    first_seq: Seq,
    prior_purge: Option<Seq>,
    max_age_days: u32,
) -> Result<PurgePayload, LedgerError> {
    let to = boundary.body.seq;
    let deleted = to
        .get()
        .checked_sub(first_seq.get())
        .and_then(|d| d.checked_add(1))
        .and_then(|n| U53::new(n).ok())
        .ok_or(LedgerError::Invalid(
            "purge boundary is below the first seq",
        ))?;
    let unsigned = Ed25519Signature::new("0".repeat(128))
        .map_err(|_| LedgerError::Invalid("signature encoding"))?;
    let mut p = PurgePayload {
        purged: SeqRange {
            from_seq: first_seq,
            to_seq: to,
        },
        cumulative_from_seq: Seq::FIRST,
        boundary: PurgeBoundary {
            seq: to,
            hash: boundary_hash,
            checkpoint: boundary,
        },
        retention: Retention { max_age_days },
        entries_deleted: deleted,
        prior_purge: prior_purge.map(|seq| PriorPurge { seq }),
        signature: unsigned,
        key_id: key.key_id().clone(),
    };
    let mut v = serde_json::to_value(&p).map_err(|_| LedgerError::Invalid("purge payload"))?;
    v.as_object_mut()
        .and_then(|o| o.remove("signature"))
        .ok_or(LedgerError::Invalid("purge payload"))?;
    p.signature = key.sign_tagged(hash::TAG_PURGE, &jcs::to_vec(&v)?)?;
    Ok(p)
}

/// A stored checkpoint row as the signed checkpoint it holds.
fn signed_checkpoint(row: &Checkpoint) -> Result<SignedCheckpoint, LedgerError> {
    let body = serde_json::from_slice(&row.checkpoint_jcs)
        .map_err(|_| LedgerError::Invalid("stored checkpoint does not parse"))?;
    let signature = Ed25519Signature::new(hex(&row.signature))
        .map_err(|_| LedgerError::Invalid("stored checkpoint signature"))?;
    Ok(SignedCheckpoint { body, signature })
}

/// A stored checkpoint row that verifies: signed by the `ledger_keys` key its `key_id` names,
/// and naming this ledger and epoch and the row's stream, seq and head hash.
pub(crate) fn verified_checkpoint(
    row: &Checkpoint,
    keys: &[KeyRow],
    meta: &LedgerMeta,
) -> Option<SignedCheckpoint> {
    let signed = signed_checkpoint(row).ok()?;
    let b = &signed.body;
    let k = keys
        .iter()
        .find(|k| k.key_id == b.key_id && row.key_id == b.key_id)?;
    let key = VerifyingKey::from_bytes(&k.public_key.as_slice().try_into().ok()?).ok()?;
    let ours = (b.ledger_id, b.epoch) == (meta.ledger_id, meta.epoch)
        && (&b.stream_id, b.seq, b.head_hash, b.ts)
            == (&row.stream_id, row.seq, row.head_hash, row.ts);
    (ours && keys::verify_checkpoint(&key, &signed)).then_some(signed)
}
