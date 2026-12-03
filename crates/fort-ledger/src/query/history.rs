//! The key history online `VerifyRange` uses (design/04 §3.12, keys from `ledger_keys`). Each
//! `key_introduced` and `key_retired` entry `ledger_keys` names is authenticated before its
//! timestamp is used: the `system` chain from it must re-hash and link up to the first `system`
//! checkpoint at or after it, end on that checkpoint's head, and the checkpoint must be signed
//! by a `ledger_keys` key. An edited entry whose hash (and suffix) was recomputed then fails at
//! a checkpoint nobody can re-sign. With no checkpoint after it, the chain is walked to the head
//! and must end on the stored head's hash (`head_mismatch_manifest`, as offline against the
//! manifest), and `uncovered_tail` warns, as the offline verifier does for an unsigned tail.

use std::collections::BTreeSet;

use fort_core::ledger::payload::LedgerId;
use fort_core::ledger::{Hash32, Seq, StreamId, StreamRef};
use fort_store::types::{LedgerKey as KeyRow, LedgerSnapshot};

use super::verify::{Limits, render};
use super::{QueryError, seq};
use crate::export::manifest::checkpoint_line;
use crate::keys;
use crate::verify::checkpoints::{CheckpointLine, KeyBook};
use crate::verify::finding::{Code, Findings};
use crate::verify::stream::{self, Line, Observed, SystemFact};

/// What the history is checked against.
pub(super) struct Trust<'a> {
    pub(super) book: &'a KeyBook,
    pub(super) ledger_id: LedgerId,
    pub(super) epoch: u32,
    pub(super) limits: Limits,
}

/// The authenticated key-history entries, as facts for the key checks. A failure is reported
/// on `system` (unless `walked`, the range being verified, reports it itself) and the entry
/// gives no fact, so a key's window is never taken from an unauthenticated entry: a missing
/// retirement then fails its key's checkpoints closed. An entry retention purged gives no fact
/// and no finding here: as offline, a missing introduction is `unanchored_keys` and a missing
/// retirement fails closed (`KeyBook::at`).
pub(super) async fn key_history(
    snap: &dyn LedgerSnapshot,
    keys: &[KeyRow],
    trust: &Trust<'_>,
    walked: &(dyn Fn(Seq) -> bool + Sync),
    out: &mut Findings,
) -> Result<Observed, QueryError> {
    let system = StreamRef::System.id();
    let marks = keys
        .iter()
        .flat_map(|k| [Some(k.introduced_seq), k.retired_seq]);
    let marks: BTreeSet<Seq> = marks.flatten().collect();
    let streams = snap.streams().await?;
    let summary = streams.iter().find(|s| s.stream_id == system);
    let head = summary.and_then(|s| s.head.seq.map(|at| (at, s.head.hash)));
    let first = summary.map_or(Seq::FIRST, |s| s.first_seq);
    let (mut facts, mut dropped) = (Observed::default(), Findings::default());
    let mut warned = false;
    for at in marks.into_iter().filter(|at| *at >= first) {
        match authentic(snap, trust, &system, at, head).await? {
            Ok((line, uncovered)) => {
                if let Some(h) = uncovered.filter(|h| !walked(*h) && !warned) {
                    warned = true;
                    let why = "key history after the last checkpoint";
                    out.push(Code::UncoveredTail, Some(&system), Some(h), why);
                }
                facts.observe_more(&system, std::slice::from_ref(&line), &mut dropped);
            }
            Err((code, s, why)) if !walked(s) => out.push(code, Some(&system), Some(s), why),
            Err(_) => {}
        }
    }
    Ok(facts)
}

/// When `system` itself is verified, its key events in `[from, to]`, read ahead of the walk:
/// as offline, every key event the verifier sees bounds its key's window (an introduction at
/// another seq than `ledger_keys` names fails that key), not only the ones `ledger_keys`
/// names. An entry the walk finds altered is reported by the walk.
pub(super) async fn walked_key_events(
    snap: &dyn LedgerSnapshot,
    (from, to): (Seq, Seq),
    chunk: u64,
    facts: &mut Observed,
) -> Result<(), QueryError> {
    let system = StreamRef::System.id();
    let mut a = from.get();
    while a <= to.get() {
        let mut dropped = Findings::default();
        let b = a.saturating_add(chunk - 1).min(to.get());
        let entries = snap.range(&system, seq(a)?, seq(b)?).await?;
        let lines = stream::parse_lines(&system, &render(&entries), &mut dropped);
        let mut seen = Observed::default();
        seen.observe_more(&system, &lines, &mut dropped);
        for (at, fact) in std::mem::take(&mut seen.system) {
            if !matches!(fact, SystemFact::Other) {
                facts.system.entry(at).or_insert(fact);
            }
        }
        a = b.saturating_add(1);
    }
    Ok(())
}

/// A fault in the key history: its code, where, and why.
type Fault = (Code, Seq, &'static str);

/// The entry at `at`, if the chain from it reaches a signed `system` checkpoint, or else the
/// stored head (then also the head, uncovered); otherwise its first fault.
async fn authentic(
    snap: &dyn LedgerSnapshot,
    trust: &Trust<'_>,
    system: &StreamId,
    at: Seq,
    head: Option<(Seq, Hash32)>,
) -> Result<Result<(Line, Option<Seq>), Fault>, QueryError> {
    let Some((head, head_hash)) = head.filter(|(h, _)| *h >= at) else {
        return Ok(Err((Code::SeqGap, at, "key history entry is missing")));
    };
    let cp = match first_checkpoint(snap, system, at, head, trust.limits.chunk).await? {
        Some(Err(fault)) => return Ok(Err(fault)),
        Some(Ok(cp)) => Some(cp),
        None => None,
    };
    // A checkpoint's seq is its row's, in `[at, head]` (checked by `first_checkpoint`).
    let end = cp.as_ref().map_or(head, |c| c.checkpoint.seq);
    if end.get().saturating_sub(at.get()) >= trust.limits.range {
        return Err(QueryError::TooLarge);
    }
    let (mark, last_hash) = match chain(snap, trust, system, at, end).await? {
        Ok(found) => found,
        Err(fault) => return Ok(Err(fault)),
    };
    let Some(cp) = cp else {
        if last_hash != head_hash {
            let why = "key history does not reach the stored head";
            return Ok(Err((Code::HeadMismatchManifest, head, why)));
        }
        return Ok(Ok((mark, Some(head))));
    };
    let b = &cp.checkpoint;
    let ours =
        (b.v, b.ledger_id, b.epoch) == (1, trust.ledger_id, trust.epoch) && b.stream_id == *system;
    if !ours || last_hash != b.head_hash {
        let why = "key history checkpoint does not cover it";
        return Ok(Err((Code::CheckpointHeadMismatch, b.seq, why)));
    }
    let key = trust.book.shipped(&b.key_id);
    if !key.is_some_and(|k| keys::verify_checkpoint(&k, &cp.signed())) {
        let why = "key history checkpoint signature does not verify";
        return Ok(Err((Code::CheckpointSignatureInvalid, b.seq, why)));
    }
    Ok(Ok((mark, None)))
}

/// The `system` chain over `[at, end]`, a chunk at a time: contiguous, each entry re-hashing to
/// its stored hash and linking to the one before. The entry at `at` and the hash at `end`.
async fn chain(
    snap: &dyn LedgerSnapshot,
    trust: &Trust<'_>,
    system: &StreamId,
    at: Seq,
    end: Seq,
) -> Result<Result<(Line, Hash32), Fault>, QueryError> {
    let (mut mark, mut last): (Option<Line>, Option<(Seq, Hash32)>) = (None, None);
    let mut start = at.get();
    while start <= end.get() {
        let stop = start.saturating_add(trust.limits.chunk - 1).min(end.get());
        let entries = snap.range(system, seq(start)?, seq(stop)?).await?;
        let mut parsed = Findings::default();
        let lines = stream::parse_lines(system, &render(&entries), &mut parsed);
        if parsed.has_error() {
            let why = "key history chain is not canonical";
            return Ok(Err((Code::NonCanonicalEntry, seq(start)?, why)));
        }
        for l in lines {
            let want = last.map_or(at.get(), |(s, _)| s.get().saturating_add(1));
            let why = "key history chain does not reach a checkpoint";
            if l.seq.get() != want {
                return Ok(Err((Code::SeqGap, seq(want)?, why)));
            }
            if l.computed != l.stored {
                return Ok(Err((Code::HashMismatch, l.seq, why)));
            }
            if last.is_some_and(|(_, h)| h != l.prev_hash) {
                return Ok(Err((Code::PrevHashMismatch, l.seq, why)));
            }
            last = Some((l.seq, l.computed));
            if l.seq == at {
                mark = Some(l);
            }
        }
        start = stop.saturating_add(1);
    }
    match (mark, last) {
        (Some(m), Some((s, h))) if s == end => Ok(Ok((m, h))),
        (Some(_), Some(_)) => Ok(Err((Code::SeqGap, end, "key history chain ends early"))),
        _ => Ok(Err((Code::SeqGap, at, "key history entry is missing"))),
    }
}

/// The first `system` checkpoint in `[at, head]`, read `chunk` seqs at a time. One whose signed
/// body does not parse or names another seq than its row is a fault.
async fn first_checkpoint(
    snap: &dyn LedgerSnapshot,
    system: &StreamId,
    at: Seq,
    head: Seq,
    chunk: u64,
) -> Result<Option<Result<CheckpointLine, Fault>>, QueryError> {
    let mut lo = at.get();
    while lo <= head.get() {
        let hi = lo.saturating_add(chunk - 1).min(head.get());
        let cps = snap.checkpoints(system, seq(lo)?, seq(hi)?).await?;
        if let Some(c) = cps.iter().min_by_key(|c| c.seq) {
            let line = checkpoint_line(c);
            let line = line.strip_suffix(b"\n").unwrap_or(&line);
            let parsed = serde_json::from_slice::<CheckpointLine>(line).ok();
            let why = "key history checkpoint is corrupt";
            let fault = (Code::CheckpointHeadMismatch, c.seq, why);
            let found = parsed.filter(|p| p.checkpoint.seq == c.seq).ok_or(fault);
            return Ok(Some(found));
        }
        lo = hi.saturating_add(1);
    }
    Ok(None)
}

#[cfg(test)]
#[path = "history_tests.rs"]
mod tests;
