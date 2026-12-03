//! Purge entries (design/04 §3.8; LED-016): the payload's signature, its boundary checkpoint
//! and the consistency of its ranges. Any failure is `purge_invalid`.

use std::collections::BTreeMap;

use fort_core::ledger::payload::{EntryBody, PurgePayload};
use fort_core::ledger::{Hash32, Seq, StreamId, TimestampMs};

use super::checkpoints::{KeyBook, Scope};
use super::finding::{Code, Findings};
use super::manifest::signature_ok;
use super::stream::Line;
use crate::{hash, jcs, keys};

/// A stream's purge entries by position, with their times.
pub(crate) type Purges<'a> = BTreeMap<Seq, (TimestampMs, &'a PurgePayload)>;

/// The purge entries of a stream, by position.
pub(crate) fn purges(lines: &[Line]) -> Purges<'_> {
    lines
        .iter()
        .filter_map(|l| match l.core.as_ref().map(|c| (c.ts, &c.body)) {
            Some((ts, EntryBody::Purge(p))) => Some((l.seq, (ts, p))),
            _ => None,
        })
        .collect()
}

/// What a purge is judged against: every purge known by position, and whether a seq is
/// exported (offline: a line was read; online: it lies in the verified range).
pub(crate) struct History<'a> {
    pub(crate) all: &'a Purges<'a>,
    pub(crate) exported: &'a dyn Fn(Seq) -> bool,
}

/// Checks each purge entry in `purges` of `stream` against `history`.
pub(crate) fn check(
    stream: &StreamId,
    purges: &Purges<'_>,
    history: &History<'_>,
    book: &mut KeyBook,
    scope: &Scope<'_>,
    out: &mut Findings,
) {
    for (&seq, &(ts, p)) in purges {
        let why = Judge {
            stream,
            book: &mut *book,
            scope,
            out: &mut *out,
        }
        .problems(seq, ts, p, history);
        for w in why {
            out.on(stream).add(Code::PurgeInvalid, Some(seq), w);
        }
    }
}

struct Judge<'a, 's> {
    stream: &'a StreamId,
    book: &'a mut KeyBook,
    scope: &'a Scope<'s>,
    out: &'a mut Findings,
}

impl Judge<'_, '_> {
    fn problems(
        &mut self,
        seq: Seq,
        ts: TimestampMs,
        p: &PurgePayload,
        history: &History<'_>,
    ) -> Vec<String> {
        let mut why = Vec::new();
        match self.book.at(&p.key_id, ts, self.scope.system, self.out) {
            Ok(key) if signed_message(p).is_some_and(|m| signature_ok(&key, &m, &p.signature)) => {}
            Ok(_) => why.push("payload signature does not verify".to_owned()),
            Err(e) => why.push(e),
        }
        why.extend(self.boundary(p));
        let (from, to) = (p.purged.from_seq, p.purged.to_seq);
        if to != p.boundary.seq || from > to {
            why.push("purged range does not end at the boundary".to_owned());
        }
        if p.cumulative_from_seq != Seq::FIRST {
            why.push("cumulative_from_seq is not 1".to_owned());
        }
        let size = to
            .get()
            .checked_sub(from.get())
            .and_then(|d| d.checked_add(1));
        if size != Some(p.entries_deleted.get()) {
            why.push("entries_deleted does not match the purged range".to_owned());
        }
        if seq <= p.boundary.seq {
            why.push("purge entry is not after its boundary".to_owned());
        }
        why.extend(chain(seq, p, history.all, history.exported));
        why
    }

    fn boundary(&mut self, p: &PurgePayload) -> Option<String> {
        let cp = &p.boundary.checkpoint;
        let b = &cp.body;
        let key = self.book.at(&b.key_id, b.ts, self.scope.system, self.out);
        if !key.is_ok_and(|k| keys::verify_checkpoint(&k, cp)) {
            return Some("boundary checkpoint signature does not verify".to_owned());
        }
        let ours = (b.ledger_id, b.epoch, &b.stream_id)
            == (self.scope.ledger_id, self.scope.epoch, self.stream);
        let matches = b.seq == p.boundary.seq && b.head_hash == p.boundary.hash;
        (!ours || !matches).then(|| "boundary checkpoint does not match the boundary".to_owned())
    }
}

/// A purge's boundary must agree with the exported entry and the verified checkpoint at its
/// seq, where they exist. `elsewhere` holds the recomputed hashes of boundary entries that are
/// exported but not in `lines` (online, another chunk of the range).
pub(crate) fn cross_check(
    stream: &StreamId,
    purges: &Purges<'_>,
    lines: &[Line],
    elsewhere: &BTreeMap<Seq, Hash32>,
    verified: &BTreeMap<Seq, Hash32>,
    out: &mut Findings,
) {
    for (&seq, (_, p)) in purges {
        let b = &p.boundary;
        let entry = lines
            .iter()
            .find(|l| l.seq == b.seq)
            .map(|l| l.computed)
            .or_else(|| elsewhere.get(&b.seq).copied());
        if entry
            .iter()
            .chain(verified.get(&b.seq))
            .any(|h| *h != b.hash)
        {
            let why = "boundary disagrees with the exported entry or checkpoint";
            out.on(stream).add(Code::PurgeInvalid, Some(seq), why);
        }
    }
}

/// Purges continue one prefix in order: the previous exported purge, if any, must be the one
/// `prior_purge` names and must end right before this one starts; without one, a purge that
/// does not start at seq 1 must name an earlier purge that is not exported, and an exported
/// entry that is not a purge is never one.
fn chain(
    seq: Seq,
    p: &PurgePayload,
    all: &Purges<'_>,
    exported: &dyn Fn(Seq) -> bool,
) -> Option<String> {
    let from = p.purged.from_seq;
    let previous = all.range(..seq).next_back();
    let ok = match (previous, &p.prior_purge) {
        (Some((q_seq, (_, q))), Some(prior)) => {
            prior.seq == *q_seq && q.purged.to_seq.next() == Some(from)
        }
        (Some(_), None) => false,
        (None, Some(prior)) => prior.seq < seq && !exported(prior.seq),
        (None, None) => from == Seq::FIRST,
    };
    (!ok).then(|| "purge does not continue the previous purge".to_owned())
}

/// `TAG_PURGE ‖ NUL ‖ JCS(payload without signature)`.
fn signed_message(p: &PurgePayload) -> Option<Vec<u8>> {
    let mut v = serde_json::to_value(p).ok()?;
    v.as_object_mut()?.remove("signature")?;
    Some([hash::TAG_PURGE, &[0], &jcs::to_vec(&v).ok()?].concat())
}

/// The boundary a `purge` anchor follows: the purge's boundary seq and hash.
pub(crate) fn anchor_hash(purges: &Purges<'_>, seq: Seq) -> Option<(Seq, Hash32)> {
    purges
        .get(&seq)
        .map(|(_, p)| (p.boundary.seq, p.boundary.hash))
}
