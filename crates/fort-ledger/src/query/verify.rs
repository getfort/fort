//! Online `VerifyRange` (design/04 §3.12): the offline verifier's stream checks (§3.10) over
//! one stream's `[from, to]` in `ledger.db`, keys from `ledger_keys`. Every read goes through
//! one snapshot, so a concurrent append, key retirement or purge cannot make a false finding.
//! The walk starts where an export of the range would (export's `plan_stream`), and runs in
//! chunks of at most 10,000 entries, each rendered to the exact lines the export writes and
//! judged by `verify::judge_stream` with the state a whole-range pass would have ([`Carry`]).

use std::collections::{BTreeMap, BTreeSet};

use fort_core::ledger::payload::{EntryBody, PurgePayload};
use fort_core::ledger::{Hash32, SealedEntry, Seq, StreamId, StreamRef, TimestampMs};
use fort_store::types::{Checkpoint, LedgerSnapshot};

use super::history::{Trust, key_history, walked_key_events};
use super::{LedgerQuery, QueryError, seq};
use crate::export::manifest::{checkpoint_line, entry_line, keys_bytes};
use crate::export::pages;
use crate::verify::checkpoints::{self, KeyBook, Scope};
use crate::verify::finding::{Code, Findings};
use crate::verify::manifest::{Anchor, CountedFile, StreamManifest};
use crate::verify::stream::{self, Observed};
use crate::verify::{Carry, Loaded, StreamReport, VerifyReport, judge_stream};

/// What `VerifyRange` answers: the offline verifier's report over the range.
pub type RangeReport = VerifyReport;
/// Most entries one call walks, counted from its anchor (design/04 §3.12).
pub const MAX_RANGE: u64 = 10_000_000;
/// Most findings a report is sent with; more is [`QueryError::TooManyFindings`].
pub const MAX_FINDINGS: usize = 2_000;
/// Entries judged, and read, at once.
pub(crate) const CHUNK: u64 = 10_000;

/// The chunk size, the walk limit and the findings limit (tests use smaller ones).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) chunk: u64,
    pub(crate) range: u64,
    /// Most findings a report may carry; more is [`QueryError::TooManyFindings`].
    pub(crate) findings: usize,
    /// The pre-migration backup check ([`LedgerQuery::verify_full`]): the purged prefix's
    /// checkpoints are checked too, and the walk stops as soon as `findings` is passed.
    pub(crate) full: bool,
}

/// `VerifyRange`'s limits, unchanged by M08i1 (decision `M08i1-g2` on #198).
const LIMITS: Limits = Limits {
    chunk: CHUNK,
    range: MAX_RANGE,
    findings: MAX_FINDINGS,
    full: false,
};

impl Default for Limits {
    fn default() -> Self {
        LIMITS
    }
}

/// One stream's range, planned from the snapshot.
struct Plan {
    stream: StreamId,
    /// The walk's first seq: the anchor's + 1.
    from: Seq,
    to: Seq,
    anchor: Anchor,
    /// 0 for genesis; a purge anchor's boundary.
    anchor_seq: u64,
    /// The stream head's hash, when `to` is the head.
    head: Option<Hash32>,
    /// A purge anchor's seq, and the retained purges up to it (its history).
    anchor_purge: Option<Seq>,
    purges: BTreeMap<Seq, (TimestampMs, PurgePayload)>,
}

impl LedgerQuery<'_> {
    /// Verifies `stream` over `[from, to]`; 0 means the first retained seq and the head.
    /// `from > to`, `to` past the head and a purged `from` are `BadFilter`; a walk of more than
    /// [`MAX_RANGE`] entries is `TooLarge`; any read error fails the call.
    pub async fn verify_range(
        &self,
        stream: &StreamId,
        from: u64,
        to: u64,
    ) -> Result<RangeReport, QueryError> {
        self.verify_with(stream, (from, to), LIMITS).await
    }

    /// The pre-migration backup check's walk of one stream (`verify::verify_db`, M08i1): the
    /// whole retained stream with no range cap, the checkpoints a purge left in its deleted
    /// prefix too, stopping with `TooManyFindings` as soon as `findings` is passed.
    pub(crate) async fn verify_full(
        &self,
        stream: &StreamId,
        findings: usize,
        chunk: u64,
    ) -> Result<RangeReport, QueryError> {
        let limits = Limits {
            chunk,
            range: u64::MAX,
            findings,
            full: true,
        };
        self.verify_with(stream, (0, 0), limits).await
    }

    /// [`Self::verify_range`] within `limits`.
    pub(crate) async fn verify_with(
        &self,
        stream: &StreamId,
        (from, to): (u64, u64),
        limits: Limits,
    ) -> Result<RangeReport, QueryError> {
        let chunk = limits.chunk.clamp(1, CHUNK);
        let limits = Limits { chunk, ..limits };
        let meta = self.repo.meta().await?;
        let snap = self.repo.snapshot().await?;
        let snap = snap.as_ref();
        let plan = plan(snap, stream, (from, to), limits).await?;
        let mut out = Findings::default();
        let keys = snap.keys().await?;
        let keys_json = keys_bytes(&keys).map_err(|_| QueryError::Corrupt)?;
        let book = KeyBook::load(&keys_json, &mut out);
        let trust = Trust {
            book: &book,
            ledger_id: meta.ledger_id,
            epoch: meta.epoch,
            limits,
        };
        // When `system` itself is verified, its own checks report a fault in the range.
        let system = StreamRef::System.id();
        let walked = |s: Seq| plan.stream == system && s >= plan.from && s <= plan.to;
        let mut facts = key_history(snap, &keys, &trust, &walked, &mut out).await?;
        if plan.stream == system {
            walked_key_events(snap, (plan.from, plan.to), limits.chunk, &mut facts).await?;
        }
        let carry = Carry {
            online: true,
            anchor_purge: plan.anchor_purge,
            purges: plan.purges.clone(),
            ..Carry::default()
        };
        let mut walk = Walk {
            snap,
            plan: &plan,
            book,
            scope: Scope {
                ledger_id: meta.ledger_id,
                epoch: meta.epoch,
                system: &facts.system,
            },
            carry,
            obs: Observed::default(),
            out,
            counts: Counts::default(),
            limits,
        };
        if limits.full {
            walk.prefix().await?;
        }
        let mut start = plan.from.get();
        while start <= plan.to.get() {
            let end = start.saturating_add(chunk - 1).min(plan.to.get());
            walk.step(seq(start)?, seq(end)?).await?;
            walk.stop_at_cap()?;
            start = end.saturating_add(1);
        }
        walk.report()
    }
}

/// Bounds, defaults and the anchor, exactly as export's `plan_stream`: the newest checkpoint
/// in `[first_seq, from − 1]`; else, after a purge, the purge entry whose boundary is
/// `first_seq − 1` (walking from `first_seq`); else genesis. A checkpoint in the purged
/// prefix is never used.
async fn plan(
    snap: &dyn LedgerSnapshot,
    stream: &StreamId,
    (from, to): (u64, u64),
    limits: Limits,
) -> Result<Plan, QueryError> {
    let summaries = snap.streams().await?;
    let s = summaries.iter().find(|s| &s.stream_id == stream);
    let s = s.ok_or(QueryError::NotFound)?;
    let (first, head) = (s.first_seq, s.head.seq.ok_or(QueryError::NotFound)?);
    let bound = |n: u64, default: Seq, field| match n {
        0 => Ok(default),
        n => Seq::new(n).map_err(|_| QueryError::BadFilter(field)),
    };
    let (from, to) = (bound(from, first, "from_seq")?, bound(to, head, "to_seq")?);
    if to > head {
        return Err(QueryError::BadFilter("to_seq"));
    }
    if from > to || from < first {
        return Err(QueryError::BadFilter("from_seq"));
    }
    let mut plan = Plan {
        stream: stream.clone(),
        from: Seq::FIRST,
        to,
        anchor: Anchor::Genesis {},
        anchor_seq: 0,
        head: (to == head).then_some(s.head.hash),
        anchor_purge: None,
        purges: BTreeMap::new(),
    };
    let below = Seq::new(from.get().saturating_sub(1)).ok();
    let checkpoint = match below.filter(|b| *b >= first) {
        Some(b) => newest_checkpoint(snap, stream, (first, b)).await?,
        None => None,
    };
    if let Some(cp) = checkpoint {
        (plan.anchor, plan.anchor_seq) = (Anchor::Checkpoint { seq: cp }, cp.get());
    } else if first > Seq::FIRST {
        let boundary = first.get().saturating_sub(1);
        // The anchor's position is known: refuse an oversized walk before scanning for it.
        if to.get().saturating_sub(boundary) > limits.range {
            return Err(QueryError::TooLarge);
        }
        let (found, purges) = purge_anchor(snap, stream, (first, head), limits.chunk).await?;
        let seq = found.map_or_else(|| seq(boundary), Ok)?;
        (plan.anchor, plan.anchor_seq) = (Anchor::Purge { seq }, boundary);
        (plan.anchor_purge, plan.purges) = (found, purges);
    }
    plan.from = seq(plan.anchor_seq.saturating_add(1))?;
    if to.get().saturating_sub(plan.anchor_seq) > limits.range {
        return Err(QueryError::TooLarge);
    }
    Ok(plan)
}

/// The greatest checkpoint seq in `low..=high`, reading pages from the top down.
async fn newest_checkpoint(
    snap: &dyn LedgerSnapshot,
    stream: &StreamId,
    (low, high): (Seq, Seq),
) -> Result<Option<Seq>, QueryError> {
    for (a, b) in pages(low, high).into_iter().rev() {
        let cps = snap.checkpoints(stream, a, b).await?;
        if let Some(c) = cps.iter().map(|c| c.seq).max() {
            return Ok(Some(c));
        }
    }
    Ok(None)
}

/// The newest purge entry whose boundary is right before `first` (export's `survey` scan), and
/// the purges up to it, read in chunks from `first` to the head.
async fn purge_anchor(
    snap: &dyn LedgerSnapshot,
    stream: &StreamId,
    (first, head): (Seq, Seq),
    chunk: u64,
) -> Result<(Option<Seq>, BTreeMap<Seq, (TimestampMs, PurgePayload)>), QueryError> {
    let (mut purges, mut found) = (BTreeMap::new(), None);
    let mut a = first.get();
    while a <= head.get() {
        let b = a.saturating_add(chunk - 1).min(head.get());
        for e in snap.range(stream, seq(a)?, seq(b)?).await? {
            if let EntryBody::Purge(p) = &e.core.body {
                if p.boundary.seq.next() == Some(first) {
                    found = Some(e.core.seq);
                }
                purges.insert(e.core.seq, (e.core.ts, p.clone()));
            }
        }
        a = b.saturating_add(1);
    }
    purges.retain(|s, _| found.is_some_and(|f| *s <= f));
    Ok((found, purges))
}

/// The export's entry lines for `entries`.
pub(super) fn render(entries: &[SealedEntry]) -> Vec<u8> {
    entries.iter().flat_map(entry_line).collect()
}

#[derive(Clone, Copy, Default)]
struct Counts {
    rendered: u64,
    entries: u64,
    checkpoints: u64,
    loss: u64,
}

/// The walk over one range, a chunk at a time.
struct Walk<'a> {
    snap: &'a dyn LedgerSnapshot,
    plan: &'a Plan,
    book: KeyBook,
    scope: Scope<'a>,
    carry: Carry,
    obs: Observed,
    out: Findings,
    counts: Counts,
    limits: Limits,
}

impl Walk<'_> {
    /// Judges entries `start..=end`. The first chunk's checkpoints start at the anchor (as the
    /// export's do), every later chunk's at its own first seq, so none is checked twice.
    async fn step(&mut self, start: Seq, end: Seq) -> Result<(), QueryError> {
        let (snap, plan) = (self.snap, self.plan);
        let stream = &plan.stream;
        self.carry.terminal = end == plan.to;
        let cp_from = if self.carry.started {
            start
        } else {
            Seq::new(plan.anchor_seq).unwrap_or(Seq::FIRST)
        };
        let page = snap.range(stream, start, end).await?;
        let cps = snap.checkpoints(stream, cp_from, end).await?;
        let cps = in_place(cps, stream, &mut self.out);
        self.carry.boundaries = self.boundaries(&page, (start, end)).await?;
        let c = &mut self.counts;
        c.rendered = c.rendered.saturating_add(count(page.len()));
        let at_to = || page.iter().find(|e| e.core.seq == plan.to).map(|e| e.hash);
        let head = if self.carry.terminal {
            plan.head.or_else(at_to)
        } else {
            None
        };
        let sm = manifest(plan, (c.rendered, count(cps.len())), head);
        let lines = stream::parse_lines(stream, &render(&page), &mut self.out);
        let cp_bytes: Vec<u8> = cps.iter().flat_map(checkpoint_line).collect();
        let cps = checkpoints::parse(&sm, &cp_bytes, &mut self.out);
        let loss = self.obs.observe_more(stream, &lines, &mut self.out);
        c.loss = c.loss.saturating_add(loss);
        c.entries = c.entries.saturating_add(count(lines.len()));
        c.checkpoints = c.checkpoints.saturating_add(count(cps.len()));
        let l = Loaded {
            sm: &sm,
            lines,
            cps,
        };
        let carry = Some(&mut self.carry);
        judge_stream(&l, &mut self.book, &self.scope, carry, &mut self.out);
        Ok(())
    }

    /// With `full`, the checkpoints a purge left below the anchor, `1..anchor_seq` (the first
    /// chunk reads from `anchor_seq`), a page at a time. Their entries are gone, so only their
    /// signature, identity and chain are checked; the chain then continues into the walk.
    async fn prefix(&mut self) -> Result<(), QueryError> {
        let plan = self.plan;
        if !matches!(plan.anchor, Anchor::Purge { .. }) {
            return Ok(());
        }
        let Some(high) = plan
            .anchor_seq
            .checked_sub(1)
            .and_then(|s| Seq::new(s).ok())
        else {
            return Ok(());
        };
        for (a, b) in pages(Seq::FIRST, high) {
            let cps = self.snap.checkpoints(&plan.stream, a, b).await?;
            let cps = in_place(cps, &plan.stream, &mut self.out);
            let mut sm = manifest(plan, (0, count(cps.len())), None);
            (sm.from_seq, sm.to_seq) = (Seq::FIRST, high);
            let bytes: Vec<u8> = cps.iter().flat_map(checkpoint_line).collect();
            let lines = checkpoints::parse(&sm, &bytes, &mut self.out);
            let c = &mut self.counts;
            c.checkpoints = c.checkpoints.saturating_add(count(lines.len()));
            let last = &mut self.carry.prev_cp;
            let _ = checkpoints::check(
                &sm,
                &lines,
                &mut self.book,
                &self.scope,
                last,
                &mut self.out,
            );
            self.stop_at_cap()?;
        }
        Ok(())
    }

    /// With `full`, stops the walk once the findings limit is passed, so memory stays bounded
    /// and the rest of the ledger is not read. The verdict is unknown then: `valid: false`.
    fn stop_at_cap(&self) -> Result<(), QueryError> {
        let count = self.out.len();
        if self.limits.full && count > self.limits.findings {
            return Err(QueryError::TooManyFindings {
                valid: false,
                count,
            });
        }
        Ok(())
    }

    /// The recomputed hashes of the boundaries of this chunk's purges that lie in the range
    /// but outside the chunk, each read with a point read.
    async fn boundaries(
        &self,
        page: &[SealedEntry],
        (start, end): (Seq, Seq),
    ) -> Result<BTreeMap<Seq, Hash32>, QueryError> {
        let plan = self.plan;
        let wanted: BTreeSet<Seq> = page
            .iter()
            .filter(|e| Some(e.core.seq) != self.carry.anchor_purge)
            .filter_map(|e| match &e.core.body {
                EntryBody::Purge(p) => Some(p.boundary.seq),
                _ => None,
            })
            .filter(|b| (plan.from..=plan.to).contains(b) && !(start..=end).contains(b))
            .collect();
        let mut found = BTreeMap::new();
        let mut dropped = Findings::default();
        for b in wanted {
            let one = self.snap.range(&plan.stream, b, b).await?;
            for l in stream::parse_lines(&plan.stream, &render(&one), &mut dropped) {
                found.entry(l.seq).or_insert(l.computed);
            }
        }
        Ok(found)
    }

    /// The report, whole, or `TooManyFindings` with the verdict over every finding.
    fn report(mut self) -> Result<RangeReport, QueryError> {
        self.obs.cross_stream(&mut self.out);
        let c = self.counts;
        let stream = StreamReport {
            stream_id: self.plan.stream.clone(),
            entries: c.entries,
            checkpoints: c.checkpoints,
            loss_total: c.loss,
        };
        let report = VerifyReport::new(self.out.into_vec(), c.entries, c.checkpoints)
            .with_streams(vec![stream]);
        let count = report.findings().len();
        if count > self.limits.findings {
            let valid = report.is_valid();
            return Err(QueryError::TooManyFindings { valid, count });
        }
        Ok(report)
    }
}

/// The range's manifest for one chunk: the whole range's bounds and anchor (the checks that
/// use them run once), the lines rendered so far, this chunk's checkpoint count, and the head
/// the terminal chunk must end on.
fn manifest(
    plan: &Plan,
    (entries, checkpoints): (u64, u64),
    head: Option<Hash32>,
) -> StreamManifest {
    let counted = |count| CountedFile {
        file: String::new(),
        sha256: Hash32::ZERO,
        count,
    };
    StreamManifest {
        stream_id: plan.stream.clone(),
        entries: counted(entries),
        checkpoints: counted(checkpoints),
        from_seq: plan.from,
        to_seq: plan.to,
        head_hash: head.unwrap_or(Hash32::ZERO),
        anchor: plan.anchor,
    }
}

/// The rows that hold the checkpoint their seq names. One moved to another row would be checked
/// against another chunk's entries, so it is reported and left out.
fn in_place(cps: Vec<Checkpoint>, stream: &StreamId, out: &mut Findings) -> Vec<Checkpoint> {
    let (cps, moved): (Vec<_>, Vec<_>) =
        cps.into_iter().partition(|c| signed_seq(c) == Some(c.seq));
    for c in moved {
        let why = "checkpoint row holds another seq's checkpoint";
        out.push(Code::CheckpointHeadMismatch, Some(stream), Some(c.seq), why);
    }
    cps
}

/// The seq a checkpoint row's signed body names.
fn signed_seq(c: &Checkpoint) -> Option<Seq> {
    let body: serde_json::Value = serde_json::from_slice(&c.checkpoint_jcs).ok()?;
    Seq::new(body.get("seq")?.as_u64()?).ok()
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "verify_db_tests.rs"]
mod db_tests;
#[cfg(test)]
#[path = "oracle_tests.rs"]
mod oracle;
#[cfg(test)]
#[path = "parity_tests.rs"]
mod parity_tests;
#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;
