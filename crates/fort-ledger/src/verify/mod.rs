//! The offline verifier (design/04 §3.10): checks an export against trusted public keys and an
//! optional baseline, with no store and no network. Built under both features; `fort ledger
//! verify` links only this module (M13c). It never panics on any input (LED-015): every read
//! of untrusted bytes is bounds-checked, and anything it cannot judge is a finding or an error,
//! never a pass.

mod baseline;
pub(crate) mod checkpoints;
#[cfg(feature = "store")]
mod db;
pub(crate) mod finding;
pub(crate) mod manifest;
pub(crate) mod purge;
mod source;
pub(crate) mod stream;
mod tar;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use fort_core::ledger::payload::{CheckpointBody, LedgerId, PurgePayload};
use fort_core::ledger::{Hash32, Seq, StreamId, TimestampMs};

pub use checkpoints::CheckpointLine;
#[cfg(feature = "store")]
pub use db::verify_db;
#[cfg(all(test, feature = "store"))]
pub(crate) use db::verify_db_with;
pub use finding::Severity;
pub use manifest::stream_file_name;

use baseline::{BaseCheckpoint, Baseline, Exported};
use checkpoints::{KeyBook, Scope};
use finding::{Code, Findings};
use manifest::{Anchor, Manifest, StreamManifest};
use purge::{History, Purges};
use source::Source;
use stream::{AnchorLink, Line, Observed};

/// One problem found (`code` is a design/04 §3.10 finding code, e.g. `seq_gap`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The finding code.
    pub code: String,
    /// The stream, when the finding is about one.
    pub stream: Option<StreamId>,
    /// The entry sequence number, when the finding is about one.
    pub seq: Option<u64>,
    /// Human-readable detail.
    pub detail: String,
}

impl Finding {
    /// The code's fixed severity (design/04 §3.10); a code the verifier does not know counts
    /// as `Error`.
    pub fn severity(&self) -> Severity {
        finding::severity_of(&self.code)
    }
}

/// What was checked in one stream (design/04 §3.10 `per_stream`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamReport {
    /// The stream.
    pub stream_id: StreamId,
    /// Entry lines read.
    pub entries: u64,
    /// Checkpoint lines read.
    pub checkpoints: u64,
    /// Records its `loss` entries report lost.
    pub loss_total: u64,
}

/// The verifier's result (the `VerifyReport` message of design/04 §2.9). Valid exactly when
/// there is no `error` finding and something was checked (owner question 1 on PR #91); the
/// flag is derived, never stored, so it cannot disagree with the findings.
#[must_use]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyReport {
    findings: Vec<Finding>,
    entries_checked: u64,
    checkpoints_checked: u64,
    streams: Vec<StreamReport>,
}

impl VerifyReport {
    /// A report of `findings` after checking the given counts.
    pub fn new(findings: Vec<Finding>, entries_checked: u64, checkpoints_checked: u64) -> Self {
        Self {
            findings,
            entries_checked,
            checkpoints_checked,
            streams: Vec::new(),
        }
    }

    /// The same report with per-stream counts.
    pub fn with_streams(mut self, streams: Vec<StreamReport>) -> Self {
        self.streams = streams;
        self
    }

    /// True only when no `error` finding was found and something was checked. `warn` and
    /// `info` findings are reported but do not invalidate (design/04 §2.11 exit codes).
    pub fn is_valid(&self) -> bool {
        self.entries_checked > 0
            && self
                .findings
                .iter()
                .all(|f| f.severity() != Severity::Error)
    }

    /// Every finding.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Entries checked.
    pub fn entries_checked(&self) -> u64 {
        self.entries_checked
    }

    /// Checkpoints checked.
    pub fn checkpoints_checked(&self) -> u64 {
        self.checkpoints_checked
    }

    /// Per-stream counts, in manifest order.
    pub fn streams(&self) -> &[StreamReport] {
        &self.streams
    }
}

/// The verifier could not run (as opposed to finding problems, which are findings).
#[derive(thiserror::Error, Debug)]
pub enum VerifyError {
    /// The export or baseline could not be read, is not a format-1 export, or the baseline
    /// cannot be trusted.
    #[error("cannot read {}: {reason}", path.display())]
    Read {
        /// The file or directory.
        path: PathBuf,
        /// Why.
        reason: String,
    },
    /// Not built yet (M06f); no verdict.
    #[error("ledger verification not implemented")]
    NotImplemented,
}

/// Verifies the export at `export` (a directory or a tar file) against `trusted_keys` and, if
/// given, the `baseline` of an earlier verification (rollback and fork detection).
pub fn verify(
    export: &Path,
    trusted_keys: &[VerifyingKey],
    baseline: Option<&Path>,
) -> Result<VerifyReport, VerifyError> {
    run(&Source::open_path(export)?, trusted_keys, baseline)
}

/// [`verify`] over the bytes of an export tar held in memory.
pub fn verify_tar_bytes(
    tar: &[u8],
    trusted_keys: &[VerifyingKey],
    baseline: Option<&Path>,
) -> Result<VerifyReport, VerifyError> {
    let src = Source::from_tar(Cow::Borrowed(tar)).map_err(|reason| VerifyError::Read {
        path: PathBuf::from("<tar>"),
        reason,
    })?;
    run(&src, trusted_keys, baseline)
}

fn run(
    src: &Source<'_>,
    trusted: &[VerifyingKey],
    baseline: Option<&Path>,
) -> Result<VerifyReport, VerifyError> {
    let mut o = check(src, trusted)?;
    if let (Some(path), Some(ctx)) = (baseline, &o.ctx) {
        let base = load_baseline(path, trusted, ctx)?;
        baseline::compare(&base, ctx.epoch, &o.exported, &mut o.findings);
    }
    let report = VerifyReport::new(o.findings.into_vec(), o.entries, o.checkpoints);
    Ok(report.with_streams(o.streams))
}

/// What a baseline needs from the export it is compared with.
struct Context {
    ledger_id: LedgerId,
    epoch: u32,
    book: KeyBook,
}

#[derive(Default)]
struct Outcome {
    findings: Findings,
    entries: u64,
    checkpoints: u64,
    streams: Vec<StreamReport>,
    exported: BTreeMap<StreamId, Exported>,
    /// `None` when the manifest could not be read as format 1.
    ctx: Option<Context>,
}

/// One stream's files, parsed (online: one chunk of a range, with the range's manifest).
pub(crate) struct Loaded<'m> {
    pub(crate) sm: &'m StreamManifest,
    pub(crate) lines: Vec<Line>,
    pub(crate) cps: Vec<CheckpointLine>,
}

/// Per-stream state carried from one chunk of a range to the next (online `VerifyRange`,
/// design/04 §3.12), so a chunked run reports what one pass over the whole range reports.
/// Offline, each stream is judged in one pass from [`Carry::whole`].
#[derive(Default)]
pub(crate) struct Carry {
    /// What the first entry links to, set by the first chunk.
    pub(crate) anchor: AnchorLink,
    /// The last accepted entry.
    pub(crate) link: Option<(Seq, Hash32)>,
    /// Entry lines parsed by earlier chunks.
    pub(crate) parsed: u64,
    /// The last checkpoint line checked, valid or not.
    pub(crate) prev_cp: Option<CheckpointBody>,
    /// The heads of the checkpoints verified so far.
    pub(crate) verified: BTreeMap<Seq, Hash32>,
    /// Every purge entry seen so far, and the retained purges up to a purge anchor.
    pub(crate) purges: BTreeMap<Seq, (TimestampMs, PurgePayload)>,
    /// Recomputed hashes of purge boundaries in the range but outside this chunk.
    pub(crate) boundaries: BTreeMap<Seq, Hash32>,
    /// A purge anchor: checked with the first chunk, skipped in its own.
    pub(crate) anchor_purge: Option<Seq>,
    /// A chunk has been judged.
    pub(crate) started: bool,
    /// The range ends with this chunk: check the head and the tail.
    pub(crate) terminal: bool,
    /// Every seq from `from_seq` on counts as exported (online), not only the lines read.
    pub(crate) online: bool,
}

impl Carry {
    /// One pass over a whole stream (offline).
    pub(crate) fn whole() -> Self {
        Self {
            terminal: true,
            ..Self::default()
        }
    }
}

fn check(src: &Source<'_>, trusted: &[VerifyingKey]) -> Result<Outcome, VerifyError> {
    let mut o = Outcome::default();
    let out = &mut o.findings;
    let bytes = src.manifest()?;
    let Some((m, canonical)) = manifest::parse(&bytes, src, out)? else {
        return Ok(o);
    };
    let mut book = KeyBook::load(&m.keys.load(src, out)?, out);
    let signed = canonical.then_some(&*bytes);
    manifest::check_signature(src, signed, trusted, |id| book.shipped(id), out)?;
    let loaded = load_streams(src, &m, out)?;
    let mut obs = Observed::default();
    let losses: Vec<u64> = loaded
        .iter()
        .map(|l| obs.observe(&l.sm.stream_id, &l.lines, out))
        .collect();
    let (ledger_id, epoch) = (m.ledger_id, m.epoch);
    let scope = Scope {
        ledger_id,
        epoch,
        system: &obs.system,
    };
    for (l, loss_total) in loaded.iter().zip(losses) {
        let stream_id = l.sm.stream_id.clone();
        o.exported.insert(
            stream_id.clone(),
            judge_stream(l, &mut book, &scope, None, out),
        );
        let (entries, checkpoints) = (count(l.lines.len()), count(l.cps.len()));
        o.entries = o.entries.saturating_add(entries);
        o.checkpoints = o.checkpoints.saturating_add(checkpoints);
        o.streams.push(StreamReport {
            stream_id,
            entries,
            checkpoints,
            loss_total,
        });
    }
    obs.cross_stream(out);
    o.ctx = Some(Context {
        ledger_id,
        epoch,
        book,
    });
    Ok(o)
}

fn load_streams<'m>(
    src: &Source<'_>,
    m: &'m Manifest,
    out: &mut Findings,
) -> Result<Vec<Loaded<'m>>, VerifyError> {
    let mut loaded = Vec::new();
    for sm in &m.streams {
        let entries = sm.entries.load(src, "streams", sm, out)?;
        let cps = sm.checkpoints.load(src, "checkpoints", sm, out)?;
        let lines = stream::parse_lines(&sm.stream_id, &entries, out);
        loaded.push(Loaded {
            sm,
            lines,
            cps: checkpoints::parse(sm, &cps, out),
        });
    }
    Ok(loaded)
}

/// Judges one stream, or one chunk of a range when `carry` is given.
pub(crate) fn judge_stream(
    l: &Loaded<'_>,
    book: &mut KeyBook,
    scope: &Scope<'_>,
    carry: Option<&mut Carry>,
    out: &mut Findings,
) -> Exported {
    if let Some(c) = carry {
        return judge(l, book, scope, c, out);
    }
    let mut c = Carry::whole();
    let mut exported = judge(l, book, scope, &mut c, out);
    exported.checkpoints = c.verified;
    exported
}

fn judge(
    l: &Loaded<'_>,
    book: &mut KeyBook,
    scope: &Scope<'_>,
    c: &mut Carry,
    out: &mut Findings,
) -> Exported {
    let sm = l.sm;
    let verified = checkpoints::check(sm, &l.cps, book, scope, &mut c.prev_cp, out);
    for (seq, head) in verified {
        c.verified.entry(seq).or_insert(head);
    }
    let purges = judge_purges(l, book, scope, c, out);
    let hashes = stream::check_chain(sm, &l.lines, c, out);
    checkpoints::check_heads(sm, &l.cps, &hashes, c.terminal, out);
    c.started = true;
    Exported {
        from: sm.from_seq,
        to: sm.to_seq,
        hashes,
        checkpoints: BTreeMap::new(),
        purges,
    }
}

/// The purge checks and, with the first chunk, the anchor. Returns the coverage of every
/// purge known so far: `(cumulative from, purged to, boundary hash)`.
fn judge_purges(
    l: &Loaded<'_>,
    book: &mut KeyBook,
    scope: &Scope<'_>,
    c: &mut Carry,
    out: &mut Findings,
) -> Vec<(Seq, Seq, Hash32)> {
    let sm = l.sm;
    let chunk = purge::purges(&l.lines);
    let mut all: Purges<'_> = c.purges.iter().map(|(s, (t, p))| (*s, (*t, p))).collect();
    all.extend(chunk.iter().map(|(s, v)| (*s, *v)));
    let first = !c.started;
    // The purge anchor is judged once, with the first chunk; every other purge in its chunk.
    let mine: Purges<'_> = all
        .iter()
        .filter(|(s, _)| match c.anchor_purge {
            Some(a) if a == **s => first,
            _ => chunk.contains_key(*s),
        })
        .map(|(s, v)| (*s, *v))
        .collect();
    let lines: BTreeSet<Seq> = l.lines.iter().map(|l| l.seq).collect();
    let (online, from) = (c.online, sm.from_seq);
    let exported = |s: Seq| {
        if online {
            s >= from
        } else {
            lines.contains(&s)
        }
    };
    let history = History {
        all: &all,
        exported: &exported,
    };
    let stream = &sm.stream_id;
    purge::check(stream, &mine, &history, book, scope, out);
    purge::cross_check(stream, &mine, &l.lines, &c.boundaries, &c.verified, out);
    if first {
        c.anchor = anchor(sm, scope, &c.verified, &all, out);
    }
    // Coverage is the signed cumulative prefix, which outlives earlier purge entries.
    let ranges = all
        .values()
        .map(|(_, p)| (p.cumulative_from_seq, p.purged.to_seq, p.boundary.hash))
        .collect();
    let seen: Vec<_> = chunk
        .iter()
        .map(|(s, (t, p))| (*s, (*t, (*p).clone())))
        .collect();
    c.purges.extend(seen);
    ranges
}

/// What the first exported entry must link to (design/04 §3.9): genesis for `from_seq` 1, a
/// verified exported checkpoint at `from_seq − 1`, or an exported purge whose boundary is
/// `from_seq − 1`. An anchor that does not fit is `anchor_mismatch`.
fn anchor(
    sm: &StreamManifest,
    scope: &Scope<'_>,
    verified: &BTreeMap<Seq, Hash32>,
    purges: &Purges<'_>,
    out: &mut Findings,
) -> AnchorLink {
    let follows = |seq: Seq| seq.next() == Some(sm.from_seq);
    let link = match sm.anchor {
        Anchor::Genesis {} if sm.from_seq == Seq::FIRST => {
            let genesis = crate::hash::genesis(&scope.ledger_id, scope.epoch, &sm.stream_id);
            return Some((Code::GenesisMismatch, genesis));
        }
        Anchor::Genesis {} => None,
        Anchor::Checkpoint { seq } => verified.get(&seq).copied().filter(|_| follows(seq)),
        Anchor::Purge { seq } => purge::anchor_hash(purges, seq)
            .filter(|(b, _)| follows(*b))
            .map(|p| p.1),
    };
    if link.is_none() {
        let detail = format!("{:?} does not fit from_seq {}", sm.anchor, sm.from_seq);
        out.on(&sm.stream_id)
            .add(Code::AnchorMismatch, Some(sm.from_seq), detail);
    }
    link.map(|h| (Code::AnchorMismatch, h))
}

fn load_baseline(
    path: &Path,
    trusted: &[VerifyingKey],
    ctx: &Context,
) -> Result<BTreeMap<StreamId, BaseCheckpoint>, VerifyError> {
    let refuse = |reason: &str| VerifyError::Read {
        path: path.to_path_buf(),
        reason: reason.into(),
    };
    let src = match baseline::open(path)? {
        Baseline::Checkpoints(b) => {
            return baseline::from_lines(path, &b, trusted, &ctx.book, ctx.ledger_id);
        }
        Baseline::Export(src) => src,
    };
    let o = check(&src, trusted)?;
    let base = o
        .ctx
        .as_ref()
        .ok_or_else(|| refuse("baseline manifest is not format 1"))?;
    if o.findings.has_error() {
        return Err(refuse("baseline export does not verify"));
    }
    if base.ledger_id != ctx.ledger_id {
        return Err(refuse("baseline is an export of another ledger"));
    }
    let mut latest = BTreeMap::new();
    for (stream, e) in &o.exported {
        if let Some((&seq, &head)) = e.checkpoints.last_key_value() {
            let cp = BaseCheckpoint {
                epoch: base.epoch,
                seq,
                head,
            };
            latest.insert(stream.clone(), cp);
        }
    }
    Ok(latest)
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
