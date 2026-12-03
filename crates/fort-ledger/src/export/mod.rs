//! Ledger export (design/04 §2.10, §3.9; LED-014): a directory or deterministic ustar archive
//! that the offline verifier checks. Each stream first gets a checkpoint forced at its head, then
//! everything is read from one snapshot, a page of seqs at a time, twice: for the digests and
//! sizes the manifest and tar headers need, then to write. `ledger_exported` is sealed only
//! after the last byte (a failed export records nothing); authorisation is the caller's (M06g).

pub(crate) mod manifest;
mod range;
mod tar;

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use fort_core::Clock;
use fort_core::ledger::payload::{EntryBody, ExportId, ExportedStream, LedgerExported};
use fort_core::ledger::{
    Actor, DurableSink, Hash32, LedgerError, LedgerRecord, StreamId, StreamRef, TimestampMs, Via,
};
use fort_store::repos::LedgerRepo;
use fort_store::types::LedgerSnapshot;
use sha2::{Digest, Sha256};

use crate::keys::LedgerKey;
use crate::verify::stream_file_name;
use manifest::{Anchor, CountedFile, KEYS_FILE, StreamManifest};
use range::{Planned, StreamPlan};
use tar::{Output, UstarWriter};

pub(crate) use manifest::hex;
pub(crate) use range::{newest_before, pages};

/// The fixed `VERIFY.txt`.
const VERIFY_TXT: &[u8] = b"This is a Fort ledger export (design/04 section 2.10). Verify it offline with:\n\n    fort ledger verify <this directory or archive> --key @ledger.pub\n";

/// What to export. The caller mints `export_id` and has already authorised every stream.
#[derive(Clone, Debug)]
pub struct ExportRequest {
    /// This export.
    pub export_id: ExportId,
    /// The streams; duplicates are ignored.
    pub streams: Vec<StreamId>,
    /// Entries from this time, rounded down to an anchor (design/04 §3.9 step 4).
    pub from: Option<TimestampMs>,
    /// Up to this time, rounded up to the checkpoint forced at each head.
    pub to: Option<TimestampMs>,
    /// Who exports, and how.
    pub created_by: ExportedBy,
    /// `manifest.fort_version`.
    pub fort_version: String,
    /// `manifest.openshell_version`.
    pub openshell_version: String,
    /// `manifest.ledger_schema_version`: the highest applied `ledger.db` migration.
    pub ledger_schema_version: u32,
}

/// Who exported: the actor of `ledger_exported` (a principal, a break-glass caller or fortd)
/// and how they reached Fort.
#[derive(Clone, Debug)]
pub struct ExportedBy {
    /// The actor.
    pub actor: Actor,
    /// The surface they used.
    pub via: Via,
}

/// What an export reads, signs and records with.
pub struct ExportDeps<'a> {
    /// `ledger.db`.
    pub repo: &'a dyn LedgerRepo,
    /// The writer: forced checkpoints and the durable `ledger_exported`.
    pub sink: &'a dyn DurableSink,
    /// Signs the manifest.
    pub key: &'a LedgerKey,
    /// `manifest.created_at` and the `ledger_exported` time.
    pub clock: &'a dyn Clock,
    /// For each forced checkpoint and for `ledger_exported`.
    pub timeout: Duration,
}

/// Where the export goes.
pub enum ExportOut<'a> {
    /// A directory (created if missing); its files must not exist yet.
    Dir(&'a Path),
    /// A ustar stream (the RPC's chunks).
    Tar(&'a mut (dyn Write + Send)),
}

/// What was exported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportSummary {
    /// This export.
    pub export_id: ExportId,
    /// `SHA256(manifest.json)`.
    pub manifest_sha256: Hash32,
    /// Each stream's range, in manifest order.
    pub streams: Vec<ExportedStream>,
    /// Entry lines written.
    pub entries: u64,
    /// Checkpoint lines written.
    pub checkpoints: u64,
}

/// Why an export failed; nothing was recorded.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// The writer refused or the request was invalid.
    #[error(transparent)]
    Ledger(#[from] LedgerError),
    /// `ledger.db` could not be read, or disagreed with itself.
    #[error("ledger storage error")]
    Storage,
    /// Writing the export failed.
    #[error("export write failed ({0})")]
    Io(std::io::ErrorKind),
    /// No stream was requested.
    #[error("no stream to export")]
    NothingToExport,
    /// A requested stream has no entries.
    #[error("stream {0} has no entries")]
    UnknownStream(StreamId),
}

/// A file's digest, line count and size.
#[derive(Clone, Copy)]
struct FileSum {
    sha256: Hash32,
    count: u64,
    size: u64,
}

#[derive(Default)]
struct Tally {
    sha: Sha256,
    count: u64,
    size: u64,
}

impl Tally {
    fn add(&mut self, line: &[u8]) {
        self.sha.update(line);
        self.count = self.count.saturating_add(1);
        self.size = self.size.saturating_add(len(line));
    }

    fn done(self) -> FileSum {
        FileSum {
            sha256: Hash32::from_bytes(self.sha.finalize().into()),
            count: self.count,
            size: self.size,
        }
    }
}

/// One stream after the first pass.
struct Surveyed {
    plan: StreamPlan,
    name: String,
    anchor: Anchor,
    entries: FileSum,
    checkpoints: FileSum,
}

/// Exports `req` to `out` (design/04 §3.9).
pub async fn export(
    deps: &ExportDeps<'_>,
    req: &ExportRequest,
    out: ExportOut<'_>,
) -> Result<ExportSummary, ExportError> {
    let streams = requested(deps.repo, req).await?;
    let created_at = deps.clock.now();
    let mut heads = Vec::with_capacity(streams.len());
    for s in &streams {
        heads.push(deps.sink.force_checkpoint(s, deps.timeout).await?);
    }
    let storage = |_| ExportError::Storage;
    let meta = deps.repo.meta().await.map_err(storage)?;
    let snap = deps.repo.snapshot().await.map_err(storage)?;
    let keys = snap.keys().await.map_err(storage)?;
    if !keys
        .iter()
        .any(|k| &k.key_id == deps.key.key_id() && k.retired_seq.is_none())
    {
        return Err(LedgerError::Invalid("signing key is not a current ledger key").into());
    }
    let summaries = snap.streams().await.map_err(storage)?;
    let mut surveyed = Vec::with_capacity(streams.len());
    for (s, cp) in streams.iter().zip(&heads) {
        let summary = summaries.iter().find(|x| &x.stream_id == s);
        let summary = summary.ok_or_else(|| ExportError::UnknownStream(s.clone()))?;
        let plan = range::plan_stream(snap.as_ref(), summary, req.from, cp).await?;
        surveyed.push(survey(snap.as_ref(), plan).await?);
    }
    surveyed.sort_by(|a, b| a.name.cmp(&b.name));
    let keys_json = manifest::keys_bytes(&keys)?;
    let listed: Vec<StreamManifest> = surveyed.iter().map(stream_manifest).collect();
    let ids = (meta.ledger_id, meta.epoch);
    let m = manifest::manifest_bytes(req, ids, created_at, sha256(&keys_json), &listed)?;
    let sig = manifest::signature_bytes(deps.key, &m)?;
    let mut w = match out {
        ExportOut::Tar(t) => Output::Tar(UstarWriter::new(t)),
        ExportOut::Dir(root) => Output::dir_at(root).map_err(io)?,
    };
    write_all(snap.as_ref(), &mut w, &surveyed, [&keys_json, &m, &sig]).await?;
    drop(snap);
    w.finish().map_err(io)?;
    record(deps, req, sha256(&m), &surveyed).await
}

/// The requested streams, sorted and deduplicated; each must exist.
async fn requested(
    repo: &dyn LedgerRepo,
    req: &ExportRequest,
) -> Result<BTreeSet<StreamId>, ExportError> {
    if let (Some(a), Some(b)) = (req.from, req.to)
        && a > b
    {
        return Err(LedgerError::Invalid("export range ends before it starts").into());
    }
    let streams: BTreeSet<StreamId> = req.streams.iter().cloned().collect();
    if streams.is_empty() {
        return Err(ExportError::NothingToExport);
    }
    let known = repo.streams().await.map_err(|_| ExportError::Storage)?;
    match streams
        .iter()
        .find(|s| !known.iter().any(|k| &k.stream_id == *s))
    {
        Some(missing) => Err(ExportError::UnknownStream(missing.clone())),
        None => Ok(streams),
    }
}

/// The first pass over one stream: digests, counts and sizes; the entries must run without a
/// gap from `from_seq` to the forced head; a purge anchor is the newest purge entry whose
/// boundary is right before `from_seq`.
async fn survey(snap: &dyn LedgerSnapshot, plan: StreamPlan) -> Result<Surveyed, ExportError> {
    let (mut entries, mut purge, mut next) = (Tally::default(), None, Some(plan.from_seq));
    let mut last = None;
    for (a, b) in pages(plan.from_seq, plan.to_seq) {
        let page = snap
            .range(&plan.stream, a, b)
            .await
            .map_err(|_| ExportError::Storage)?;
        for e in &page {
            if Some(e.core.seq) != next || e.core.stream_id != plan.stream {
                return Err(ExportError::Storage);
            }
            if let EntryBody::Purge(p) = &e.core.body
                && p.boundary.seq.next() == Some(plan.from_seq)
            {
                purge = Some(e.core.seq);
            }
            entries.add(&manifest::entry_line(e));
            (next, last) = (e.core.seq.next(), Some((e.core.seq, e.hash)));
        }
    }
    if last != Some((plan.to_seq, plan.head_hash)) {
        return Err(ExportError::Storage);
    }
    let anchor = match plan.anchor {
        Planned::Genesis => Anchor::Genesis {},
        Planned::Checkpoint(seq) => Anchor::Checkpoint { seq },
        Planned::Purge => Anchor::Purge {
            seq: purge.ok_or(LedgerError::Invalid("no purge entry anchors the stream"))?,
        },
    };
    let mut checkpoints = Tally::default();
    for (a, b) in pages(plan.checkpoints_from(), plan.to_seq) {
        let page = snap
            .checkpoints(&plan.stream, a, b)
            .await
            .map_err(|_| ExportError::Storage)?;
        for c in &page {
            checkpoints.add(&manifest::checkpoint_line(c));
        }
    }
    let name = stream_file_name(&plan.stream);
    Ok(Surveyed {
        name,
        anchor,
        entries: entries.done(),
        checkpoints: checkpoints.done(),
        plan,
    })
}

fn stream_manifest(s: &Surveyed) -> StreamManifest {
    let counted = |dir: &str, f: &FileSum| CountedFile {
        file: format!("{dir}/{}.jsonl", s.name),
        sha256: f.sha256,
        count: f.count,
    };
    StreamManifest {
        stream_id: s.plan.stream.clone(),
        entries: counted("streams", &s.entries),
        checkpoints: counted("checkpoints", &s.checkpoints),
        from_seq: s.plan.from_seq,
        to_seq: s.plan.to_seq,
        head_hash: s.plan.head_hash,
        anchor: s.anchor,
    }
}

/// The second pass: every file, in byte-wise path order.
async fn write_all(
    snap: &dyn LedgerSnapshot,
    w: &mut Output<'_>,
    streams: &[Surveyed],
    [keys, manifest, sig]: [&[u8]; 3],
) -> Result<(), ExportError> {
    whole(w, "VERIFY.txt", VERIFY_TXT)?;
    w.dir("checkpoints").map_err(io)?;
    for s in streams {
        let path = format!("checkpoints/{}.jsonl", s.name);
        w.file(&path, s.checkpoints.size).map_err(io)?;
        for (a, b) in pages(s.plan.checkpoints_from(), s.plan.to_seq) {
            let page = snap
                .checkpoints(&s.plan.stream, a, b)
                .await
                .map_err(|_| ExportError::Storage)?;
            for c in &page {
                w.write(&manifest::checkpoint_line(c)).map_err(io)?;
            }
        }
    }
    whole(w, KEYS_FILE, keys)?;
    whole(w, "manifest.json", manifest)?;
    whole(w, "manifest.sig.json", sig)?;
    w.dir("streams").map_err(io)?;
    for s in streams {
        let path = format!("streams/{}.jsonl", s.name);
        w.file(&path, s.entries.size).map_err(io)?;
        for (a, b) in pages(s.plan.from_seq, s.plan.to_seq) {
            let page = snap
                .range(&s.plan.stream, a, b)
                .await
                .map_err(|_| ExportError::Storage)?;
            for e in &page {
                w.write(&manifest::entry_line(e)).map_err(io)?;
            }
        }
    }
    Ok(())
}

fn whole(w: &mut Output<'_>, path: &str, data: &[u8]) -> Result<(), ExportError> {
    w.file(path, len(data)).map_err(io)?;
    w.write(data).map_err(io)
}

/// Seals `ledger_exported` (durable) once the export is complete.
async fn record(
    deps: &ExportDeps<'_>,
    req: &ExportRequest,
    manifest_sha256: Hash32,
    surveyed: &[Surveyed],
) -> Result<ExportSummary, ExportError> {
    let streams: Vec<ExportedStream> = surveyed
        .iter()
        .map(|s| ExportedStream {
            stream_id: s.plan.stream.clone(),
            from_seq: s.plan.from_seq,
            to_seq: s.plan.to_seq,
        })
        .collect();
    let body = EntryBody::LedgerExported(LedgerExported {
        export_id: req.export_id,
        manifest_sha256,
        streams: streams.clone(),
    });
    let actor = req.created_by.actor.clone();
    let rec = LedgerRecord::new(StreamRef::System, deps.clock.now(), actor, None, body, None)?;
    deps.sink.record_durable(rec, deps.timeout).await?;
    let total = |f: fn(&Surveyed) -> u64| surveyed.iter().map(f).fold(0u64, u64::saturating_add);
    Ok(ExportSummary {
        export_id: req.export_id,
        manifest_sha256,
        streams,
        entries: total(|s| s.entries.count),
        checkpoints: total(|s| s.checkpoints.count),
    })
}

fn sha256(bytes: &[u8]) -> Hash32 {
    Hash32::from_bytes(Sha256::digest(bytes).into())
}

fn len(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

#[expect(clippy::needless_pass_by_value, reason = "used as `map_err(io)`")]
fn io(e: std::io::Error) -> ExportError {
    ExportError::Io(e.kind())
}
