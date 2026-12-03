//! Rollback and fork detection against a baseline (design/04 §3.10): an earlier export, or a
//! checkpoints file held elsewhere. The baseline is operator input, so a baseline that cannot
//! be trusted is an error (no verdict), never a finding about the export.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ed25519_dalek::VerifyingKey;
use fort_core::ledger::payload::LedgerId;
use fort_core::ledger::{Hash32, Seq, StreamId};

use super::VerifyError;
use super::checkpoints::{CheckpointLine, KeyBook};
use super::finding::{Code, Findings};
use super::manifest::key_id;
use super::source::Source;
use crate::keys;

/// The latest checkpoint the baseline holds for a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BaseCheckpoint {
    pub(crate) epoch: u32,
    pub(crate) seq: Seq,
    pub(crate) head: Hash32,
}

/// What an exported stream offers the comparison.
pub(crate) struct Exported {
    pub(crate) from: Seq,
    pub(crate) to: Seq,
    pub(crate) hashes: BTreeMap<Seq, Hash32>,
    pub(crate) checkpoints: BTreeMap<Seq, Hash32>,
    /// `(cumulative from, purged to, boundary hash)` of each purge entry.
    pub(crate) purges: Vec<(Seq, Seq, Hash32)>,
}

/// A baseline on disk.
pub(crate) enum Baseline {
    /// An export (directory or tar).
    Export(Source<'static>),
    /// A checkpoints file: JSONL lines of [`CheckpointLine`].
    Checkpoints(Vec<u8>),
}

fn refuse(path: &Path, reason: impl Into<String>) -> VerifyError {
    VerifyError::Read {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

/// Opens `path`: a directory or tar is an export; a file starting with `{` is a checkpoints file.
pub(crate) fn open(path: &Path) -> Result<Baseline, VerifyError> {
    let meta = fs::metadata(path).map_err(|e| refuse(path, e.kind().to_string()))?;
    if meta.is_dir() {
        return Ok(Baseline::Export(Source::Dir(path.to_path_buf())));
    }
    let data = fs::read(path).map_err(|e| refuse(path, e.kind().to_string()))?;
    if data.first() == Some(&b'{') {
        return Ok(Baseline::Checkpoints(data));
    }
    Source::from_tar(data.into())
        .map(Baseline::Export)
        .map_err(|r| refuse(path, r))
}

/// The latest checkpoint per stream of a checkpoints file. Every line must parse, name this
/// ledger and carry a valid signature by a trusted or shipped key, and no two may give one
/// position different heads (that baseline already proves a fork); otherwise it is refused.
pub(crate) fn from_lines(
    path: &Path,
    bytes: &[u8],
    trusted: &[VerifyingKey],
    book: &KeyBook,
    ledger_id: LedgerId,
) -> Result<BTreeMap<StreamId, BaseCheckpoint>, VerifyError> {
    let mut latest = BTreeMap::new();
    let mut heads = BTreeMap::new();
    let lines = bytes
        .split(|b| *b == b'\n')
        .enumerate()
        .filter(|(_, l)| !l.is_empty());
    for (i, raw) in lines {
        let n = i.saturating_add(1);
        let cp: CheckpointLine = serde_json::from_slice(raw)
            .map_err(|_| refuse(path, format!("line {n} is not a checkpoint")))?;
        let b = &cp.checkpoint;
        if b.ledger_id != ledger_id {
            return Err(refuse(
                path,
                format!("line {n} is a checkpoint of another ledger"),
            ));
        }
        let trusted_key = trusted
            .iter()
            .copied()
            .find(|k| key_id(k).as_ref() == Some(&b.key_id));
        let key = trusted_key.or_else(|| book.shipped(&b.key_id));
        if !key.is_some_and(|k| keys::verify_checkpoint(&k, &cp.signed())) {
            return Err(refuse(
                path,
                format!("line {n}: checkpoint signature does not verify"),
            ));
        }
        let at = (b.stream_id.clone(), b.epoch, b.seq);
        if *heads.entry(at).or_insert(b.head_hash) != b.head_hash {
            return Err(refuse(
                path,
                format!("line {n} contradicts an earlier checkpoint"),
            ));
        }
        let cp = BaseCheckpoint {
            epoch: b.epoch,
            seq: b.seq,
            head: b.head_hash,
        };
        let entry = latest.entry(b.stream_id.clone()).or_insert(cp);
        if (cp.epoch, cp.seq) > (entry.epoch, entry.seq) {
            *entry = cp;
        }
    }
    Ok(latest)
}

/// Compares each baseline stream with the export (design/04 §3.10; owner question 3 for
/// epochs: an older export epoch is a rollback, a newer one cannot be compared).
pub(crate) fn compare(
    base: &BTreeMap<StreamId, BaseCheckpoint>,
    epoch: u32,
    exported: &BTreeMap<StreamId, Exported>,
    out: &mut Findings,
) {
    for (stream, b) in base {
        let verdict = if b.epoch > epoch {
            Some((
                Code::BaselineRollback,
                format!("export epoch {epoch} < baseline epoch {}", b.epoch),
            ))
        } else if b.epoch < epoch {
            Some((
                Code::BaselineUnverifiable,
                format!("baseline epoch {} predates a recovery", b.epoch),
            ))
        } else if let Some(e) = exported.get(stream) {
            judge(b, e)
        } else {
            Some((
                Code::BaselineStreamMissing,
                "stream is not in the export".to_owned(),
            ))
        };
        if let Some((code, detail)) = verdict {
            out.on(stream).add(code, Some(b.seq), detail);
        }
    }
}

fn judge(b: &BaseCheckpoint, e: &Exported) -> Option<(Code, String)> {
    if b.seq > e.to {
        return Some((
            Code::BaselineRollback,
            format!("export ends at {} before the baseline", e.to),
        ));
    }
    let boundary = || {
        e.purges
            .iter()
            .find(|(_, to, _)| *to == b.seq)
            .map(|(_, _, h)| *h)
    };
    let known = e
        .hashes
        .get(&b.seq)
        .or_else(|| e.checkpoints.get(&b.seq))
        .copied()
        .or_else(boundary);
    let purged = e
        .purges
        .iter()
        .any(|(from, to, _)| (*from..=*to).contains(&b.seq));
    match known {
        Some(h) if h == b.head => None,
        Some(_) => Some((
            Code::BaselineFork,
            "export disagrees with the baseline".to_owned(),
        )),
        None if b.seq < e.from && purged => None,
        None => Some((
            Code::BaselineUnverifiable,
            "no exported entry at the baseline's seq".to_owned(),
        )),
    }
}
