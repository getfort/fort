//! The offline oracle of `query_verify_range_equals_offline`: an export directory rendered
//! straight from the store for one stream's `[anchor + 1, to]` (the same entry and checkpoint
//! lines, `keys.json`, the `system` key-history entries), run through offline `verify`. It is
//! not `fort_ledger::export`, which forces head checkpoints, refuses gaps and rounds its range.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_core::ledger::payload::ExportId;
use fort_core::ledger::{Actor, Hash32, SealedEntry, Seq, StreamId, TimestampMs, Via};
use fort_store::repos::LedgerRepo;
use sha2::{Digest, Sha256};

use super::{LIMITS, Plan, plan};
use crate::export::manifest::{
    Anchor, CountedFile, StreamManifest, checkpoint_line, entry_line, keys_bytes, manifest_bytes,
    signature_bytes,
};
use crate::export::{ExportRequest, ExportedBy};
use crate::query::fixture::{T0, key, system};
use crate::verify::{Finding, manifest::Anchor as Planned, stream_file_name, verify};

/// One finding as the comparison sees it.
pub(super) type Seen = (String, Option<u64>);

/// The `(code, seq)` of each finding about `stream`, sorted.
pub(super) fn about(findings: &[Finding], stream: &StreamId) -> Vec<Seen> {
    let mut v: Vec<Seen> = findings
        .iter()
        .filter(|f| f.stream.as_ref() == Some(stream))
        .map(|f| (f.code.clone(), f.seq))
        .collect();
    v.sort();
    v
}

/// What offline `verify` finds about `stream` in the oracle export of `[from, to]`, the export
/// signed and verified with `key(signer)`.
pub(super) async fn offline(
    repo: &dyn LedgerRepo,
    signer: u8,
    stream: &StreamId,
    bounds: (u64, u64),
) -> Vec<Seen> {
    let snap = repo.snapshot().await.unwrap();
    let snap = snap.as_ref();
    let meta = repo.meta().await.unwrap();
    let p = plan(snap, stream, bounds, LIMITS).await.unwrap();
    let dir = TempDir::new();
    let mut listed = Vec::new();
    let entries = snap.range(stream, p.from, p.to).await.unwrap();
    let cp_from = Seq::new(p.anchor_seq).unwrap_or(Seq::FIRST);
    let cps = snap.checkpoints(stream, cp_from, p.to).await.unwrap();
    let cp_lines: Vec<u8> = cps.iter().flat_map(checkpoint_line).collect();
    let head = p.head.or_else(|| entries.last().map(|e| e.hash)).unwrap();
    listed.push(dir.stream(stream, &entries, &cp_lines, (&p, head)));
    let keys = snap.keys().await.unwrap();
    let mut history = Vec::new();
    for k in &keys {
        for at in [Some(k.introduced_seq), k.retired_seq]
            .into_iter()
            .flatten()
        {
            history.extend(snap.range(&system(), at, at).await.unwrap());
        }
    }
    history.sort_by_key(|e| e.core.seq);
    history.dedup_by_key(|e| e.core.seq);
    if stream == &system() {
        // The exported stream itself carries the history.
        history.clear();
    }
    if let (Some(a), Some(b)) = (history.first(), history.last()) {
        let sys = Plan {
            stream: system(),
            from: a.core.seq,
            to: b.core.seq,
            anchor: Planned::Genesis {},
            anchor_seq: 0,
            head: None,
            anchor_purge: None,
            purges: BTreeMap::default(),
        };
        listed.push(dir.stream(&system(), &history, &[], (&sys, b.hash)));
    }
    listed.sort_by(|a, b| a.entries.file.cmp(&b.entries.file));
    let keys_json = keys_bytes(&keys).unwrap();
    dir.write("keys.json", &keys_json);
    let m = manifest_bytes(
        &request(),
        (meta.ledger_id, meta.epoch),
        now(),
        sha(&keys_json),
        &listed,
    );
    let m = m.unwrap();
    dir.write("manifest.json", &m);
    dir.write(
        "manifest.sig.json",
        &signature_bytes(&key(signer), &m).unwrap(),
    );
    let report = verify(&dir.0, &[key(signer).verifying_key()], None).unwrap();
    about(report.findings(), stream)
}

fn request() -> ExportRequest {
    ExportRequest {
        export_id: ExportId::parse_upper("01JB2M00000000000000000000").unwrap(),
        streams: Vec::new(),
        from: None,
        to: None,
        created_by: ExportedBy {
            actor: Actor::System {},
            via: Via::Cli,
        },
        fort_version: "0.1.0".to_owned(),
        openshell_version: "v0.1.5".to_owned(),
        ledger_schema_version: 1,
    }
}

fn now() -> TimestampMs {
    TimestampMs::from_millis(T0)
}

fn sha(bytes: &[u8]) -> Hash32 {
    Hash32::from_bytes(Sha256::digest(bytes).into())
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("fort-query-oracle-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("streams")).unwrap();
        std::fs::create_dir_all(p.join("checkpoints")).unwrap();
        Self(p)
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        std::fs::write(self.0.join(rel), bytes).unwrap();
    }

    /// Writes one stream's files and returns its manifest entry.
    fn stream(
        &self,
        s: &StreamId,
        entries: &[SealedEntry],
        cp_lines: &[u8],
        (p, head): (&Plan, Hash32),
    ) -> StreamManifest {
        let name = stream_file_name(s);
        let lines: Vec<u8> = entries.iter().flat_map(entry_line).collect();
        let files = [("streams", lines.as_slice()), ("checkpoints", cp_lines)];
        let counted = files.map(|(dir, bytes)| {
            let file = format!("{dir}/{name}.jsonl");
            self.write(&file, bytes);
            // Every line ends in LF.
            let count = bytes.split(|b| *b == b'\n').count() as u64 - 1;
            CountedFile {
                file,
                sha256: sha(bytes),
                count,
            }
        });
        let anchor = match p.anchor {
            Planned::Genesis {} => Anchor::Genesis {},
            Planned::Checkpoint { seq } => Anchor::Checkpoint { seq },
            Planned::Purge { seq } => Anchor::Purge { seq },
        };
        let [entries, checkpoints] = counted;
        StreamManifest {
            stream_id: s.clone(),
            entries,
            checkpoints,
            from_seq: p.from,
            to_seq: p.to,
            head_hash: head,
            anchor,
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
