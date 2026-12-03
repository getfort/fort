//! Export (design/04 §2.10, §3.9): LED-014, checked with the offline verifier.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "support/fixture.rs"]
mod fixture;
mod support;

use std::collections::BTreeMap;
use std::time::Duration;

use ed25519_dalek::Signature;
use fixture::{Fx, member, members, other, request};
use fort_core::Clock;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{Hash32, Seq, StreamId};
use fort_ledger::export::{ExportError, ExportOut, export};
use fort_ledger::hash;
use fort_ledger::verify::{Severity, verify, verify_tar_bytes};
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::{agent, system};

fn sha(bytes: &[u8]) -> String {
    Hash32::from_bytes(Sha256::digest(bytes).into()).to_string()
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

/// `manifest.json`'s stream entry for `stream`.
fn listed<'a>(manifest: &'a Value, stream: &StreamId) -> &'a Value {
    let all = manifest["streams"].as_array().unwrap();
    all.iter()
        .find(|s| s["stream_id"] == stream.as_str())
        .unwrap()
}

/// Each stream ends on a checkpoint at its head, and the manifest lists its digests.
async fn check_streams(fx: &Fx, tar: &[u8], streams: &[StreamId]) {
    let m = json(&member(tar, "manifest.json"));
    for s in streams {
        let entry = listed(&m, s);
        let head = fx.summary(s).await.head;
        let to = entry["to_seq"].as_u64().unwrap();
        if s != &system() {
            assert_eq!(Some(to), head.seq.map(Seq::get));
        }
        let file = entry["checkpoints"]["file"].as_str().unwrap();
        let cps = String::from_utf8(member(tar, file)).unwrap();
        let last = json(cps.lines().last().unwrap().as_bytes());
        assert_eq!(last["checkpoint"]["seq"].as_u64(), Some(to));
        assert_eq!(last["checkpoint"]["head_hash"], entry["head_hash"]);
        let streams_file = entry["entries"]["file"].as_str().unwrap();
        let digest = sha(&member(tar, streams_file));
        assert_eq!(entry["entries"]["sha256"], digest.as_str());
    }
    // The agent's 2 entries after its last checkpoint are covered by the forced one.
    assert_eq!(listed(&m, &agent())["to_seq"], 5);
}

/// The manifest signature is the ledger key's over `TAG_MANIFEST ‖ NUL ‖ manifest.json`.
fn check_signature(fx: &Fx, tar: &[u8]) {
    let manifest = member(tar, "manifest.json");
    let sig = json(&member(tar, "manifest.sig.json"));
    assert_eq!(sig["key_id"], fx.key.key_id().as_str());
    let text = sig["signature"].as_str().unwrap();
    let raw: Vec<u8> = (0..64)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let msg = [hash::TAG_MANIFEST, &[0], &manifest].concat();
    let signature = Signature::from_bytes(&raw.try_into().unwrap());
    let key = fx.key.verifying_key();
    key.verify_strict(&msg, &signature).unwrap();
}

/// Fixed headers, byte-wise path order, two zero blocks at the end.
fn check_archive(tar: &[u8]) {
    let (all, tail) = members(tar);
    assert_eq!(tail, vec![0u8; 1024]);
    let paths: Vec<&str> = all.iter().map(|m| m.path.as_str()).collect();
    let mut sorted = paths.clone();
    sorted.sort_unstable();
    assert_eq!(paths, sorted);
    assert_eq!(paths[..2], ["VERIFY.txt", "checkpoints/"]);
    for m in &all {
        let dir = m.path.ends_with('/');
        let mode: &[u8] = if dir { b"0000755\0" } else { b"0000644\0" };
        assert_eq!(&m.header[100..108], mode);
        assert_eq!(&m.header[108..116], b"0000000\0", "uid");
        assert_eq!(&m.header[116..124], b"0000000\0", "gid");
        assert_eq!(&m.header[136..148], b"00000000000\0", "mtime");
        let names = &m.header[265..329];
        assert!(names.iter().all(|b| *b == 0), "uname and gname are empty");
    }
}

/// Same snapshot, same bytes; the directory form holds the same files and verifies.
async fn check_deterministic(fx: &Fx) {
    let pair = [agent(), other()];
    let (a, _) = fx.export_tar(&pair, None).await.unwrap();
    let (b, _) = fx.export_tar(&pair, None).await.unwrap();
    assert_eq!(a, b);
    let dir = std::env::temp_dir().join(format!("fort-led014-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = ExportOut::Dir(&dir);
    export(&fx.deps(), &request(&pair, None), out)
        .await
        .unwrap();
    let files: BTreeMap<String, Vec<u8>> = members(&a)
        .0
        .into_iter()
        .filter(|m| !m.path.ends_with('/'))
        .map(|m| (m.path, m.data))
        .collect();
    for (path, data) in &files {
        assert_eq!(&std::fs::read(dir.join(path)).unwrap(), data, "{path}");
    }
    assert!(verify(&dir, &fx.trusted(), None).unwrap().is_valid());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(start_paused = true)]
async fn led_014_export_manifest_signed() {
    // contract: LED-014 — every exported stream ends on a signed checkpoint at the exported
    // head, the manifest is signed by the ledger key and lists each stream's range, head hash
    // and file digests; the offline verifier accepts it; the tar is deterministic; the export
    // is recorded once, after it completed.
    let fx = Fx::standard().await;
    let streams = [system(), agent(), other()];
    let (tar, summary) = fx.export_tar(&streams, None).await.unwrap();
    let report = verify_tar_bytes(&tar, &fx.trusted(), None).unwrap();
    assert!(report.is_valid(), "{:?}", report.findings());
    let errors = report.findings().iter();
    assert_eq!(
        errors.filter(|f| f.severity() == Severity::Error).count(),
        0
    );
    assert!(!report.findings().iter().any(|f| f.code == "uncovered_tail"));
    assert_eq!(report.streams().len(), 3);
    check_streams(&fx, &tar, &streams).await;
    check_signature(&fx, &tar);
    let manifest = member(&tar, "manifest.json");
    assert_eq!(summary.manifest_sha256.to_string(), sha(&manifest));

    // Recorded once, after the export: `ledger_exported` names the manifest.
    let sys = fx.entries(&system()).await;
    let EntryBody::LedgerExported(rec) = &sys.last().unwrap().core.body else {
        panic!("last system entry is not ledger_exported");
    };
    assert_eq!(rec.manifest_sha256, summary.manifest_sha256);
    assert_eq!(rec.streams, summary.streams);
    assert_eq!(rec.export_id, request(&streams, None).export_id);

    check_archive(&tar);
    check_deterministic(&fx).await;
}

#[tokio::test(start_paused = true)]
async fn led_014_export_from_time_and_failure() {
    // contract: LED-014 — a `from` time rounds down to the newest checkpoint before it, which
    // anchors the range; a failed export records nothing.
    let fx = Fx::standard().await;
    fx.clock.advance(Duration::from_secs(5));
    let from = fx.clock.now();
    fx.add(&agent(), 3).await;
    let (tar, summary) = fx.export_tar(&[agent()], Some(from)).await.unwrap();
    let m = json(&member(&tar, "manifest.json"));
    let a = listed(&m, &agent());
    // The checkpoint at seq 3 (signed at T0, before `from`) anchors seq 4..=8 (covered at 8).
    let anchor = serde_json::json!({"kind": "checkpoint", "seq": 3});
    assert_eq!(a["anchor"], anchor);
    let range = (a["from_seq"].as_u64(), a["to_seq"].as_u64());
    assert_eq!(range, (Some(4), Some(8)));
    assert_eq!(summary.entries, 5);
    let report = verify_tar_bytes(&tar, &fx.trusted(), None).unwrap();
    assert!(report.is_valid(), "{:?}", report.findings());

    let before = fx.entries(&system()).await.len();
    let missing = StreamId::new("agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9E").unwrap();
    let pair = [agent(), missing.clone()];
    let err = fx.export_tar(&pair, None).await.unwrap_err();
    assert!(matches!(err, ExportError::UnknownStream(s) if s == missing));
    let none = fx.export_tar(&[], None).await;
    assert!(matches!(none, Err(ExportError::NothingToExport)));
    let mut sink = Vec::new();
    let mut req = request(&[agent()], None);
    req.created_by.actor = fort_core::ledger::Actor::Runtime {};
    let refused = export(&fx.deps(), &req, ExportOut::Tar(&mut sink)).await;
    assert!(matches!(refused, Err(ExportError::Ledger(_))));
    assert!(sink.is_empty());
    assert_eq!(fx.entries(&system()).await.len(), before);
}

#[tokio::test(start_paused = true)]
async fn led_014_export_from_clock_regression() {
    // contract: LED-014 — `from` starts at the first entry (by seq) timestamped at or after
    // it, even when a later checkpoint was signed before `from` after the clock went back.
    let fx = Fx::standard().await;
    fx.clock.advance(Duration::from_secs(10));
    let from = fx.clock.now();
    fx.add(&agent(), 1).await;
    fx.clock
        .set_wall(from.saturating_sub(Duration::from_secs(9)));
    fx.add(&agent(), 1).await;
    fx.checkpoint(&agent()).await;
    fx.add(&agent(), 1).await;
    let (tar, _) = fx.export_tar(&[agent()], Some(from)).await.unwrap();
    let m = json(&member(&tar, "manifest.json"));
    let a = listed(&m, &agent());
    // Seq 6 (at `from`) is kept: the anchor is the checkpoint at 3, not the one at 7.
    let anchor = serde_json::json!({"kind": "checkpoint", "seq": 3});
    assert_eq!((&a["anchor"], a["from_seq"].as_u64()), (&anchor, Some(4)));
    let report = verify_tar_bytes(&tar, &fx.trusted(), None).unwrap();
    assert!(report.is_valid(), "{:?}", report.findings());
}
