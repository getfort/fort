//! Retention purge (design/04 §3.8): LED-016 and LED-002.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "support/fixture.rs"]
mod fixture;
mod support;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ed25519_dalek::Signature;
use fixture::{DAY, Fx, member, other};
use fort_config::ledger::LedgerRetention;
use fort_core::ledger::payload::{EntryBody, PurgePayload};
use fort_core::ledger::{DurableSink, Seq, StreamId, TimestampMs};
use fort_ledger::retention::{self, PurgeOutcome, run_once};
use fort_ledger::startup::startup_check;
use fort_ledger::verify::verify_tar_bytes;
use fort_ledger::{hash, jcs};
use fort_store::repos::LedgerRepo;
use fort_store::types::Checkpoint;
use support::{T0, WAIT, agent, system};

fn day(d: u32) -> TimestampMs {
    T0.saturating_add(DAY.saturating_mul(d))
}

fn retention(max_age_days: u32, max_delete_per_run: u64) -> LedgerRetention {
    LedgerRetention {
        max_age_days,
        run_every_secs: 86_400,
        max_delete_per_run,
    }
}

/// 40 days of `agent` history: each day 5 entries and a checkpoint signed that day (the
/// checkpoint of day `d` is at seq `5d + 5`). The wall clock ends on day 40.
async fn forty_days() -> Fx {
    let fx = Fx::new(true).await;
    for d in 0..40 {
        fx.clock.set_wall(day(d));
        fx.add(&agent(), 5).await;
        fx.checkpoint(&agent()).await;
    }
    fx.clock.set_wall(day(40));
    fx
}

async fn run(fx: &Fx, cfg: &LedgerRetention) -> Vec<PurgeOutcome> {
    run_once(&fx.writer, fx.repo.as_ref(), &fx.clock, cfg).await
}

fn purged(outcomes: &[PurgeOutcome]) -> Vec<&retention::Purged> {
    let it = outcomes.iter().filter_map(|o| match o {
        PurgeOutcome::Purged(p) => Some(p),
        _ => None,
    });
    it.collect()
}

async fn payload(fx: &Fx, s: &StreamId, seq: u64) -> PurgePayload {
    let e = fx.entries(s).await;
    let e = e.iter().find(|e| e.core.seq.get() == seq).unwrap();
    match &e.core.body {
        EntryBody::Purge(p) => p.clone(),
        other => unreachable_kind(seq, other),
    }
}

#[expect(clippy::panic, reason = "a test helper")]
fn unreachable_kind(seq: u64, body: &EntryBody) -> ! {
    panic!("seq {seq} is a {} entry, not a purge", body.kind());
}

/// The payload carries the boundary checkpoint and the range, and its signature covers
/// `TAG_PURGE ‖ NUL ‖ JCS(payload without signature)`.
fn check_payload(fx: &Fx, pl: &PurgePayload) {
    assert_eq!((pl.purged.from_seq.get(), pl.purged.to_seq.get()), (1, 50));
    assert_eq!(pl.boundary.checkpoint.body.seq.get(), 50);
    let key = fx.key.verifying_key();
    assert!(fort_ledger::keys::verify_checkpoint(
        &key,
        &pl.boundary.checkpoint
    ));
    assert!(pl.prior_purge.is_none());
    let mut v = serde_json::to_value(pl).unwrap();
    v.as_object_mut().unwrap().remove("signature");
    let msg = [hash::TAG_PURGE, &[0], &jcs::to_vec(&v).unwrap()].concat();
    let text = pl.signature.as_str();
    let raw: Vec<u8> = (0..64)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let sig = Signature::from_bytes(&raw.try_into().unwrap());
    key.verify_strict(&msg, &sig).unwrap();
}

#[tokio::test(start_paused = true)]
async fn led_016_purge() {
    // contract: LED-016 — the purge deletes only a checkpoint-aligned prefix older than
    // `max_age_days`, never the head's range; its entry carries the boundary checkpoint and an
    // Ed25519 signature; with `max_age_days = 0` nothing is deleted.
    let fx = forty_days().await;
    assert!(run(&fx, &retention(0, 1_000_000)).await.is_empty());
    assert_eq!(fx.repo.purges.load(Ordering::SeqCst), 0);

    let out = run(&fx, &retention(30, 1_000_000)).await;
    let p = purged(&out);
    assert_eq!(p.len(), 1, "{out:?}");
    // The cutoff is day 10: the newest checkpoint before it is day 9's, at seq 50.
    assert_eq!((p[0].to.get(), p[0].entries_deleted), (50, 50));
    assert_eq!(p[0].entry.seq.get(), 201);
    let all = Seq::new(300).unwrap();
    let cps = fx.repo.store.checkpoints(&agent(), Seq::FIRST, all).await;
    let cps = cps.unwrap();
    let at = |seq| cps.iter().find(|c| c.seq.get() == seq).unwrap().ts;
    assert!(at(50) < day(10) && at(55) >= day(10));
    assert_eq!(fx.summary(&agent()).await.first_seq.get(), 51);
    let kept = fx.entries(&agent()).await;
    let kept: Vec<u64> = kept.iter().map(|e| e.core.seq.get()).collect();
    assert_eq!(kept, (51..=201).collect::<Vec<_>>());
    check_payload(&fx, &payload(&fx, &agent(), 201).await);

    // The export anchors on the purge and verifies; a forged range does not.
    let (mut tar, _) = fx.export_tar(&[system(), agent()], None).await.unwrap();
    let report = verify_tar_bytes(&tar, &fx.trusted(), None).unwrap();
    assert!(report.is_valid(), "{:?}", report.findings());
    let m: serde_json::Value = serde_json::from_slice(&member(&tar, "manifest.json")).unwrap();
    let mut listed = m["streams"].as_array().unwrap().iter();
    let a = listed.find(|s| s["stream_id"] == agent().as_str());
    let anchor = serde_json::json!({"kind": "purge", "seq": 201});
    assert_eq!(a.unwrap()["anchor"], anchor);
    let real = br#""purged":{"from_seq":1,"to_seq":50}"#;
    let at = tar.windows(real.len()).position(|w| w == real).unwrap();
    tar[at..at + real.len()].copy_from_slice(br#""purged":{"from_seq":1,"to_seq":49}"#);
    let forged = verify_tar_bytes(&tar, &fx.trusted(), None).unwrap();
    assert!(!forged.is_valid());
    assert!(forged.findings().iter().any(|f| f.code == "purge_invalid"));

    // Nothing more is old enough now.
    let again = run(&fx, &retention(30, 1_000_000)).await;
    assert!(purged(&again).is_empty());
}

#[tokio::test(start_paused = true)]
async fn led_016_purge_clock_regression() {
    // contract: LED-016 — successive purges continue one prefix: each names the previous purge
    // entry (the greatest seq, not the newest time, which a regressed clock reorders).
    let fx = forty_days().await;
    let cfg = retention(30, 12);
    assert_eq!(purged(&run(&fx, &cfg).await)[0].to.get(), 10);
    // The clock goes back two days: purge 2 is sealed after purge 1 but timestamped before it.
    fx.clock.set_wall(day(38));
    assert_eq!(purged(&run(&fx, &cfg).await)[0].to.get(), 20);
    let third = run(&fx, &cfg).await;
    assert_eq!(purged(&third)[0].to.get(), 30);
    let seqs: Vec<u64> = purged(&third).iter().map(|p| p.entry.seq.get()).collect();
    assert_eq!(seqs, [203]);
    let p1 = payload(&fx, &agent(), 201).await;
    let p2 = payload(&fx, &agent(), 202).await;
    let p3 = payload(&fx, &agent(), 203).await;
    assert!(p1.prior_purge.is_none());
    assert_eq!(p2.prior_purge.map(|p| p.seq.get()), Some(201));
    assert_eq!(p3.prior_purge.map(|p| p.seq.get()), Some(202));
    assert_eq!((p3.purged.from_seq.get(), p3.purged.to_seq.get()), (21, 30));
    let es = fx.entries(&agent()).await;
    let ts = |seq: u64| es.iter().find(|e| e.core.seq.get() == seq).unwrap().core.ts;
    assert!(ts(202) < ts(201), "the clock regressed between purges");
    let (tar, _) = fx.export_tar(&[system(), agent()], None).await.unwrap();
    let report = verify_tar_bytes(&tar, &fx.trusted(), None).unwrap();
    assert!(report.is_valid(), "{:?}", report.findings());
}

#[tokio::test(start_paused = true)]
async fn led_016_purge_refuses_unverified_boundary() {
    // contract: LED-016 — a boundary whose signature fails, or whose row time is not its signed
    // time, is never purged under; a backdated row time never makes a checkpoint eligible.
    let fx = forty_days().await;
    let at = |seq: u64, f: fn(&mut Checkpoint)| {
        let hook =
            move |v: &mut Vec<Checkpoint>| v.iter_mut().filter(|c| c.seq.get() == seq).for_each(f);
        fx.fault(|e| e.checkpoints = Some(Arc::new(hook)));
    };
    let faults: [fn(&mut Checkpoint); 2] = [|c| c.signature[0] ^= 1, |c| c.ts = day(1)];
    for f in faults {
        at(50, f);
        let out = run(&fx, &retention(30, 1_000_000)).await;
        let failed = |o: &PurgeOutcome| matches!(o, PurgeOutcome::Failed { stream_id, .. } if stream_id == &agent());
        assert!(out.iter().any(failed), "{out:?}");
        assert_eq!(fx.repo.purges.load(Ordering::SeqCst), 0);
        assert_eq!(fx.summary(&agent()).await.first_seq, Seq::FIRST);
    }
    at(100, |c| c.ts = day(0));
    let out = run(&fx, &retention(30, 1_000_000)).await;
    assert_eq!(
        purged(&out)[0].to.get(),
        50,
        "the signed time counts, not the row's"
    );
}

#[tokio::test(start_paused = true)]
async fn led_016_one_reader_pool() {
    // contract: LED-016 — with a read pool of one (a snapshot holds the only reader until
    // dropped), writer start, retention, export (LED-014) and start-up checks (LED-018) complete.
    let mut fx = forty_days().await;
    fx.repo.one_reader.store(true, Ordering::SeqCst);
    fx.restart().await;
    assert_eq!(purged(&run(&fx, &retention(30, 1_000_000)).await).len(), 1);
    fx.export_tar(&[system(), agent()], None).await.unwrap();
    let report = startup_check(fx.repo.as_ref(), &fx.key, 1000, &[]).await;
    assert!(report.unwrap().healthy());
}

#[tokio::test(start_paused = true)]
async fn led_002_purge_only_delete() {
    // contract: LED-002 — export, start-up checks, writer traffic and a disabled retention job
    // never delete; the writer's purge is the only caller of `purge_prefix`.
    let fx = Fx::standard().await;
    fx.export_tar(&[system(), agent(), other()], None)
        .await
        .unwrap();
    let report = startup_check(fx.repo.as_ref(), &fx.key, 1000, &[])
        .await
        .unwrap();
    assert!(report.healthy());
    fx.add(&agent(), 3).await;
    fx.writer.force_checkpoint(&agent(), WAIT).await.unwrap();
    fx.clock.advance(DAY.saturating_mul(400));
    assert!(run(&fx, &retention(0, 1000)).await.is_empty());
    let job = retention::spawn(
        fx.writer.clone(),
        Arc::clone(&fx.repo) as Arc<dyn LedgerRepo>,
        Arc::new(fx.clock.clone()),
        retention(0, 1000),
    );
    tokio::time::timeout(Duration::from_secs(1), job)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fx.repo.purges.load(Ordering::SeqCst), 0);
    for s in [system(), agent(), other()] {
        assert_eq!(fx.summary(&s).await.first_seq, Seq::FIRST);
    }
    assert_eq!(fx.entries(&agent()).await.len(), 8);

    // In the sources, only the writer's purge calls `purge_prefix` (a method call or a path to
    // it; a definition is not a call, and `verify_db`'s read-only wrapper refuses it). Test-only
    // files (`*_tests.rs`) are skipped: their fakes forward the trait method.
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut callers = Vec::new();
    let mut dirs = vec![src.clone()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if !p.to_string_lossy().ends_with("_tests.rs") {
                let text = std::fs::read_to_string(&p).unwrap();
                let calls =
                    text.matches(".purge_prefix(").count() + text.matches("::purge_prefix").count();
                for _ in 0..calls {
                    callers.push(p.strip_prefix(&src).unwrap().to_owned());
                }
            }
        }
    }
    assert_eq!(callers, [Path::new("writer/commit.rs")]);
}
