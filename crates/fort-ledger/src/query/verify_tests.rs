use fort_core::ledger::payload::PurgePayload;
use fort_core::ledger::{Hash32, LedgerId, StreamId};
use serde_json::Value;

use super::oracle::{Seen, about, offline};
use super::*;
use crate::query::fixture::{Fx, agent, key, loss, ocsf, other, seq, system};
use crate::verify::Severity;

/// The chunk size of the equality runs, so boundaries fall everywhere.
const SMALL: Limits = Limits {
    chunk: 7,
    range: MAX_RANGE,
    ..LIMITS
};

async fn online(fx: &Fx, s: &StreamId, bounds: (u64, u64), limits: Limits) -> RangeReport {
    LedgerQuery::new(&fx.repo)
        .verify_with(s, bounds, limits)
        .await
        .unwrap()
}

/// Online `VerifyRange` in chunks of 7 finds exactly what offline `verify` finds about the
/// stream in an export of the same range; returns those findings.
async fn same(fx: &Fx, s: &StreamId, bounds: (u64, u64), case: &str) -> Vec<Seen> {
    let on = about(online(fx, s, bounds, SMALL).await.findings(), s);
    let off = offline(&fx.repo, fx.signer, s, bounds).await;
    assert_eq!(on, off, "{case}");
    on
}

fn has(found: &[Seen], code: &str, at: u64) -> bool {
    found.iter().any(|(c, s)| c == code && *s == Some(at))
}

fn errors(r: &RangeReport) -> Vec<Seen> {
    let bad = r
        .findings()
        .iter()
        .filter(|f| f.severity() == Severity::Error);
    bad.map(|f| (f.code.clone(), f.seq)).collect()
}

/// An edit that keeps an `ocsf` entry schema-valid: only its hash no longer holds.
fn class(n: u64) -> impl Fn(&mut Value) {
    move |v: &mut Value| v["payload"]["class_uid"] = Value::from(n)
}

/// Only `uncovered_tail` warnings.
fn intact(found: &[Seen]) -> bool {
    found.iter().all(|(c, _)| c == "uncovered_tail")
}

#[tokio::test]
async fn query_verify_range_equals_offline() {
    equal_intact_and_clock().await;
    equal_purges().await;
    equal_boundary_earlier().await;
    equal_checkpoints().await;
    equal_long_and_purged().await;
}

async fn equal_intact_and_clock() {
    // An intact stream, whole and in parts.
    let mut fx = Fx::new().await;
    for _ in 0..3 {
        fx.add(&agent(), 10);
        fx.checkpoint(&agent());
    }
    fx.commit().await;
    assert!(same(&fx, &agent(), (0, 0), "intact").await.is_empty());
    for b in [(5, 25), (12, 18), (11, 11)] {
        assert!(
            intact(&same(&fx, &agent(), b, "intact part").await),
            "{b:?}"
        );
    }

    // A clock step back at a chunk boundary (chunks of 7 from seq 1: 8 starts the second).
    let mut fx = Fx::new().await;
    fx.add(&agent(), 7);
    fx.step(-10_000);
    fx.add(&agent(), 5);
    fx.step(20_000);
    fx.checkpoint(&agent());
    fx.commit().await;
    let found = same(&fx, &agent(), (0, 0), "clock step back").await;
    assert_eq!(found, vec![("clock_regression".into(), Some(8))]);
}

async fn equal_purges() {
    // Two retained purges on opposite sides of a boundary (24 | 25 from 11): the first names a
    // non-purge entry as its prior, the second a predecessor that is not the first.
    let mut fx = Fx::new().await;
    fx.add(&agent(), 5);
    fx.checkpoint(&agent());
    fx.add(&agent(), 5);
    fx.checkpoint(&agent());
    fx.add(&agent(), 13);
    let p1 = fx
        .purge_with(&agent(), seq(5), Some(seq(20)), |_| {}, true)
        .await;
    let p2 = fx
        .purge_with(&agent(), seq(10), Some(seq(23)), |_| {}, true)
        .await;
    assert_eq!((p1.get(), p2.get()), (24, 25));
    fx.add(&agent(), 5);
    fx.checkpoint(&agent());
    fx.commit().await;
    let found = same(&fx, &agent(), (0, 0), "two purges").await;
    assert!(has(&found, "purge_invalid", 24) && has(&found, "purge_invalid", 25));
}

async fn equal_boundary_earlier() {
    // A purge whose boundary (9) lies in an earlier chunk than the purge entry (20): read with a
    // point read, so an altered boundary entry is caught by the purge check too.
    let mut fx = Fx::new().await;
    fx.add(&agent(), 9);
    fx.checkpoint(&agent());
    fx.add(&agent(), 10);
    let forged = fx.forged_purge(&agent(), seq(9));
    assert_eq!(forged.get(), 20);
    fx.add(&agent(), 2);
    fx.checkpoint(&agent());
    fx.commit().await;
    assert!(
        same(&fx, &agent(), (0, 0), "boundary earlier")
            .await
            .is_empty()
    );
    fx.tamper(&agent(), seq(9), class(7)).await;
    let found = same(&fx, &agent(), (0, 0), "boundary earlier, altered").await;
    assert!(has(&found, "purge_invalid", 20) && has(&found, "hash_mismatch", 9));
}

async fn equal_checkpoints() {
    // The only earlier checkpoint deleted: the range anchors at genesis, and the next
    // checkpoint's predecessor is missing.
    let mut fx = Fx::new().await;
    fx.add(&agent(), 10);
    fx.checkpoint(&agent());
    fx.add(&agent(), 10);
    fx.checkpoint(&agent());
    fx.add(&agent(), 5);
    fx.commit().await;
    fx.drop_checkpoint(&agent(), seq(10));
    let found = same(&fx, &agent(), (12, 25), "earlier checkpoint deleted").await;
    assert!(has(&found, "checkpoint_chain_broken", 20));

    // A bad signature on the checkpoint that ends a chunk (14), and an uncovered head.
    let mut fx = Fx::new().await;
    fx.add(&agent(), 14);
    fx.checkpoint(&agent());
    fx.add(&agent(), 6);
    fx.commit().await;
    fx.forge_checkpoint(&agent(), seq(14), |c| c.signature[0] ^= 1)
        .await;
    let found = same(&fx, &agent(), (0, 0), "bad signature, uncovered head").await;
    assert!(has(&found, "checkpoint_signature_invalid", 14));
    assert!(has(&found, "uncovered_tail", 20));
}

async fn equal_long_and_purged() {
    // A range starting more than 10,000 entries past its anchor (genesis).
    let mut fx = Fx::new().await;
    fx.add(&agent(), 10_050);
    fx.commit().await;
    let found = same(&fx, &agent(), (10_020, 10_040), "long walk").await;
    assert!(has(&found, "uncovered_tail", 10_040));

    // A purged stream, the range starting after first_seq with no checkpoint between.
    let mut fx = Fx::new().await;
    fx.add(&agent(), 10);
    fx.checkpoint(&agent());
    fx.add(&agent(), 20);
    fx.purge(&agent(), seq(10)).await;
    fx.add(&agent(), 9);
    fx.checkpoint(&agent());
    fx.commit().await;
    assert!(
        same(&fx, &agent(), (15, 0), "purged, later start")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn query_verify_range_findings() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 10);
    fx.checkpoint(&agent());
    fx.add(&agent(), 10);
    fx.checkpoint(&agent());
    fx.commit().await;
    let q = LedgerQuery::new(&fx.repo);
    let report = q.verify_range(&agent(), 0, 0).await.unwrap();
    assert!(report.is_valid() && report.findings().is_empty());
    assert_eq!(
        (report.entries_checked(), report.checkpoints_checked()),
        (20, 2)
    );

    // A tampered entry.
    fx.tamper(&agent(), seq(4), class(9)).await;
    let r = q.verify_range(&agent(), 0, 0).await.unwrap();
    assert_eq!(errors(&r), vec![("hash_mismatch".into(), Some(4))]);
    fx.repo.t.entries.lock().unwrap().clear();

    // A bad checkpoint signature.
    fx.forge_checkpoint(&agent(), seq(10), |c| c.signature[5] ^= 0x10)
        .await;
    let r = q.verify_range(&agent(), 0, 0).await.unwrap();
    assert!(errors(&r).contains(&("checkpoint_signature_invalid".into(), Some(10))));
    fx.repo.t.checkpoints.lock().unwrap().clear();

    // A valid signature over a head the rewritten suffix no longer hashes to.
    fx.rewrite_from(&agent(), seq(5), class(99)).await;
    let r = q.verify_range(&agent(), 0, 0).await.unwrap();
    let e = errors(&r);
    assert!(
        e.contains(&("checkpoint_head_mismatch".into(), Some(10))),
        "{e:?}"
    );
    assert!(
        !e.iter()
            .any(|(c, _)| c == "hash_mismatch" || c == "prev_hash_mismatch")
    );
    fx.repo.t.entries.lock().unwrap().clear();

    // A checkpoint signed by a key after its retirement; one for another stream; one for
    // another ledger.
    let mut fx = Fx::rotated().await;
    fx.add(&agent(), 3);
    let late = fx.checkpoint_by(&agent(), &key(1), |_| {});
    fx.add(&agent(), 3);
    let elsewhere = fx.checkpoint_by(&agent(), &key(2), |b| b.stream_id = other());
    fx.add(&agent(), 3);
    let foreign = LedgerId::parse_upper("01JB2K6Y8Q9V3W4X5Y6Z7A8B91").unwrap();
    let ledger = fx.checkpoint_by(&agent(), &key(2), |b| b.ledger_id = foreign);
    fx.commit().await;
    let found = same(&fx, &agent(), (0, 0), "key and identity").await;
    assert!(has(&found, "checkpoint_signature_invalid", late.get()));
    assert!(has(&found, "checkpoint_head_mismatch", elsewhere.get()));
    assert!(has(&found, "checkpoint_head_mismatch", ledger.get()));

    // The walk limit.
    let limits = Limits {
        chunk: 7,
        range: 8,
        ..LIMITS
    };
    let q = LedgerQuery::new(&fx.repo);
    let over = q.verify_with(&agent(), (0, 9), limits).await;
    assert!(matches!(over, Err(QueryError::TooLarge)));
    assert!(q.verify_with(&agent(), (0, 8), limits).await.is_ok());
}

/// A `key_retired` whose time was moved later and its hash recomputed no longer reaches the
/// signed `system` checkpoint, so it gives no retirement: the key's late checkpoint fails
/// closed instead of passing inside a widened window.
#[tokio::test]
async fn query_verify_range_key_history_authenticated() {
    let mut fx = Fx::rotated().await;
    fx.add(&agent(), 3);
    let late = fx.checkpoint_by(&agent(), &key(1), |_| {});
    fx.add(&agent(), 3);
    fx.commit().await;
    let honest = online(&fx, &agent(), (0, 0), SMALL).await;
    assert!(has(
        &about(honest.findings(), &agent()),
        "checkpoint_signature_invalid",
        late.get()
    ));
    assert!(about(honest.findings(), &system()).is_empty());

    let later = Value::from("2099-01-01T00:00:00.000Z");
    fx.rewrite_from(&system(), seq(3), |v| v["ts"] = later.clone())
        .await;
    let r = online(&fx, &agent(), (0, 0), SMALL).await;
    assert!(!r.is_valid());
    assert!(has(
        &about(r.findings(), &agent()),
        "checkpoint_signature_invalid",
        late.get()
    ));
    assert!(has(
        &about(r.findings(), &system()),
        "checkpoint_head_mismatch",
        3
    ));
}

#[tokio::test]
async fn query_verify_range_chunks() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 25_000);
    fx.checkpoint(&agent());
    fx.commit().await;
    let q = LedgerQuery::new(&fx.repo);
    let r = q.verify_range(&agent(), 0, 0).await.unwrap();
    assert!(
        r.is_valid() && r.findings().is_empty(),
        "{:?}",
        r.findings()
    );
    assert_eq!(r.entries_checked(), 25_000);
    // The last entry of the first chunk, then the first of the second: each found once.
    for at in [10_000, 10_001] {
        fx.tamper(&agent(), seq(at), class(3)).await;
        let r = q.verify_range(&agent(), 0, 0).await.unwrap();
        assert_eq!(errors(&r), vec![("hash_mismatch".into(), Some(at))]);
        fx.repo.t.entries.lock().unwrap().clear();
    }

    // No checkpoint for 30,000 entries: every read is still at most 10,000 entries.
    let mut fx = Fx::new().await;
    fx.add(&agent(), 30_000);
    fx.commit().await;
    let r = LedgerQuery::new(&fx.repo)
        .verify_range(&agent(), 0, 0)
        .await
        .unwrap();
    assert_eq!(r.entries_checked(), 30_000);
    let reads = fx.repo.t.reads.lock().unwrap().clone();
    assert!(
        reads.len() >= 3 && reads.iter().all(|n| *n <= CHUNK),
        "{reads:?}"
    );
}

#[tokio::test]
async fn query_verify_range_checkpoint_chain() {
    let mut fx = Fx::new().await;
    for _ in 0..3 {
        fx.add(&agent(), 5_000);
        fx.checkpoint(&agent());
        fx.add(&agent(), 5_000);
    }
    fx.commit().await;
    // Checkpoints at 5,000, 15,000 and 25,000; 15,000 deleted.
    fx.drop_checkpoint(&agent(), seq(15_000));
    let r = LedgerQuery::new(&fx.repo)
        .verify_range(&agent(), 0, 25_000)
        .await
        .unwrap();
    assert_eq!(
        errors(&r),
        vec![("checkpoint_chain_broken".into(), Some(25_000))]
    );
    let whole = offline(&fx.repo, fx.signer, &agent(), (0, 25_000)).await;
    assert_eq!(about(r.findings(), &agent()), whole);
}

#[tokio::test]
async fn query_verify_range_observations() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 2);
    fx.push(&agent(), ocsf("uid-1"));
    fx.add(&agent(), 4);
    fx.step(-10_000);
    fx.push(&agent(), loss(5));
    fx.push(&agent(), ocsf("uid-1"));
    // Not signed before its key was introduced.
    fx.step(20_000);
    fx.checkpoint(&agent());
    fx.commit().await;
    let found = same(&fx, &agent(), (0, 0), "observations").await;
    assert!(has(&found, "clock_regression", 8));
    assert!(has(&found, "loss_recorded", 8));
    assert!(has(&found, "duplicate_ocsf_uid", 9));
    let r = online(&fx, &agent(), (0, 0), SMALL).await;
    assert!(r.is_valid());
    assert_eq!(r.streams()[0].loss_total, 5);
}

#[tokio::test]
async fn query_verify_range_between_checkpoints() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 1_000);
    fx.checkpoint(&agent());
    fx.add(&agent(), 1_000);
    fx.checkpoint(&agent());
    fx.commit().await;
    let q = LedgerQuery::new(&fx.repo);
    let r = q.verify_range(&agent(), 1_500, 0).await.unwrap();
    assert!(r.is_valid() && r.findings().is_empty());
    assert_eq!(
        r.entries_checked(),
        1_000,
        "walked from the anchor at 1,000"
    );
    let r = q.verify_range(&agent(), 2, 900).await.unwrap();
    assert_eq!(r.entries_checked(), 900, "no checkpoint before 2: genesis");
    assert!(r.is_valid());
    fx.tamper(&agent(), seq(1_200), class(4)).await;
    let r = q.verify_range(&agent(), 1_500, 0).await.unwrap();
    assert_eq!(errors(&r), vec![("hash_mismatch".into(), Some(1_200))]);
}

#[tokio::test]
async fn query_verify_range_endpoints() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 1_000);
    fx.checkpoint(&agent());
    fx.add(&agent(), 200);
    fx.checkpoint(&agent());
    fx.add(&agent(), 50);
    fx.commit().await;
    for (b, tail) in [
        ((0, 1_150), 1_150),
        ((0, 0), 1_250),
        ((1_100, 1_250), 1_250),
    ] {
        let found = same(&fx, &agent(), b, "endpoints").await;
        assert_eq!(found, vec![("uncovered_tail".into(), Some(tail))], "{b:?}");
        let r = online(&fx, &agent(), b, LIMITS).await;
        assert!(r.is_valid());
    }
    let q = LedgerQuery::new(&fx.repo);
    for (b, field) in [((9, 8), "from_seq"), ((0, 1_251), "to_seq")] {
        let refused = q.verify_range(&agent(), b.0, b.1).await;
        assert!(
            matches!(refused, Err(QueryError::BadFilter(f)) if f == field),
            "{b:?}"
        );
    }
    let unknown = q.verify_range(&other(), 0, 0).await;
    assert!(matches!(unknown, Err(QueryError::NotFound)));
}

#[tokio::test]
async fn query_verify_range_anchor_checked() {
    // The anchors before `from` (100 and 300) carry the same faults as checkpoints inside the
    // range (200 and 400): each is reported at its own seq.
    let mut fx = Fx::rotated().await;
    fx.add(&agent(), 100);
    fx.checkpoint_by(&agent(), &key(1), |_| {});
    fx.add(&agent(), 100);
    fx.checkpoint_by(&agent(), &key(1), |_| {});
    fx.add(&agent(), 100);
    fx.checkpoint_by(&agent(), &key(2), |b| b.stream_id = other());
    fx.add(&agent(), 100);
    fx.checkpoint_by(&agent(), &key(2), |b| b.stream_id = other());
    fx.add(&agent(), 10);
    fx.commit().await;
    let found = same(&fx, &agent(), (150, 250), "retired anchor").await;
    assert!(has(&found, "checkpoint_signature_invalid", 100));
    assert!(has(&found, "checkpoint_signature_invalid", 200));
    assert!(has(&found, "anchor_mismatch", 101));
    let found = same(&fx, &agent(), (350, 0), "foreign anchor").await;
    assert!(has(&found, "checkpoint_head_mismatch", 300));
    assert!(has(&found, "checkpoint_head_mismatch", 400));
    assert!(has(&found, "anchor_mismatch", 301));
}

/// `n` entries with checkpoints at 500, 1,000 and `n`; the prefix to 500 purged normally,
/// then to 1,000 by the purge `edit`ed (and signed again when `sign`) naming `prior`.
async fn purged(
    n: u64,
    prior: Option<u64>,
    edit: impl FnOnce(&mut PurgePayload),
    sign: bool,
) -> (Fx, Seq) {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 500);
    fx.checkpoint(&agent());
    fx.add(&agent(), 500);
    fx.checkpoint(&agent());
    fx.add(&agent(), n - 1_000);
    fx.checkpoint(&agent());
    let first = fx.purge(&agent(), seq(500)).await;
    let prior = prior.map_or(first, seq);
    let anchor = fx
        .purge_with(&agent(), seq(1_000), Some(prior), edit, sign)
        .await;
    fx.commit().await;
    (fx, anchor)
}

/// On a purged stream the anchor sits at `first_seq - 1`: a walk over the limit is refused
/// before any entry is read to find the anchoring purge.
#[tokio::test]
async fn query_verify_range_purged_limit_first() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 20);
    fx.checkpoint(&agent());
    fx.add(&agent(), 30);
    fx.checkpoint(&agent());
    fx.purge(&agent(), seq(20)).await;
    fx.commit().await;
    fx.repo.t.reads.lock().unwrap().clear();
    let limits = Limits {
        chunk: 7,
        range: 10,
        ..LIMITS
    };
    let q = LedgerQuery::new(&fx.repo);
    let over = q.verify_with(&agent(), (0, 0), limits).await;
    assert!(matches!(over, Err(QueryError::TooLarge)));
    assert!(fx.repo.t.reads.lock().unwrap().is_empty());
}

#[tokio::test]
async fn query_verify_range_purge_checked() {
    // The purge anchoring 1,001 lies far beyond the range.
    let (fx, anchor) = purged(25_000, None, |_| {}, true).await;
    assert_eq!(anchor.get(), 25_002);
    let q = LedgerQuery::new(&fx.repo);
    let r = q.verify_range(&agent(), 1_001, 2_000).await.unwrap();
    assert!(r.is_valid() && errors(&r).is_empty(), "{:?}", r.findings());
    assert_eq!(r.entries_checked(), 1_000);

    // A bad signature alone: purge_invalid, and the boundary still anchors.
    let (fx, anchor) = purged(2_500, None, |_| {}, false).await;
    let r = online(&fx, &agent(), (1_001, 2_000), LIMITS).await;
    assert_eq!(
        errors(&r),
        vec![("purge_invalid".into(), Some(anchor.get()))]
    );
    let found = same(&fx, &agent(), (1_001, 0), "bad purge signature").await;
    assert!(has(&found, "purge_invalid", anchor.get()));
    assert!(!found.iter().any(|(c, _)| c == "anchor_mismatch"));

    // A boundary hash the first retained entry does not link to.
    let forged = Hash32::from_bytes([7; 32]);
    let (fx, _) = purged(2_500, None, |p| p.boundary.hash = forged, true).await;
    let r = online(&fx, &agent(), (1_001, 2_000), LIMITS).await;
    assert!(errors(&r).contains(&("anchor_mismatch".into(), Some(1_001))));
    let found = same(&fx, &agent(), (1_001, 0), "boundary hash").await;
    assert!(has(&found, "anchor_mismatch", 1_001));

    // A broken link to the prior purge (it names seq 2,400, not the purge at 2,501).
    let (fx, anchor) = purged(2_500, Some(2_400), |_| {}, true).await;
    let r = online(&fx, &agent(), (1_001, 2_000), LIMITS).await;
    assert_eq!(
        errors(&r),
        vec![("purge_invalid".into(), Some(anchor.get()))]
    );
    let found = same(&fx, &agent(), (1_001, 0), "prior purge").await;
    assert!(has(&found, "purge_invalid", anchor.get()));
}

#[tokio::test]
async fn query_verify_range_too_many_findings() {
    // 3,000 loss entries: 3,000 info findings, more than one report carries.
    let mut fx = Fx::new().await;
    for _ in 0..3_000 {
        fx.push(&agent(), loss(1));
    }
    fx.checkpoint(&agent());
    fx.commit().await;
    let q = LedgerQuery::new(&fx.repo);
    let over = q.verify_range(&agent(), 0, 0).await;
    assert!(
        matches!(
            over,
            Err(QueryError::TooManyFindings {
                valid: true,
                count: 3_000
            })
        ),
        "{over:?}"
    );
    let r = q.verify_range(&agent(), 1, 1_999).await.unwrap();
    assert_eq!(
        r.findings().len(),
        2_000,
        "1,999 losses and the uncovered tail"
    );
    assert!(r.is_valid());
}
