//! `verify::verify_db` (M08i1), over the query fixture: it lives under `query` because the
//! fixture and `Limits` are private to it.

use std::sync::Mutex;

use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_testkit::FakeStore;

use super::oracle::{about, offline};
use super::*;
use crate::query::fixture::{Fx, agent, key, ledger_id, loss, seq, system};
use crate::startup::startup_check;
use crate::verify::{Severity, VerifyError, VerifyReport, verify_db, verify_db_with};

type Seen = (String, Option<u64>);

fn errors(r: &VerifyReport) -> Vec<Seen> {
    let bad = r
        .findings()
        .iter()
        .filter(|f| f.severity() == Severity::Error);
    bad.map(|f| (f.code.clone(), f.seq)).collect()
}

/// `verify_db` over `repo`, with every progress total it reported.
async fn run(repo: &dyn LedgerRepo) -> (Result<VerifyReport, VerifyError>, Vec<u64>) {
    let seen = Mutex::new(Vec::new());
    let r = verify_db(repo, &|n| seen.lock().unwrap().push(n)).await;
    (r, seen.into_inner().unwrap())
}

async fn clean(repo: &dyn LedgerRepo) -> VerifyReport {
    let (r, _) = run(repo).await;
    let r = r.unwrap();
    assert!(errors(&r).is_empty(), "{:?}", r.findings());
    r
}

/// An edit that keeps an `ocsf` entry schema-valid: only its hash no longer holds.
fn class(v: &mut serde_json::Value) {
    v["payload"]["class_uid"] = serde_json::Value::from(9);
}

#[tokio::test]
async fn ops_004_ledger_backup_chain_verified() {
    // contract: OPS-004
    let mut fx = Fx::new().await;
    fx.add(&agent(), 1_500);
    fx.checkpoint(&agent());
    fx.commit().await;
    let r = clean(&fx.repo).await;
    assert_eq!(r.entries_checked(), 1_501);
    let _ = clean(&Fx::rotated().await.repo).await;

    // An entry far older than the start-up window: `startup_check` passes, `verify_db` fails.
    fx.tamper(&agent(), seq(3), class).await;
    let start = startup_check(&fx.repo, &key(fx.signer), 1_000, &[]).await;
    assert!(start.is_ok_and(|s| s.healthy()));
    let (r, _) = run(&fx.repo).await;
    assert!(errors(&r.unwrap()).contains(&("hash_mismatch".into(), Some(3))));

    // The first of two checkpoints with a bad signature.
    let mut fx = Fx::new().await;
    fx.add(&agent(), 10);
    let first = fx.checkpoint(&agent());
    fx.add(&agent(), 10);
    fx.checkpoint(&agent());
    fx.commit().await;
    fx.forge_checkpoint(&agent(), first, |c| c.signature[0] ^= 1)
        .await;
    let (r, _) = run(&fx.repo).await;
    let bad = ("checkpoint_signature_invalid".into(), Some(first.get()));
    assert!(errors(&r.unwrap()).contains(&bad));

    // A stored purge entry with a bad signature.
    let mut fx = purged_stream(30).await;
    let at = fx.purge_with(&agent(), seq(20), None, |_| {}, false).await;
    fx.commit().await;
    let (r, _) = run(&fx.repo).await;
    assert!(errors(&r.unwrap()).contains(&("purge_invalid".into(), Some(at.get()))));

    // A checkpoint a purge left in the deleted prefix: `verify_range` never reads it.
    let mut fx = purged_stream(30).await;
    fx.purge(&agent(), seq(20)).await;
    fx.commit().await;
    let _ = clean(&fx.repo).await;
    fx.forge_checkpoint(&agent(), seq(10), |c| c.signature[0] ^= 1)
        .await;
    let (r, _) = run(&fx.repo).await;
    let bad = ("checkpoint_signature_invalid".into(), Some(10));
    assert!(errors(&r.unwrap()).contains(&bad));
    let range = LedgerQuery::new(&fx.repo)
        .verify_range(&agent(), 0, 0)
        .await;
    assert!(errors(&range.unwrap()).is_empty());

    // A damaged file.
    fx.repo.store.fail_next(StoreError::Corrupt);
    let (r, _) = run(&fx.repo).await;
    assert!(matches!(r, Err(VerifyError::Read { .. })));
}

/// `agent` with checkpoints at 10, 20 and `n`, ready to purge up to 20.
async fn purged_stream(n: u64) -> Fx {
    let mut fx = Fx::new().await;
    for _ in 0..2 {
        fx.add(&agent(), 10);
        fx.checkpoint(&agent());
    }
    fx.add(&agent(), n - 20);
    fx.checkpoint(&agent());
    fx.commit().await;
    fx
}

#[tokio::test]
async fn verify_db_findings_cap() {
    // 2,100 `info` findings: judged, where `verify_range` carries at most 2,000.
    let mut fx = Fx::new().await;
    for _ in 0..2_100 {
        fx.push(&agent(), loss(1));
    }
    fx.checkpoint(&agent());
    fx.commit().await;
    let r = clean(&fx.repo).await;
    assert!(r.findings().len() >= 2_100);
    let over = LedgerQuery::new(&fx.repo)
        .verify_range(&agent(), 0, 0)
        .await;
    assert!(matches!(
        over,
        Err(QueryError::TooManyFindings { valid: true, .. })
    ));

    // A reached cap fails the check, and the walk stops there.
    let mut fx = Fx::new().await;
    for _ in 0..20 {
        fx.push(&agent(), loss(1));
    }
    fx.add(&agent(), 980);
    fx.checkpoint(&agent());
    fx.commit().await;
    let seen = Mutex::new(Vec::new());
    let r = verify_db_with(&fx.repo, &|n| seen.lock().unwrap().push(n), 10, 20).await;
    assert!(matches!(r, Err(VerifyError::Read { .. })), "{r:?}");
    let last = seen.into_inner().unwrap().last().copied().unwrap_or(0);
    assert!(last < 100, "read {last} entries");
}

#[tokio::test]
async fn verify_db_reports_progress() {
    // A purged stream: the purge-anchor pre-pass reads the retained entries before the walk.
    let mut fx = purged_stream(12_000).await;
    fx.purge(&agent(), seq(20)).await;
    fx.commit().await;
    let (r, seen) = run(&fx.repo).await;
    let r = r.unwrap();
    assert!(errors(&r).is_empty(), "{:?}", r.findings());
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "not increasing");
    let last = seen.last().copied().unwrap_or(0);
    assert!(last >= r.entries_checked());
    // Retained entries are read twice: the pre-pass, then the walk.
    let retained = 12_000 - 20 + 1;
    assert!(last >= 2 * retained, "{last}");

    // A long `system` stream: the key-history pre-pass reads it ahead of the walk and reports
    // too, and the verdict is `verify_range`'s. (`loss` is not a `system` kind, so the pre-pass's
    // discarded findings there are parse findings only.)
    let mut fx = Fx::new().await;
    let cleared: EntryBody =
        serde_json::from_value(serde_json::json!({"kind": "global_policy_cleared", "payload": {}}))
            .unwrap();
    for _ in 0..12_000 {
        fx.push(&system(), cleared.clone());
    }
    fx.checkpoint(&system());
    fx.commit().await;
    let (r, seen) = run(&fx.repo).await;
    let r = r.unwrap();
    assert!(errors(&r).is_empty(), "{:?}", r.findings());
    let last = seen.last().copied().unwrap_or(0);
    assert!(last >= 2 * 12_000, "{last}");
    let range = LedgerQuery::new(&fx.repo)
        .verify_range(&system(), 0, 0)
        .await;
    assert!(errors(&range.unwrap()).is_empty());
}

#[tokio::test]
async fn verify_db_reports_checkpoint_progress() {
    // 99 checkpoints a purge left in the deleted prefix: reading them is progress too.
    let mut fx = Fx::new().await;
    for _ in 0..100 {
        fx.add(&agent(), 10);
        fx.checkpoint(&agent());
    }
    fx.add(&agent(), 10);
    fx.checkpoint(&agent());
    fx.purge(&agent(), seq(1_000)).await;
    fx.commit().await;
    let (r, seen) = run(&fx.repo).await;
    let r = r.unwrap();
    assert!(errors(&r).is_empty(), "{:?}", r.findings());
    // The retained entries are read twice (pre-pass, walk); the prefix adds its 99 rows.
    let retained = 11;
    let last = seen.last().copied().unwrap_or(0);
    assert!(last >= 2 * retained + 99, "{last}");
}

#[tokio::test]
async fn verify_db_empty_ledger() {
    let store = FakeStore::new();
    let meta = fort_store::types::LedgerMeta {
        ledger_id: ledger_id(),
        epoch: 1,
        created_at: fort_core::ledger::TimestampMs::from_millis(1),
    };
    store.init_meta(&meta).await.unwrap();
    let (r, seen) = run(&store).await;
    let r = r.unwrap();
    assert_eq!((r.entries_checked(), r.findings().len()), (0, 0));
    assert!(seen.is_empty());
}

/// `VerifyRange` and the export verifier are unchanged by the full backup check's limits
/// (decision `M08i1-g2` on #198).
#[tokio::test]
async fn limits_default_keeps_verify_range_and_export() {
    let today = Limits {
        chunk: CHUNK,
        range: MAX_RANGE,
        findings: MAX_FINDINGS,
        full: false,
    };
    assert_eq!(Limits::default(), today);
    assert_eq!(LIMITS, today);

    // A purge keeps its prefix's checkpoints; neither verifier reads them.
    let mut fx = Fx::new().await;
    for _ in 0..3 {
        fx.add(&agent(), 10);
        fx.checkpoint(&agent());
    }
    fx.purge(&agent(), seq(20)).await;
    fx.commit().await;
    fx.forge_checkpoint(&agent(), seq(10), |c| c.signature[0] ^= 1)
        .await;
    let small = Limits { chunk: 7, ..LIMITS };
    let on = LedgerQuery::new(&fx.repo)
        .verify_with(&agent(), (0, 0), small)
        .await;
    let on = about(on.unwrap().findings(), &agent());
    assert_eq!(on, offline(&fx.repo, fx.signer, &agent(), (0, 0)).await);
    assert!(!on.iter().any(|(_, at)| *at == Some(10)), "{on:?}");

    // More than 2,000 findings is still refused, with the verdict.
    let mut fx = Fx::new().await;
    for _ in 0..2_100 {
        fx.push(&agent(), loss(1));
    }
    fx.checkpoint(&agent());
    fx.commit().await;
    let over = LedgerQuery::new(&fx.repo)
        .verify_range(&agent(), 0, 0)
        .await;
    let expected = QueryError::TooManyFindings {
        valid: true,
        count: 2_100,
    };
    assert_eq!(format!("{over:?}"), format!("{:?}", Err::<(), _>(expected)));
}
