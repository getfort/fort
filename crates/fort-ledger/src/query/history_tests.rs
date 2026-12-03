use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_store::types::Checkpoint;
use serde_json::Value;

use crate::jcs;
use crate::query::fixture::{Fx, agent, key, seq, system};
use crate::query::{LedgerQuery, RangeReport};

async fn verify(fx: &Fx) -> RangeReport {
    let q = LedgerQuery::new(&fx.repo);
    q.verify_range(&agent(), 0, 0).await.unwrap()
}

fn on_system(r: &RangeReport) -> Vec<(String, Option<u64>)> {
    let mine = r.findings().iter().filter(|f| f.stream == Some(system()));
    mine.map(|f| (f.code.clone(), f.seq)).collect()
}

/// Retention may purge the `system` entry that introduced a key: as offline, the history then
/// has no introduction (`unanchored_keys`, a warning) and no `seq_gap`.
#[tokio::test]
async fn query_verify_range_purged_key_history() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 3);
    fx.checkpoint(&agent());
    let cleared = || EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    fx.push(&system(), cleared());
    fx.push(&system(), cleared());
    fx.checkpoint(&system());
    fx.purge(&system(), seq(1)).await;
    fx.commit().await;
    let r = verify(&fx).await;
    assert!(r.is_valid(), "{:?}", r.findings());
    assert!(on_system(&r).is_empty(), "{:?}", on_system(&r));
    assert!(r.findings().iter().any(|f| f.code == "unanchored_keys"));
}

/// A `system` checkpoint whose signed body names a seq below the history entry is reported as
/// a corrupt checkpoint, never an arithmetic fault or a `TooLarge` request.
#[tokio::test]
async fn query_verify_range_history_checkpoint_seq() {
    let mut fx = Fx::rotated().await;
    fx.add(&agent(), 3);
    fx.checkpoint(&agent());
    fx.commit().await;
    fx.forge_checkpoint(&system(), seq(3), |c: &mut Checkpoint| {
        let mut body: Value = serde_json::from_slice(&c.checkpoint_jcs).unwrap();
        body["seq"] = Value::from(1);
        c.checkpoint_jcs = jcs::to_vec(&body).unwrap();
    })
    .await;
    let r = verify(&fx).await;
    assert!(!r.is_valid());
    let found = on_system(&r);
    let corrupt = ("checkpoint_head_mismatch".to_owned(), Some(3));
    assert!(found.contains(&corrupt), "{found:?}");
}

/// With no checkpoint after it, a `key_retired` moved later with its hash recomputed no longer
/// ends on the stored `system` head: no retirement fact, so the key's late checkpoint still
/// fails closed and the report is invalid.
#[tokio::test]
async fn query_verify_range_uncovered_history_head() {
    let mut fx = Fx::rotated_uncovered().await;
    fx.add(&agent(), 3);
    let late = fx.checkpoint_by(&agent(), &key(1), |_| {});
    fx.commit().await;
    let honest = verify(&fx).await;
    let tail = ("uncovered_tail".to_owned(), Some(3));
    assert_eq!(on_system(&honest), [tail]);

    let later = Value::from("2099-01-01T00:00:00.000Z");
    fx.rewrite_from(&system(), seq(3), |v| v["ts"] = later.clone())
        .await;
    let r = verify(&fx).await;
    assert!(!r.is_valid());
    let head = ("head_mismatch_manifest".to_owned(), Some(3));
    assert!(on_system(&r).contains(&head), "{:?}", on_system(&r));
    let on_agent = r.findings().iter().filter(|f| f.stream == Some(agent()));
    let late_bad = |f: &&crate::verify::Finding| {
        f.code == "checkpoint_signature_invalid" && f.seq == Some(late.get())
    };
    assert!(on_agent.clone().any(|f| late_bad(&f)));
}
