use super::oracle::{about, offline};
use super::*;
use fort_store::repos::LedgerRepo as _;
use serde_json::Value;

use crate::query::fixture::{Fx, agent, key, key_introduced, seq, system};

/// Chunks of 7, so the second introduction falls in a later chunk than the first checkpoint.
const SMALL: Limits = Limits {
    chunk: 7,
    range: MAX_RANGE,
    ..LIMITS
};

/// A second `key_introduced` for `key(1)` at a seq `ledger_keys` does not name, in a checkpointed
/// `system` chain: online `VerifyRange(system)` finds what offline does, `key(1)`'s checkpoints
/// failing on the unexpected introduction.
#[tokio::test]
async fn query_verify_range_system_key_events() {
    let mut fx = Fx::new().await;
    let again = fx.push(&system(), key_introduced(&key(1)));
    for _ in 0..10 {
        fx.push(&system(), key_introduced(&key(1)));
    }
    let late = fx.checkpoint(&system());
    fx.commit().await;
    let q = LedgerQuery::new(&fx.repo);
    let on = q.verify_with(&system(), (0, 0), SMALL).await.unwrap();
    assert!(!on.is_valid());
    let on = about(on.findings(), &system());
    let off = offline(&fx.repo, fx.signer, &system(), (0, 0)).await;
    assert_eq!(on, off);
    let bad = ("checkpoint_signature_invalid".to_owned(), Some(late.get()));
    assert!(on.contains(&bad), "{on:?}");
    assert!(again.get() > 1);
}

/// A valid checkpoint for seq 20 moved to row 35 (another chunk), the entries from 20 rewritten
/// and re-hashed: its signed head would only be compared within row 35's chunk, so the move is
/// reported at the row instead of passing unchecked.
#[tokio::test]
async fn query_verify_range_moved_checkpoint() {
    let mut fx = Fx::new().await;
    fx.add(&agent(), 20);
    fx.checkpoint(&agent());
    fx.add(&agent(), 15);
    fx.checkpoint(&agent());
    fx.add(&agent(), 5);
    fx.commit().await;
    let rows = fx
        .repo
        .store
        .checkpoints(&agent(), seq(20), seq(20))
        .await
        .unwrap();
    let old = rows.into_iter().next().unwrap();
    fx.forge_checkpoint(&agent(), seq(35), |c| {
        (c.head_hash, c.checkpoint_jcs) = (old.head_hash, old.checkpoint_jcs.clone());
        (c.signature, c.key_id) = (old.signature.clone(), old.key_id.clone());
    })
    .await;
    fx.drop_checkpoint(&agent(), seq(20));
    fx.rewrite_from(&agent(), seq(20), |v| {
        v["payload"]["class_uid"] = Value::from(9);
    })
    .await;
    let q = LedgerQuery::new(&fx.repo);
    let r = q.verify_with(&agent(), (0, 0), SMALL).await.unwrap();
    assert!(!r.is_valid());
    let moved = ("checkpoint_head_mismatch".to_owned(), Some(35));
    assert!(
        about(r.findings(), &agent()).contains(&moved),
        "{:?}",
        r.findings()
    );
}
