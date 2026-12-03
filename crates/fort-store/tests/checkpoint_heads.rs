//! SPA-332 (SEC-007): the latest checkpoint head of each ledger stream in `state.db`: the shared
//! suite on SQLite, what survives a reopen, a failed row inside a save, and malformed rows.
#![allow(
    clippy::disallowed_methods,
    reason = "tests inject faults and write malformed rows with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

#[path = "approvals/support/mod.rs"]
mod support;

use fort_core::OrgId;
use fort_core::ledger::{CheckpointRef, Hash32, Seq, StreamId};
use fort_store::StoreError;
use fort_store::repos::CheckpointHeadRepo;
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::TimestampMs;
use std::sync::Arc;
use support::Harness;

const T0: TimestampMs = TimestampMs::from_millis(1_700_000_000_000);

fn head(stream: &str, seq: u64, tag: u8) -> CheckpointRef {
    CheckpointRef {
        stream_id: StreamId::new(stream).unwrap(),
        head_seq: Seq::new(seq).unwrap(),
        head_hash: Hash32::from_bytes([tag; 32]),
    }
}

fn three() -> Vec<CheckpointRef> {
    vec![
        head("agent:01JB2K00000000000000000009", 9, 3),
        head("gateway", 2, 2),
        head("system", 5, 1),
    ]
}

// contract: conformance (engineering-standards §2), SEC-007, ARC-012
#[tokio::test]
async fn conformance_checkpoint_heads_sqlite() {
    let outcome =
        fort_store::conformance::checkpoint_heads::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: SEC-007
#[tokio::test]
async fn checkpoint_heads_survive_reopen() {
    let h = Harness::new().await;
    let org = OrgId::default();
    h.store.save(&org, &three(), T0).await.unwrap();
    // A second open of the same files, as a restarted process would make.
    let path = h.state.path().to_path_buf();
    let dir = path.parent().unwrap();
    let options = SqliteOptions::default();
    let state = SqliteDb::open(Db::State, &path, &options).await.unwrap();
    let ledger = SqliteDb::open(Db::Ledger, &dir.join("ledger.db"), &options)
        .await
        .unwrap();
    let reopened = SqliteStore::new(Arc::new(state), Arc::new(ledger)).unwrap();
    assert_eq!(reopened.all(&org).await.unwrap(), three());
}

// contract: SEC-007
#[tokio::test]
async fn checkpoint_heads_failed_row_rolls_back() {
    let h = Harness::new().await;
    let org = OrgId::default();
    // An insert for `gateway` aborts inside the transaction, after `system` was written.
    sqlx::query(
        "CREATE TRIGGER fail_gateway BEFORE INSERT ON ledger_checkpoint_heads \
         WHEN NEW.stream_id = 'gateway' BEGIN SELECT RAISE(ABORT, 'injected'); END",
    )
    .execute(&h.raw)
    .await
    .unwrap();
    let batch = [
        head("system", 1, 1),
        head("gateway", 2, 2),
        head("agent:01JB2K00000000000000000009", 3, 3),
    ];
    assert!(h.store.save(&org, &batch, T0).await.is_err());
    assert_eq!(h.store.all(&org).await.unwrap(), Vec::new());
}

/// Writes one malformed row beside the three valid ones, past the table's own checks.
async fn with_bad_row(stream: &str, seq: i64, hash: &[u8]) -> Harness {
    let h = Harness::new().await;
    h.store.save(&OrgId::default(), &three(), T0).await.unwrap();
    sqlx::query("PRAGMA ignore_check_constraints = ON")
        .execute(&h.raw)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO ledger_checkpoint_heads (org_id, stream_id, head_seq, head_hash, updated_at) \
         VALUES ('default', ?, ?, ?, 1)",
    )
    .bind(stream)
    .bind(seq)
    .bind(hash)
    .execute(&h.raw)
    .await
    .unwrap();
    h
}

// contract: SEC-007 — corrupt evidence is never skipped silently: the read fails as a whole.
#[tokio::test]
async fn checkpoint_heads_malformed_rows_fail_the_read() {
    let good = [1u8; 32];
    let cases = [
        (
            "a stream id that is not a stream",
            with_bad_row("agent:not-a-ulid", 4, &good).await,
        ),
        (
            "a head_seq of 0",
            with_bad_row("tools:01JB2K00000000000000000001", 0, &good).await,
        ),
        (
            "a hash of 31 bytes",
            with_bad_row("tools:01JB2K00000000000000000001", 4, &good[..31]).await,
        ),
    ];
    for (what, h) in cases {
        assert_eq!(
            h.store.all(&OrgId::default()).await,
            Err(StoreError::Corrupt),
            "{what}"
        );
    }
}

/// Heads saved under epoch 1 for `system` and `gateway`, then a trigger that aborts `ddl`.
async fn replace_failing(ddl: &'static str) -> Harness {
    let h = Harness::new().await;
    let org = OrgId::default();
    h.store
        .replace_all(&org, 1, &[head("system", 5, 1), head("gateway", 2, 2)], T0)
        .await
        .unwrap();
    sqlx::query(ddl).execute(&h.raw).await.unwrap();
    h
}

// contract: SEC-007 — a storage failure after `replace_all` began writing (the deletes and the
// first rows done) rolls everything back: the replaced rows, the deleted rows and the epoch.
#[tokio::test]
async fn sqlite_replace_all_rolls_back_mid_transaction() {
    let org = OrgId::default();
    let before = fort_store::types::SavedHeads {
        epoch: Some(1),
        heads: vec![head("gateway", 2, 2), head("system", 5, 1)],
    };
    // The epoch write, which comes after the deletes and every row.
    let h = replace_failing(
        "CREATE TRIGGER fail_epoch BEFORE INSERT ON schema_meta \
         WHEN NEW.key = 'checkpoint_heads_epoch' BEGIN SELECT RAISE(ABORT, 'injected'); END",
    )
    .await;
    let batch = [
        head("system", 9, 9),
        head("agent:01JB2K00000000000000000009", 3, 3),
    ];
    assert!(h.store.replace_all(&org, 2, &batch, T0).await.is_err());
    assert_eq!(h.store.saved(&org).await.unwrap(), before);
    // The second row's write, after the deletes and the first row.
    let h = replace_failing(
        "CREATE TRIGGER fail_second BEFORE INSERT ON ledger_checkpoint_heads \
         WHEN NEW.stream_id LIKE 'agent:%' BEGIN SELECT RAISE(ABORT, 'injected'); END",
    )
    .await;
    assert!(h.store.replace_all(&org, 2, &batch, T0).await.is_err());
    assert_eq!(h.store.saved(&org).await.unwrap(), before);
}

// contract: SEC-007 — a storage failure at any write of `accept_heads` (a row, the epoch, or the
// flag's own delete, the last statement) rolls everything back: the saved rows, the epoch and
// the flag are exactly as before, and the call is an error. The last case is what separates one
// transaction from two: heads committed first and the flag cleared after would leave the new
// heads and epoch behind when the delete fails.
#[tokio::test]
async fn sqlite_accept_heads_is_atomic() {
    let org = OrgId::default();
    let before = fort_store::types::SavedHeads {
        epoch: Some(1),
        heads: vec![head("gateway", 2, 2), head("system", 5, 1)],
    };
    let flagged_at = T0;
    let batch = [
        head("system", 9, 9),
        head("agent:01JB2K00000000000000000009", 3, 3),
    ];
    for (name, ddl) in [
        (
            "the second row",
            "CREATE TRIGGER fail_second BEFORE INSERT ON ledger_checkpoint_heads \
             WHEN NEW.stream_id LIKE 'agent:%' BEGIN SELECT RAISE(ABORT, 'injected'); END",
        ),
        (
            "the epoch write",
            "CREATE TRIGGER fail_epoch BEFORE INSERT ON schema_meta \
             WHEN NEW.key = 'checkpoint_heads_epoch' BEGIN SELECT RAISE(ABORT, 'injected'); END",
        ),
        (
            "the flag delete",
            "CREATE TRIGGER fail_flag BEFORE DELETE ON schema_meta \
             WHEN OLD.key = 'ledger_rollback' BEGIN SELECT RAISE(ABORT, 'injected'); END",
        ),
    ] {
        let h = replace_failing(ddl).await;
        h.store.mark_rollback_suspected(flagged_at).await.unwrap();
        assert!(
            h.store.accept_heads(&org, 2, &batch, T0).await.is_err(),
            "{name}: the call must fail"
        );
        assert_eq!(h.store.saved(&org).await.unwrap(), before, "{name}: saved");
        assert_eq!(
            h.store.rollback_suspected().await.unwrap(),
            Some(flagged_at),
            "{name}: the flag"
        );
    }
}
