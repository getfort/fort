//! M08h3: the SQLite `ApplyStepUpRepo` (AUTH-019): the conformance suite, and the cases that
//! need the backend: a stored row changed in place, a reopened store, and the outbox drain of
//! `bundle_applied` at both payload versions (LED-009).
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "test fixture failures stop the test; raw SQL tampers with stored rows"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "s, p, r, k name the store, principal, row and key as in the conformance suite"
)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use fort_core::ActorRef;
use fort_core::approval::ChallengeState;
use fort_core::stepup::ApplyPurpose;
use fort_store::StoreError;
use fort_store::conformance::apply_step_up::{self as suite, TTL, key, principal, proof, row};
use fort_store::repos::{ApplyStepUpRepo, LedgerOutboxRepo};
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::{ApplyStepUp, StageApply, StepUpUse, StoredBundle, TimestampMs};
use serde_json::json;
use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

static STATE: Migrator = sqlx::migrate!("migrations/state");

const T0: i64 = 1_700_000_000_000;

fn dir() -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("m08h3-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn open(dir: &Path) -> SqliteStore {
    let options = SqliteOptions::default();
    let state = SqliteDb::open(Db::State, &dir.join("state.db"), &options)
        .await
        .unwrap();
    let ledger = SqliteDb::open(Db::Ledger, &dir.join("ledger.db"), &options)
        .await
        .unwrap();
    SqliteStore::new(Arc::new(state), Arc::new(ledger)).unwrap()
}

async fn harness() -> (SqliteStore, SqlitePool, PathBuf) {
    let dir = dir();
    let raw = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(dir.join("state.db"))
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
    STATE.run(&raw).await.unwrap();
    (open(&dir).await, raw, dir)
}

async fn fresh() -> SqliteStore {
    harness().await.0
}

fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

// contract: conformance (engineering-standards §2), AUTH-019, ARC-011
#[tokio::test]
async fn conformance_apply_step_up_sqlite() {
    assert_eq!(suite::run(fresh).await, Ok(()));
}

// contract: AUTH-019, conformance (engineering-standards §2)
#[tokio::test]
async fn conformance_apply_step_up_local_sqlite() {
    assert_eq!(suite::local::run(fresh).await, Ok(()));
}

// contract: API-006, AUTH-019, conformance (engineering-standards §2)
#[tokio::test]
async fn conformance_bundle_stage_with_proof_sqlite() {
    assert_eq!(
        fort_store::conformance::apply_step_up_stage::run(fresh).await,
        Ok(())
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_apply_binding_swap_matrix() {
    assert_eq!(suite::swap_matrix(&fresh().await).await, Ok(()));
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_apply_proof_single_use() {
    assert_eq!(suite::single_use(&fresh().await).await, Ok(()));
}

/// Raw SQL that changes one stored column of row `id`.
const TAMPERS: &[(&str, &str)] = &[
    (
        "summary",
        "UPDATE apply_step_ups SET summary_json = summary_json || ' ' WHERE id = ?1",
    ),
    (
        "digest column",
        "UPDATE apply_step_ups SET widening_digest = zeroblob(32) WHERE id = ?1",
    ),
    (
        "bundle",
        "UPDATE apply_step_ups SET bundle_hash = zeroblob(32) WHERE id = ?1",
    ),
    (
        "base",
        "UPDATE apply_step_ups SET base_hash = NULL WHERE id = ?1",
    ),
    (
        "purpose",
        "UPDATE apply_step_ups SET purpose = 'preapprove' WHERE id = ?1",
    ),
    (
        "binding digest",
        "UPDATE apply_step_ups SET binding_digest = zeroblob(32) WHERE id = ?1",
    ),
];

// contract: AUTH-019
#[tokio::test]
async fn auth_019_find_valid_skips_a_row_whose_method_and_epoch_disagree() {
    // A completed OIDC pre-approval whose epoch column is set by hand (or a local one whose is
    // cleared): `verify_local` refuses it on read, so it is neither found nor spent.
    for (what, sql) in [
        (
            "an OIDC row with an epoch",
            "UPDATE apply_step_ups SET local_credential_epoch = 3 WHERE id = ?1",
        ),
        (
            "a row marked local with no epoch",
            "UPDATE apply_step_ups SET method = 'local_password', issuer = NULL WHERE id = ?1",
        ),
    ] {
        let (s, raw, _) = harness().await;
        let p = principal(&s, 0, "local_tamper").await.unwrap();
        let who = ActorRef::principal(p);
        let r = row(
            1,
            p,
            ApplyPurpose::Preapprove,
            &who,
            T0 + 60_000,
            "local_tamper",
        )
        .unwrap();
        s.create(&r, 3).await.unwrap();
        s.complete(
            r.id,
            &proof(&r, "local_tamper").unwrap(),
            TTL,
            at(T0 + 5_000),
        )
        .await
        .unwrap();
        let k = key(&r);
        assert!(s.find_valid(&k, at(T0 + 6_000)).await.unwrap().is_some());
        sqlx::query(sql)
            .bind(r.id.to_string())
            .execute(&raw)
            .await
            .unwrap();
        let read = s.get(r.id).await.unwrap().unwrap();
        assert_eq!(
            read.verify_local(),
            Err(StoreError::Constraint("local_apply_epoch")),
            "{what}"
        );
        assert_eq!(
            s.find_valid(&k, at(T0 + 6_000)).await.unwrap(),
            None,
            "{what}"
        );
        let spent = s
            .consume(
                r.id,
                &k,
                fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::from_parts(1, 9)),
                at(T0 + 6_000),
            )
            .await;
        assert!(spent.is_err(), "{what}");
    }
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_tampered_snapshot_is_binding_mismatch() {
    let mismatch = Some(StoreError::Constraint("binding_mismatch"));
    for (n, (what, sql)) in (1u128..).zip(TAMPERS) {
        let (s, raw, _) = harness().await;
        let p = principal(&s, 0, "tamper").await.unwrap();
        let who = ActorRef::principal(p);
        // A completed row, changed after the fact: it is neither found nor spent, and a
        // render (`verify_binding`) refuses it.
        let r = row(n, p, ApplyPurpose::Apply, &who, T0 + 60_000, "tamper").unwrap();
        s.create(&r, 3).await.unwrap();
        s.complete(r.id, &proof(&r, "tamper").unwrap(), TTL, at(T0 + 5_000))
            .await
            .unwrap();
        sqlx::query(*sql)
            .bind(r.id.to_string())
            .execute(&raw)
            .await
            .unwrap();
        let read = s.get(r.id).await.unwrap().unwrap();
        assert_eq!(
            read.verify_binding(),
            Err(StoreError::Constraint("binding_mismatch")),
            "{what}"
        );
        let k = key(&r);
        assert_eq!(
            s.find_valid(&k, at(T0 + 6_000)).await.unwrap(),
            None,
            "find_valid, {what}"
        );
        let spent = s
            .consume(
                r.id,
                &k,
                fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::from_parts(1, 9)),
                at(T0 + 6_000),
            )
            .await;
        assert_eq!(spent.err(), mismatch, "consume, {what}");
        // A waiting row, changed before the proof arrives, is not completed.
        let w = row(n + 100, p, ApplyPurpose::Apply, &who, T0 + 60_000, "tamper").unwrap();
        s.create(&w, 3).await.unwrap();
        sqlx::query(*sql)
            .bind(w.id.to_string())
            .execute(&raw)
            .await
            .unwrap();
        let done = s
            .complete(w.id, &proof(&w, "tamper").unwrap(), TTL, at(T0 + 5_000))
            .await;
        assert_eq!(done.err(), mismatch, "complete, {what}");
        assert_eq!(
            s.get(w.id).await.unwrap().unwrap().state,
            ChallengeState::Waiting,
            "{what}"
        );
    }
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_tampered_principal_column_is_binding_mismatch() {
    // The `principal_id` column changed alone (to another existing principal).
    let (s, raw, _) = harness().await;
    let p = principal(&s, 0, "tamper").await.unwrap();
    let other = principal(&s, 1, "tamper").await.unwrap();
    let who = ActorRef::principal(p);
    let r = row(1, p, ApplyPurpose::Apply, &who, T0 + 60_000, "tamper").unwrap();
    s.create(&r, 3).await.unwrap();
    s.complete(r.id, &proof(&r, "tamper").unwrap(), TTL, at(T0 + 5_000))
        .await
        .unwrap();
    sqlx::query("UPDATE apply_step_ups SET principal_id = ?2 WHERE id = ?1")
        .bind(r.id.to_string())
        .bind(other.to_string())
        .execute(&raw)
        .await
        .unwrap();
    let read = s.get(r.id).await.unwrap().unwrap();
    assert_eq!(
        read.verify_binding(),
        Err(StoreError::Constraint("binding_mismatch"))
    );
    let k = fort_store::types::ApplyKey {
        principal: Some(other),
        ..key(&r)
    };
    assert_eq!(s.find_valid(&k, at(T0 + 6_000)).await.unwrap(), None);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_completed_proof_survives_a_daemon_restart() {
    let (s, _raw, dir) = harness().await;
    let p = principal(&s, 0, "restart").await.unwrap();
    let who = ActorRef::principal(p);
    let done_row = row(1, p, ApplyPurpose::Apply, &who, T0 + 60_000, "restart").unwrap();
    let waiting = row(2, p, ApplyPurpose::Apply, &who, T0 + 60_000, "restart").unwrap();
    s.create(&done_row, 3).await.unwrap();
    s.create(&waiting, 3).await.unwrap();
    let done = s
        .complete(
            done_row.id,
            &proof(&done_row, "restart").unwrap(),
            TTL,
            at(T0 + 5_000),
        )
        .await
        .unwrap();
    drop(s);
    // The store reopened: the row, its snapshot and its evidence read back, and the start-up
    // abandon ends only the waiting challenge.
    let s = open(&dir).await;
    let read = s.get(done_row.id).await.unwrap().unwrap();
    assert_eq!(read, done);
    assert_eq!(read.summary_json, done_row.summary_json);
    assert!(read.evidence.is_some());
    assert_eq!(s.abandon_waiting(at(T0 + 6_000)).await.unwrap(), 1);
    assert_eq!(s.get(done_row.id).await.unwrap().unwrap(), done);
    assert_eq!(
        s.get(waiting.id).await.unwrap().unwrap().state,
        ChallengeState::Abandoned
    );
    assert!(
        s.find_valid(&key(&done_row), at(T0 + 7_000))
            .await
            .unwrap()
            .is_some()
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_waiting_abandoned_at_start() {
    let (s, _raw, dir) = harness().await;
    let p = principal(&s, 0, "abandon").await.unwrap();
    let who = ActorRef::principal(p);
    for n in 1..=3 {
        s.create(
            &row(n, p, ApplyPurpose::Apply, &who, T0 + 60_000, "abandon").unwrap(),
            5,
        )
        .await
        .unwrap();
    }
    drop(s);
    let s = open(&dir).await;
    assert_eq!(s.abandon_waiting(at(T0 + 1_000)).await.unwrap(), 3);
    assert_eq!(s.open_count(&who, at(T0 + 1_000)).await.unwrap(), 0);
}

fn v1_payload() -> serde_json::Value {
    json!({
        "bundle_hash": "a".repeat(64), "schema_version": 1, "engine_id": "cedar@4.14.0",
        "diff": {"projects_added": [], "projects_removed": [], "agents_added": [],
                 "agents_changed": [], "agents_removed": [], "tools_added": [],
                 "tools_changed": [], "tools_removed": []},
    })
}

async fn seed_outbox(raw: &SqlitePool, id: u128, version: i64, payload: &serde_json::Value) {
    let record = json!({
        "stream_id": "system", "ts": "2026-10-22T09:00:05.300Z",
        "actor": {"kind": "break_glass", "uid": 0},
        "kind": "bundle_applied", "payload": payload,
    })
    .to_string();
    sqlx::query(
        "INSERT INTO ledger_outbox (id, stream_id, kind, payload_version, record_json, created_at) \
         VALUES (?1, 'system', 'bundle_applied', ?2, ?3, 1)",
    )
    .bind(ulid::Ulid::from_parts(1, id).to_string())
    .bind(version)
    .bind(record)
    .execute(raw)
    .await
    .unwrap();
}

// contract: LED-009, LED-017
#[tokio::test]
async fn auth_019_bundle_applied_draft_versions_through_the_outbox() {
    let (s, raw, _) = harness().await;
    // A version-1 draft written before the upgrade comes out at version 1; new drafts at 2.
    seed_outbox(&raw, 1, 1, &v1_payload()).await;
    seed_outbox(&raw, 2, 2, &v1_payload()).await;
    let mut with = v1_payload();
    with["authorised_by"] = json!({
        "kind": "step_up", "principal": "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH", "method": "oidc_device",
        "step_up_ref": "oidc:x:y",
    });
    seed_outbox(&raw, 3, 2, &with).await;
    let versions: Vec<u16> = s
        .pending(10)
        .await
        .unwrap()
        .iter()
        .map(|i| i.draft.body().payload_version())
        .collect();
    assert_eq!(versions, [1, 2, 2]);
    // A version-1 row that carries `authorised_by`, and a column the body does not have, are
    // refused (the drain stalls on a corrupt row rather than sealing a wrong version).
    sqlx::query("DELETE FROM ledger_outbox")
        .execute(&raw)
        .await
        .unwrap();
    seed_outbox(&raw, 4, 1, &with).await;
    assert_eq!(s.pending(10).await.err(), Some(StoreError::Corrupt));
    sqlx::query("DELETE FROM ledger_outbox")
        .execute(&raw)
        .await
        .unwrap();
    seed_outbox(&raw, 5, 3, &v1_payload()).await;
    assert_eq!(s.pending(10).await.err(), Some(StoreError::Corrupt));
}

#[allow(
    dead_code,
    reason = "keeps the imported row type in the signature of future cases"
)]
/// A stored bundle for the stage cases.
fn stored_bundle() -> StoredBundle {
    use fort_core::policy_ir::{CompilerVersion, IrHash};
    use fort_core::{BundleHash, EngineId};
    StoredBundle {
        hash: BundleHash::from_bytes([1; 32]),
        ir_hash: IrHash::from_bytes([1; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![1],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: at(T0),
        created_by: ActorRef::system(),
    }
}

// contract: API-013, AUTH-019
#[tokio::test]
async fn api_013_stage_refuses_a_tampered_row_and_rolls_back() {
    for (n, (what, sql)) in (1u128..).zip(TAMPERS) {
        let (s, raw, _) = harness().await;
        let p = principal(&s, 0, "stage").await.unwrap();
        let who = ActorRef::principal(p);
        let r = row(n, p, ApplyPurpose::Apply, &who, T0 + 600_000, "stage").unwrap();
        s.create(&r, 3).await.unwrap();
        s.complete(r.id, &proof(&r, "stage").unwrap(), TTL, at(T0 + 5_000))
            .await
            .unwrap();
        sqlx::query(*sql)
            .bind(r.id.to_string())
            .execute(&raw)
            .await
            .unwrap();
        let apply_id = fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::from_parts(1, n));
        let stage = StageApply {
            apply_id,
            org_id: fort_core::OrgId::default(),
            bundle: stored_bundle(),
            expected_active: None,
            applied_by: ActorRef::system(),
            request_id: None,
            diff_json: "{}".to_owned(),
            diff_version: 1,
            step_up_use: Some(StepUpUse {
                challenge_id: r.id,
                key: key(&r),
            }),
            now: at(T0 + 6_000),
        };
        // A tampered row is never spent, whichever column changed, and the stage rolls back.
        let got = fort_store::repos::BundleRepo::stage_apply(&s, stage).await;
        assert_eq!(
            got.err(),
            Some(StoreError::Constraint("step_up_use")),
            "{what}"
        );
        assert_eq!(
            fort_store::repos::BundleRepo::get_apply(&s, apply_id)
                .await
                .unwrap(),
            None,
            "{what}"
        );
        let read = ApplyStepUpRepo::get(&s, r.id).await.unwrap().unwrap();
        assert_eq!(read.consumed_at, None, "{what}");
    }
}

fn _types(_: ApplyStepUp) {}
