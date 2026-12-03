//! Both implementations execute the same local-account conformance and race cases.
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "test fixture failures stop the test"
)]
use fort_store::{
    conformance::local_accounts,
    sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore},
};
use sqlx::{migrate::Migrator, sqlite::SqlitePoolOptions};
use std::{path::PathBuf, sync::Arc};
static STATE: Migrator = sqlx::migrate!("migrations/state");
async fn harness() -> (SqliteStore, sqlx::SqlitePool) {
    let dir: PathBuf =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("m25a-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.db");
    let raw = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
    STATE.run(&raw).await.unwrap();
    let state = SqliteDb::open(Db::State, &path, &SqliteOptions::default())
        .await
        .unwrap();
    let ledger = SqliteDb::open(
        Db::Ledger,
        &dir.join("ledger.db"),
        &SqliteOptions::default(),
    )
    .await
    .unwrap();
    (
        SqliteStore::new(Arc::new(state), Arc::new(ledger)).unwrap(),
        raw,
    )
}
#[tokio::test]
async fn local_account_sqlite_conformance() {
    // contract: AUTH-015, AUTH-016, AUTH-017, RBAC-010, APR-006, LED-017
    local_accounts::run(fresh).await.unwrap();
}
#[tokio::test]
async fn apr_003_sqlite_legacy_vote_voided() {
    // contract: APR-003 (an approve cast before migration 0013, whose account has no person)
    let (store, raw) = harness().await;
    local_accounts::legacy_vote_voided(&store, async |_: &SqliteStore, p| {
        sqlx::query("UPDATE local_accounts SET person = NULL WHERE principal_id = ?1")
            .bind(p.to_string())
            .execute(&raw)
            .await
            .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn auth_015_sqlite_concurrent_exchange() {
    // contract: AUTH-015
    local_accounts::race_exchange(Arc::new(fresh().await))
        .await
        .unwrap();
}

async fn fresh() -> SqliteStore {
    harness().await.0
}
#[tokio::test]
async fn apr_006_local_decision_outbox_atomic() {
    // contract: APR-006, LED-017, AUTH-016
    use fort_store::{
        repos::{LedgerOutboxRepo, LocalAccountRepo},
        types::*,
    };
    let (s, raw) = harness().await;
    let a = s
        .provision_local(&local_accounts::account(5500).unwrap())
        .await
        .unwrap();
    let a = s
        .activate_delivery(&LocalDelivery {
            guard: local_accounts::guard(&a),
        })
        .await
        .unwrap();
    let old = s.pending(500).await.unwrap();
    sqlx::query("CREATE TRIGGER fail_local_outbox BEFORE INSERT ON ledger_outbox BEGIN SELECT RAISE(ABORT,'test failure'); END").execute(&raw).await.unwrap();
    let u = LocalTemporaryExchange {
        guard: local_accounts::guard(&a),
        ticket_hash: SetupTicketHash([9; 32]),
        expires_at: fort_core::TimestampMs::from_millis(1_700_000_600_000),
    };
    assert!(s.exchange_temporary(&u).await.is_err());
    assert_eq!(
        s.get_local(&a.org_id, &a.principal_id).await.unwrap(),
        Some(a)
    );
    assert_eq!(s.pending(500).await.unwrap(), old);
    sqlx::query("DROP TRIGGER fail_local_outbox")
        .execute(&raw)
        .await
        .unwrap();
    s.exchange_temporary(&u).await.unwrap();
}

#[tokio::test]
async fn auth_017_concurrent_reset_decide() {
    // contract: AUTH-017, APR-006
    fort_store::conformance::local_accounts::race_reset_decide(std::sync::Arc::new(fresh().await))
        .await
        .unwrap();
}

#[tokio::test]
async fn apr_006_local_decision_rows_roll_back_with_outbox() {
    // contract: APR-006, LED-017, AUTH-017
    use fort_store::{
        repos::{ApprovalRepo, GrantRepo, LedgerOutboxRepo, StepUpRepo},
        types::DecideRow,
    };
    let (s, raw) = harness().await;
    let (a, u) = local_accounts::prepared_decision(&s).await.unwrap();
    let before = ApprovalRepo::get(&s, a.id).await.unwrap();
    let id = u.challenge_id.unwrap();
    let c = StepUpRepo::get(&s, id).await.unwrap();
    let pending = s.pending(500).await.unwrap();
    sqlx::query("CREATE TRIGGER fail_local_outbox BEFORE INSERT ON ledger_outbox BEGIN SELECT RAISE(ABORT,'test failure'); END").execute(&raw).await.unwrap();
    assert!(s.decide_and_grant(&u).await.is_err());
    assert_eq!(ApprovalRepo::get(&s, a.id).await.unwrap(), before);
    assert_eq!(StepUpRepo::get(&s, id).await.unwrap(), c);
    assert_eq!(s.for_approval(a.id).await.unwrap(), None);
    assert_eq!(s.pending(500).await.unwrap(), pending);
    sqlx::query("DROP TRIGGER fail_local_outbox")
        .execute(&raw)
        .await
        .unwrap();
    assert!(matches!(
        s.decide_and_grant(&u).await.unwrap(),
        DecideRow::Approved { .. }
    ));
}
#[tokio::test]
async fn auth_016_epoch_overflow_leaves_account_unchanged() {
    // contract: AUTH-016
    use fort_store::{
        repos::{LedgerOutboxRepo, LocalAccountRepo},
        types::*,
    };
    let (s, raw) = harness().await;
    let a = local_accounts::active(&s, 5600).await.unwrap();
    let id = a.principal_id.to_string();
    sqlx::query(
        "UPDATE local_accounts SET credential_epoch=9223372036854775807 WHERE principal_id=?",
    )
    .bind(id)
    .execute(&raw)
    .await
    .unwrap();
    let a = s
        .get_local(&a.org_id, &a.principal_id)
        .await
        .unwrap()
        .unwrap();
    let before = s.pending(500).await.unwrap();
    assert_eq!(
        s.revoke_credentials(&LocalCredentialRevocation {
            guard: local_accounts::guard(&a)
        })
        .await
        .err(),
        Some(fort_store::StoreError::Constraint("local_epoch_exhausted"))
    );
    assert_eq!(
        s.get_local(&a.org_id, &a.principal_id).await.unwrap(),
        Some(a)
    );
    assert_eq!(s.pending(500).await.unwrap(), before);
}

#[tokio::test]
async fn rbac_007_sqlite_concurrent_bootstrap() {
    // contract: RBAC-007
    local_accounts::race_bootstrap(Arc::new(fresh().await))
        .await
        .unwrap();
}
