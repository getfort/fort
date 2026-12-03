//! Stop10 preserves populated v7 through applied local8/step-up9 and rolls back atomically.
#![allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    reason = "SQLite schema proof in fort-store tests"
)]
use sqlx::{
    SqlitePool,
    migrate::Migrator,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
static STATE: Migrator = sqlx::migrate!("migrations/state");
#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct OldRow {
    id: String,
    org_id: String,
    kind: String,
    agent_id: Option<String>,
    project_id: Option<String>,
    generation: Option<i64>,
    target: String,
    payload_digest: Vec<u8>,
    state: String,
    attempts: i64,
    last_error: String,
    created_at: i64,
    updated_at: i64,
}
async fn original(p: &SqlitePool) -> OldRow {
    sqlx::query_as(
        "SELECT id, org_id, kind, agent_id, project_id, generation, target, payload_digest,
        state, attempts, last_error, created_at, updated_at FROM runtime_ops",
    )
    .fetch_one(p)
    .await
    .unwrap()
}
#[tokio::test]
async fn arc_011_populated_v7_through_v9_stop_context_forward_and_rollback_are_atomic() {
    // contract: ARC-011
    // contract: RTM-011
    for collide in [false, true] {
        let p = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .in_memory(true)
                    .foreign_keys(true),
            )
            .await
            .unwrap();
        let before = populated_main_v9(&p).await;
        if collide {
            // Fail the THIRD ALTER after the first two succeed inside SQLx's transaction.
            sqlx::query("ALTER TABLE runtime_ops ADD COLUMN stop_legacy_observation TEXT")
                .execute(&p)
                .await
                .unwrap();
            assert!(STATE.run_to(10, &p).await.is_err());
            let columns: Vec<String> =
                sqlx::query_scalar("SELECT name FROM pragma_table_info('runtime_ops')")
                    .fetch_all(&p)
                    .await
                    .unwrap();
            assert!(
                !columns
                    .iter()
                    .any(|c| c == "stop_context" || c == "stop_settlement")
            );
            assert!(columns.iter().any(|c| c == "stop_legacy_observation"));
        } else {
            assert_forward(&p).await;
        }
        let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
            .fetch_one(&p)
            .await
            .unwrap();
        assert_eq!(version, if collide { 9 } else { 10 });
        assert_eq!(
            original(&p).await,
            before,
            "every original request/state/error byte survives"
        );
        let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&p)
            .await
            .unwrap();
        assert_eq!(integrity, "ok");
        p.close().await;
    }
}

/// Preserve populated v7 through actual immutable local-account8 and apply-step-up9 migrations.
async fn populated_main_v9(p: &SqlitePool) -> OldRow {
    STATE.run_to(7, p).await.unwrap();
    sqlx::query(
        "INSERT INTO runtime_ops
            (id, kind, target, payload_digest, state, attempts, last_error, created_at, updated_at)
            VALUES ('00000000-0000-4000-8000-000000000001', 'stop_sandbox', 'aaaaaaaaaaaaaaaaaaa',
                zeroblob(32), 'failed', 1, 'timeout', 10, 11)",
    )
    .execute(p)
    .await
    .unwrap();
    let before = original(p).await;
    STATE.run_to(9, p).await.unwrap();
    before
}

async fn assert_forward(p: &SqlitePool) {
    STATE.run_to(10, p).await.unwrap();
    let proof: (Option<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT stop_context, stop_settlement, stop_legacy_observation FROM runtime_ops",
    )
    .fetch_one(p)
    .await
    .unwrap();
    assert_eq!(
        proof,
        (None, None, None),
        "old rows are genuine legacy, never invented ownership"
    );
    STATE.run_to(10, p).await.unwrap();
}
