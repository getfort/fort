//! `state.db` schema version 3 (design/15 §2.2.2): a version 2 database with agents moves
//! forward, each row kept as it was, with no crash-loop wait under way (ARC-013).
#![allow(
    clippy::disallowed_methods,
    reason = "tests drive the schema with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

static STATE: Migrator = sqlx::migrate!("migrations/state");

async fn pool() -> SqlitePool {
    let connect = SqliteConnectOptions::new()
        .in_memory(true)
        .foreign_keys(true);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(connect)
        .await
        .unwrap()
}

/// One project, bundle and agent, as a version 2 database holds them.
async fn seed_v2(p: &SqlitePool) {
    for sql in [
        "INSERT INTO projects (id, name, openshell_workspace, desired, state, created_at, updated_at)
         VALUES ('p1', 'proj', 'proj', 'present', 'ready', 1, 1)",
        "INSERT INTO bundles (hash, ir_hash, schema_version, ir_version, compiler_version, engine_id,
           source_tar, ir_json, cedar_schema, cedar_policies, created_at, created_by)
         VALUES (zeroblob(32), zeroblob(32), 1, 1, 'c', 'cedar', x'00', '{}', '', '', 1, 'system')",
        "INSERT INTO agents (id, project_id, name, image_digest, spec_json, spec_version,
           intent_static_hash, intent_network_hash, bundle_hash, desired, status,
           last_restart_count, created_at, updated_at)
         VALUES ('a1', 'p1', 'agent', 'img@sha256:00', '{}', 1, zeroblob(32), zeroblob(32),
           zeroblob(32), 'present', 'running', 7, 1, 1)",
    ] {
        sqlx::query(sql).execute(p).await.unwrap();
    }
}

#[tokio::test]
async fn arc_013_v3_keeps_agents_and_adds_no_wait() {
    // contract: ARC-013
    let p = pool().await;
    STATE.run_to(2, &p).await.unwrap();
    seed_v2(&p).await;
    // To 3 only: later migrations are their own tests.
    STATE.run_to(3, &p).await.unwrap();
    let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&p)
        .await
        .unwrap();
    assert_eq!(version, 3);
    let row: (String, i64, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT status, last_restart_count, stable_restart_count, stable_since
         FROM agents WHERE id = 'a1'",
    )
    .fetch_one(&p)
    .await
    .unwrap();
    assert_eq!(
        row,
        ("running".to_owned(), 7, None, None),
        "kept, no wait under way"
    );
    let negative = sqlx::query("UPDATE agents SET stable_restart_count = -1 WHERE id = 'a1'")
        .execute(&p)
        .await;
    assert!(negative.is_err(), "a restart count is never negative");
}
