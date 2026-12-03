//! `state.db` schema version 7 (design/15 §2.2, SPA-332): a version 6 database that holds rows
//! gets the empty `ledger_checkpoint_heads` table and keeps its rows (ARC-011, ARC-013).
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

async fn count(p: &SqlitePool, table: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
        .fetch_one(p)
        .await
        .unwrap()
}

#[tokio::test]
async fn arc_013_v7_adds_the_table_empty() {
    // contract: ARC-013
    let p = pool().await;
    STATE.run_to(6, &p).await.unwrap();
    sqlx::query(
        "INSERT INTO projects (id, name, openshell_workspace, desired, state, created_at, updated_at)
         VALUES ('p1', 'proj', 'proj', 'present', 'ready', 1, 1)",
    )
    .execute(&p)
    .await
    .unwrap();
    let before: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE name = 'ledger_checkpoint_heads'")
            .fetch_all(&p)
            .await
            .unwrap();
    assert!(before.is_empty(), "version 6 has no such table");

    STATE.run_to(7, &p).await.unwrap();
    assert_eq!(count(&p, "ledger_checkpoint_heads").await, 0);
    assert_eq!(
        count(&p, "projects").await,
        1,
        "the other rows are unchanged"
    );
    let applied: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&p)
        .await
        .unwrap();
    assert_eq!(applied, 7);
    // A second run applies nothing and changes nothing.
    STATE.run_to(7, &p).await.unwrap();
    assert_eq!(count(&p, "ledger_checkpoint_heads").await, 0);
}
