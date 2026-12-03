//! `state.db` schema version 5 (design/15 §2.2, design/03 §3.15, R116): a version 4 database with
//! a decision moves forward, the row kept as it was with no apply recorded and not void (ARC-011,
//! ARC-013).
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

/// An agent with one pending approval and one recorded approve, as a version 4 database holds them.
async fn seed_v4(p: &SqlitePool) {
    for sql in [
        "INSERT INTO projects (id, name, openshell_workspace, desired, state, created_at, updated_at)
         VALUES ('p1', 'proj', 'proj', 'present', 'ready', 1, 1)",
        "INSERT INTO bundles (hash, ir_hash, schema_version, ir_version, compiler_version, engine_id,
           source_tar, ir_json, cedar_schema, cedar_policies, created_at, created_by)
         VALUES (zeroblob(32), zeroblob(32), 1, 1, 'c', 'cedar', x'00', '{}', '', '', 1, 'system')",
        "INSERT INTO agents (id, project_id, name, image_digest, spec_json, spec_version,
           intent_static_hash, intent_network_hash, bundle_hash, desired, status, created_at, updated_at)
         VALUES ('a1', 'p1', 'agent', 'img@sha256:00', '{}', 1, zeroblob(32), zeroblob(32),
           zeroblob(32), 'present', 'running', 1, 1)",
        "INSERT INTO sandboxes (sandbox_id, agent_id, generation, sandbox_name, workspace, bundle_hash,
           intent_static_hash, intent_network_hash, last_op_id, created_at)
         VALUES ('s1', 'a1', 1, 'aaaaaaaaaaaaaaaaaaa', 'proj', zeroblob(32), zeroblob(32),
           zeroblob(32), 'op', 1)",
        "INSERT INTO principals (id, kind, oidc_iss, oidc_sub, created_at, created_by)
         VALUES ('u1', 'user', 'https://idp.example', 'sub', 1, 'system')",
        "INSERT INTO approvals (id, project_id, agent_id, generation, bundle_hash, grant_hash,
           server_json, tool, call_jcs, rule_ids_json, state, requested_at, expires_at,
           origin_sandbox_id, origin_decision_id, origin_request_id, required_approvals)
         VALUES ('ap1', 'p1', 'a1', 1, zeroblob(32), zeroblob(32), '{}', 't', '{}', '[]',
           'pending', 1, 1000, 's1', 'd', 'r', 2)",
        "INSERT INTO approval_decisions (id, approval_id, decided_by, principal_id, via,
           step_up_ref, decision, grant_scope, decided_at)
         VALUES ('d1', 'ap1', 'principal:u1', 'u1', 'slack', 'slack:e1', 'approve', 'once', 5)",
    ] {
        sqlx::query(sql).execute(p).await.unwrap();
    }
}

#[tokio::test]
async fn arc_013_v5_keeps_decisions_unvoided() {
    // contract: ARC-013
    let p = pool().await;
    STATE.run_to(4, &p).await.unwrap();
    seed_v4(&p).await;
    // To 5 only: later migrations are their own tests.
    STATE.run_to(5, &p).await.unwrap();
    let version: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&p)
        .await
        .unwrap();
    assert_eq!(version, 5);
    let row: (String, String, Option<String>, Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT decision, step_up_ref, policy_apply_id, voided_at, void_reason
         FROM approval_decisions WHERE id = 'd1'",
    )
    .fetch_one(&p)
    .await
    .unwrap();
    assert_eq!(
        row,
        (
            "approve".to_owned(),
            "slack:e1".to_owned(),
            None,
            None,
            None
        ),
        "kept, no apply recorded, not void"
    );
    // The one-decision-per-principal index still holds after the migration.
    let again = sqlx::query(
        "INSERT INTO approval_decisions (id, approval_id, decided_by, principal_id, via,
           step_up_ref, decision, grant_scope, decided_at)
         VALUES ('d2', 'ap1', 'principal:u1', 'u1', 'slack', 'slack:e2', 'approve', 'once', 6)",
    )
    .execute(&p)
    .await;
    assert!(again.is_err(), "one decision per principal");
}
