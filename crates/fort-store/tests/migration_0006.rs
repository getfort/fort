//! `state.db` schema version 6 (design/15 §2.2, design/03 §3.15, M23d): decisions written before
//! the migration get their recording order, the decision that ended an approval last (ARC-011,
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

async fn exec(p: &SqlitePool, sql: &str) {
    sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(p)
        .await
        .unwrap();
}

/// One agent, three principals and the approvals `seed_v5` adds decisions to.
async fn seed_base(p: &SqlitePool) {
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
    ] {
        exec(p, sql).await;
    }
    for who in ["u1", "u2"] {
        exec(
            p,
            &format!(
                "INSERT INTO principals (id, kind, oidc_iss, oidc_sub, created_at, created_by)
                 VALUES ('{who}', 'user', 'https://idp.example', '{who}', 1, 'system')"
            ),
        )
        .await;
    }
}

/// An approval in `state`, ended at `decided_at` when it is not pending.
async fn approval(p: &SqlitePool, id: &str, state: &str, decided_at: Option<i64>) {
    let decided = decided_at.map_or("NULL".to_owned(), |t| t.to_string());
    exec(
        p,
        &format!(
            "INSERT INTO approvals (id, project_id, agent_id, generation, bundle_hash, grant_hash,
               server_json, tool, call_jcs, rule_ids_json, state, requested_at, expires_at,
               decided_at, origin_sandbox_id, origin_decision_id, origin_request_id,
               required_approvals)
             VALUES ('{id}', 'p1', 'a1', 1, zeroblob(32), zeroblob(32), '{{}}', 't', '{{}}', '[]',
               '{state}', 1, 1000, {decided}, 's1', 'd', 'r', 2)"
        ),
    )
    .await;
}

/// A decision by `who` as a version 5 database holds it (no `seq`).
async fn decision(p: &SqlitePool, id: &str, approval: &str, who: &str, decision: &str, at: i64) {
    exec(
        p,
        &format!(
            "INSERT INTO approval_decisions (id, approval_id, decided_by, principal_id, via,
               step_up_ref, decision, grant_scope, decided_at)
             VALUES ('{id}', '{approval}', 'principal:{who}', '{who}', 'slack', 'slack:{id}',
               '{decision}', 'once', {at})"
        ),
    )
    .await;
}

async fn seqs(p: &SqlitePool, approval: &str) -> Vec<(String, Option<i64>)> {
    sqlx::query_as("SELECT id, seq FROM approval_decisions WHERE approval_id = ?1 ORDER BY id")
        .bind(approval)
        .fetch_all(p)
        .await
        .unwrap()
}

fn want(rows: &[(&str, i64)]) -> Vec<(String, Option<i64>)> {
    rows.iter()
        .map(|(id, n)| ((*id).to_owned(), Some(*n)))
        .collect()
}

#[tokio::test]
async fn migration_0006_backfills_seq() {
    // contract: ARC-013
    let p = pool().await;
    STATE.run_to(5, &p).await.unwrap();
    seed_base(&p).await;
    // A single decision, still pending.
    approval(&p, "one", "pending", None).await;
    decision(&p, "one-a", "one", "u1", "approve", 5).await;
    // The clock stepped back: Bob's ending approve is a second earlier than Alice's.
    approval(&p, "back", "approved", Some(9_000)).await;
    decision(&p, "back-a", "back", "u1", "approve", 10_000).await;
    decision(&p, "back-b", "back", "u2", "approve", 9_000).await;
    // Denied after an approve, with the clock stepped back.
    approval(&p, "deny", "denied", Some(15_000)).await;
    decision(&p, "deny-a", "deny", "u1", "approve", 20_000).await;
    decision(&p, "deny-b", "deny", "u2", "deny", 15_000).await;
    // Both in one millisecond: best effort, (decided_at, id) order.
    approval(&p, "tie", "approved", Some(30_000)).await;
    decision(&p, "tie-b", "tie", "u2", "approve", 30_000).await;
    decision(&p, "tie-a", "tie", "u1", "approve", 30_000).await;

    STATE.run_to(6, &p).await.unwrap();

    assert_eq!(seqs(&p, "one").await, want(&[("one-a", 1)]));
    assert_eq!(
        seqs(&p, "back").await,
        want(&[("back-a", 1), ("back-b", 2)]),
        "the ending approve goes last"
    );
    assert_eq!(
        seqs(&p, "deny").await,
        want(&[("deny-a", 1), ("deny-b", 2)]),
        "the deny goes last"
    );
    assert_eq!(
        seqs(&p, "tie").await,
        want(&[("tie-a", 1), ("tie-b", 2)]),
        "same millisecond: (decided_at, id)"
    );
    // The new index keeps one decision per place.
    let clash = sqlx::query("UPDATE approval_decisions SET seq = 1 WHERE id = 'back-b'")
        .execute(&p)
        .await;
    assert!(clash.is_err(), "approval_decisions_seq is unique");
}
