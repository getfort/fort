//! Additive local identity migration retains existing rules and principals.
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "test-only schema inspection"
)]
use sqlx::SqlitePool;
use sqlx::{
    migrate::Migrator,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
static STATE: Migrator = sqlx::migrate!("migrations/state");
#[tokio::test]
async fn arc_013_local_additive_upgrade() {
    // contract: ARC-011, ARC-013
    let p = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .in_memory(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
    STATE.run_to(7, &p).await.unwrap();
    seed_legacy(&p).await;
    sqlx::query("UPDATE approval_decisions SET seq=1 WHERE id='d1'")
        .execute(&p)
        .await
        .unwrap();
    sqlx::query("INSERT INTO step_up_challenges(id,approval_id,principal_id,decision,grant_scope,grant_hash,binding_digest,issuer,nonce,state,created_at,expires_at) VALUES('challenge','ap1','u1','approve','once',zeroblob(32),zeroblob(32),'corp','nonce','waiting',1,1000)").execute(&p).await.unwrap();
    sqlx::query("INSERT INTO principals(id,kind,oidc_iss,oidc_sub,created_at,created_by) VALUES('oidc','user','https://idp.example','alice',1,'system')").execute(&p).await.unwrap();
    sqlx::query("INSERT INTO principals(id,kind,name,created_at,created_by) VALUES('sa','service_account','ci',1,'system')").execute(&p).await.unwrap();
    let before: String =
        sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name='approval_decisions'")
            .fetch_one(&p)
            .await
            .unwrap();
    STATE.run(&p).await.unwrap();
    let after: String =
        sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name='approval_decisions'")
            .fetch_one(&p)
            .await
            .unwrap();
    for rule in [
        "CHECK ((via = 'probe') = (principal_id IS NULL))",
        "CHECK (via <> 'probe' OR (decided_by = 'system' AND decision = 'approve' AND grant_scope = 'run'))",
        "CHECK (via = 'probe' OR decided_by = 'principal:' || principal_id)",
    ] {
        assert!(before.contains(rule));
        assert!(after.contains(rule));
    }
    check_new_tables(&p).await;
    let vote: (String, Option<i64>) = sqlx::query_as(
        "SELECT step_up_ref,local_credential_epoch FROM approval_decisions WHERE id='d1'",
    )
    .fetch_one(&p)
    .await
    .unwrap();
    assert_eq!(vote, ("slack:e1".into(), None));
    let challenge: (String, Option<i64>) = sqlx::query_as(
        "SELECT method,local_credential_epoch FROM step_up_challenges WHERE id='challenge'",
    )
    .fetch_one(&p)
    .await
    .unwrap();
    assert_eq!(challenge, ("oidc_device".into(), None));
}

async fn seed_legacy(p: &SqlitePool) {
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

async fn check_new_tables(p: &SqlitePool) {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM principals")
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(count, 3);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM local_accounts")
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(count, 0);
    let columns:Vec<String>=sqlx::query_scalar("SELECT name FROM pragma_table_info('step_up_challenges') WHERE name='local_credential_epoch' AND [notnull]=0").fetch_all(p).await.unwrap();
    assert_eq!(columns, vec!["local_credential_epoch"]);
}
