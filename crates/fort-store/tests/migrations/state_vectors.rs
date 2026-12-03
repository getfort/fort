//! Index- and CHECK-level vectors on `state.db` (design/15 §7), plus L-L6.

use fort_store::sqlite::Db;
use sqlx::SqlitePool;
use sqlx::sqlite::SqliteQueryResult;

use super::{HASH, migrated, rejected};

/// One bundle, project, agent (generation 1), sandbox and two user principals.
async fn seed(p: &SqlitePool) {
    let statements = [
        "INSERT INTO bundles (hash, ir_hash, schema_version, ir_version, compiler_version, \
         engine_id, source_tar, ir_json, cedar_schema, cedar_policies, created_at, created_by) \
         VALUES (?1, ?1, 1, 1, '0.0.0', 'cedar@4.14.0', x'00', '{}', '', '', 0, 'system')",
        "INSERT INTO projects (id, name, openshell_workspace, desired, state, created_at, \
         updated_at) VALUES ('P1', 'demo', 'demo', 'present', 'ready', 0, 0)",
        "INSERT INTO agents (id, project_id, name, image_digest, spec_json, spec_version, \
         intent_static_hash, intent_network_hash, bundle_hash, desired, status, created_at, \
         updated_at) VALUES ('A1', 'P1', 'agent', 'img@sha256:00', '{}', 1, ?1, ?1, ?1, \
         'present', 'running', 0, 0)",
        "INSERT INTO sandboxes (sandbox_id, agent_id, generation, sandbox_name, workspace, \
         bundle_hash, intent_static_hash, intent_network_hash, last_op_id, created_at) \
         VALUES ('S1', 'A1', 1, 'aaaaaaaaaaaaaaaaaaa', 'demo', ?1, ?1, ?1, 'op', 0)",
        "INSERT INTO principals (id, kind, oidc_iss, oidc_sub, created_at, created_by) \
         VALUES ('U1', 'user', 'https://idp.example', 'sub', 0, 'system')",
        "INSERT INTO principals (id, kind, oidc_iss, oidc_sub, created_at, created_by) \
         VALUES ('U2', 'user', 'https://idp.example', 'sub2', 0, 'system')",
    ];
    for sql in statements {
        sqlx::query(sql)
            .bind(HASH.to_vec())
            .execute(p)
            .await
            .unwrap();
    }
}

/// Opens an approval for agent `A1` generation 1 with the given grant hash and state.
async fn approval(
    p: &SqlitePool,
    id: &str,
    grant_hash: [u8; 32],
    state: &str,
) -> Result<SqliteQueryResult, sqlx::Error> {
    sqlx::query(
        "INSERT INTO approvals (id, project_id, agent_id, generation, bundle_hash, grant_hash, \
         server_json, tool, call_jcs, rule_ids_json, state, requested_at, expires_at, \
         origin_sandbox_id, origin_decision_id, origin_request_id) \
         VALUES (?1, 'P1', 'A1', 1, ?2, ?3, '{}', 't', '{}', '[]', ?4, 0, 1000, 'S1', 'd', 'r')",
    )
    .bind(id)
    .bind(HASH.to_vec())
    .bind(grant_hash.to_vec())
    .bind(state)
    .execute(p)
    .await
}

// contract: ENF-008 (index level: `approvals_one_pending`)
#[tokio::test]
async fn enf_008_one_pending() {
    let t = migrated(Db::State).await;
    let p = &t.pool;
    seed(p).await;
    approval(p, "AP1", [1; 32], "pending").await.unwrap();
    let second = approval(p, "AP2", [1; 32], "pending").await;
    assert_eq!(
        rejected(second),
        "UNIQUE constraint failed: approvals.agent_id, approvals.generation, approvals.grant_hash"
    );
    approval(p, "AP3", [2; 32], "pending").await.unwrap();
    approval(p, "AP4", [1; 32], "denied").await.unwrap();

    sqlx::query("UPDATE approvals SET state = 'approved', decided_at = 5 WHERE id = 'AP1'")
        .execute(p)
        .await
        .unwrap();
    approval(p, "AP2", [1; 32], "pending").await.unwrap();
}

async fn stop(
    p: &SqlitePool,
    id: &str,
    scope: &str,
    target: &str,
) -> Result<SqliteQueryResult, sqlx::Error> {
    sqlx::query(
        "INSERT INTO stops (id, scope, target, via, stopped_at, stopped_by) \
         VALUES (?1, ?2, ?3, 'cli', 0, 'system')",
    )
    .bind(id)
    .bind(scope)
    .bind(target)
    .execute(p)
    .await
}

// contract: STP-002 (index level: `stops_one_active`)
#[tokio::test]
async fn stp_one_active_stop() {
    let t = migrated(Db::State).await;
    let p = &t.pool;
    stop(p, "T1", "agent", "A1").await.unwrap();
    assert_eq!(
        rejected(stop(p, "T2", "agent", "A1").await),
        "UNIQUE constraint failed: stops.org_id, stops.scope, stops.target"
    );
    stop(p, "T3", "all", "*").await.unwrap();
    let scope_target = "CHECK constraint failed: (scope = 'all') = (target = '*')";
    assert_eq!(rejected(stop(p, "T4", "all", "A1").await), scope_target);
    assert_eq!(rejected(stop(p, "T5", "agent", "*").await), scope_target);

    let half = sqlx::query("UPDATE stops SET released_at = 1 WHERE id = 'T1'")
        .execute(p)
        .await;
    assert!(
        rejected(half) == "CHECK constraint failed: (released_at IS NULL) = (released_by IS NULL)",
        "released_by required"
    );
    sqlx::query("UPDATE stops SET released_at = 1, released_by = 'system' WHERE id = 'T1'")
        .execute(p)
        .await
        .unwrap();
    stop(p, "T2", "agent", "A1").await.unwrap();
}

/// `(id, decided_by, principal_id, via, decision, grant_scope, outcome)`; the outcome is
/// `""` for accepted, else the start of the error message.
type DecisionCase = (
    &'static str,
    &'static str,
    Option<&'static str>,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

/// The start of the message SQLite gives for each R71 CHECK.
const PROBE_IFF_NO_PRINCIPAL: &str =
    "CHECK constraint failed: (via = 'probe') = (principal_id IS NULL)";
const PROBE_IS_SYSTEM_RUN: &str =
    "CHECK constraint failed: via <> 'probe' OR (decided_by = 'system'";
const DECIDER_IS_PRINCIPAL: &str =
    "CHECK constraint failed: via = 'probe' OR decided_by = 'principal:'";
const CLOSED_DECISION: &str = "CHECK constraint failed: decision IN ('approve', 'deny')";

#[rustfmt::skip]
const DECISIONS: &[DecisionCase] = &[
    ("D1", "system", None, "probe", "approve", "run", ""),
    ("D2", "system", None, "probe", "deny", "once", PROBE_IS_SYSTEM_RUN),
    ("D3", "system", None, "probe", "approve", "once", PROBE_IS_SYSTEM_RUN),
    ("D4", "principal:U1", Some("U1"), "probe", "approve", "run", PROBE_IFF_NO_PRINCIPAL),
    ("D5", "system", None, "oidc", "approve", "once", PROBE_IFF_NO_PRINCIPAL),
    ("D6", "principal:U2", Some("U1"), "slack", "approve", "once", DECIDER_IS_PRINCIPAL),
    // `via` is an open set (S6, R107): v1's `device` needs no schema change.
    ("D7", "principal:U2", Some("U2"), "device", "approve", "once", ""),
    ("D8", "principal:U1", Some("U1"), "oidc", "maybe", "once", CLOSED_DECISION),
    ("D9", "principal:U1", Some("U1"), "oidc", "approve", "once", ""),
    ("D10", "system", None, "probe", "approve", "run",
     "UNIQUE constraint failed: approval_decisions.approval_id"),
    ("D11", "principal:U1", Some("U1"), "slack", "deny", "once",
     "UNIQUE constraint failed: approval_decisions.approval_id, approval_decisions.principal_id"),
];

// R71, R107: the probe decider is `system` with no principal, at most once per approval;
// everyone else is a distinct principal.
#[tokio::test]
async fn r71_decision_checks() {
    let t = migrated(Db::State).await;
    let p = &t.pool;
    seed(p).await;
    approval(p, "AP1", [1; 32], "pending").await.unwrap();
    for &(id, by, principal, via, decision, scope, outcome) in DECISIONS {
        let result = sqlx::query(
            "INSERT INTO approval_decisions (id, approval_id, decided_by, principal_id, via, \
             step_up_ref, decision, grant_scope, decided_at) \
             VALUES (?1, 'AP1', ?2, ?3, ?4, ?1, ?5, ?6, 0)",
        )
        .bind(id)
        .bind(by)
        .bind(principal)
        .bind(via)
        .bind(decision)
        .bind(scope)
        .execute(p)
        .await;
        if outcome.is_empty() {
            result.unwrap();
        } else {
            assert!(rejected(result).starts_with(outcome), "{id}");
        }
    }
}

/// Runs `sql` with `binds` as `?1, ?2, …` and returns "" or the error message.
async fn outcome(p: &SqlitePool, sql: &'static str, binds: &[Option<&str>]) -> String {
    let mut query = sqlx::query(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    match query.execute(p).await {
        Ok(_) => String::new(),
        Err(sqlx::Error::Database(e)) => e.message().to_owned(),
        Err(other) => panic!("{other:?}"),
    }
}

/// `expected` is a constraint message prefix, or `""` for a statement that must succeed.
fn rejected_as(got: &str, expected: &str) -> bool {
    if expected.is_empty() {
        got.is_empty()
    } else {
        got.starts_with(expected)
    }
}

const BOOL_SETTING: &str =
    "CHECK constraint failed: value_type <> 'bool' OR (value_int IS NOT NULL";
const GROUP_SUBJECT: &str = "CHECK constraint failed: subject_kind <> 'group' OR group_issuer";
const PRINCIPAL_SUBJECT: &str =
    "CHECK constraint failed: subject_kind NOT IN ('user', 'service_account')";

// R107: the constraints tightened before 0001 froze.
#[tokio::test]
async fn r107_frozen_ddl_tightening() {
    let t = migrated(Db::State).await;
    let p = &t.pool;
    seed(p).await;

    let setting = "INSERT INTO settings (key, value_type, value_text, value_int, updated_at, \
                   updated_by) VALUES (?1, ?2, ?3, ?4, 0, 'system')";
    #[rustfmt::skip]
    let settings: [([Option<&str>; 4], &str); 4] = [
        ([Some("core.a.b"), Some("bool"), Some("yes"), None], BOOL_SETTING),
        ([Some("core.a.c"), Some("bool"), None, Some("2")], BOOL_SETTING),
        ([Some("core.a.d"), Some("bool"), None, Some("1")], ""),
        ([Some("core.a.e"), Some("string"), Some("x"), None], ""),
    ];
    for (binds, expected) in settings {
        let got = outcome(p, setting, &binds).await;
        assert!(rejected_as(&got, expected), "{binds:?}: {got}");
    }

    let binding = "INSERT INTO role_bindings (id, role, scope, subject_kind, principal_id, \
                   group_issuer, group_name, subject_key, created_at, created_by) \
                   VALUES (?1, 'viewer', 'global', ?2, ?3, ?4, ?5, ?1, 0, 'system')";
    #[rustfmt::skip]
    let bindings: [([Option<&str>; 5], &str); 4] = [
        ([Some("B1"), Some("group"), Some("U1"), None, None], GROUP_SUBJECT),
        ([Some("B2"), Some("user"), None, Some("https://idp.example"), Some("ops")], PRINCIPAL_SUBJECT),
        ([Some("B3"), Some("user"), Some("U1"), None, None], ""),
        ([Some("B4"), Some("group"), None, Some("https://idp.example"), Some("ops")], ""),
    ];
    for (binds, expected) in bindings {
        let got = outcome(p, binding, &binds).await;
        assert!(rejected_as(&got, expected), "{binds:?}: {got}");
    }

    let item = "INSERT INTO integration_outbox (id, org_id, sink, topic, payload_version, \
                payload_json, dedupe_key, state, next_attempt_at, created_at) \
                VALUES (?1, ?2, 'webhook:a', 't', 1, '{}', 'k', 'pending', 0, 0)";
    assert_eq!(outcome(p, item, &[Some("O1"), Some("default")]).await, "");
    assert_eq!(outcome(p, item, &[Some("O2"), Some("other")]).await, "");
    let duplicate = outcome(p, item, &[Some("O3"), Some("default")]).await;
    assert!(
        duplicate.starts_with("UNIQUE constraint failed"),
        "{duplicate}"
    );
}

// R107: the nonce length is pinned for aes-256-gcm only, so a new AEAD needs no rebuild.
#[tokio::test]
async fn r107_tool_secret_nonce() {
    let t = migrated(Db::State).await;
    let p = &t.pool;
    seed(p).await;
    let secret = |name: &'static str, alg: &'static str, nonce_len: usize| {
        sqlx::query(
            "INSERT INTO tool_secrets (project_id, name, kind, version, alg, kek_id, nonce, \
             ciphertext, created_at, created_by, updated_at, updated_by) \
             VALUES ('P1', ?1, 'opaque', 1, ?2, 'k', ?3, ?4, 0, 'system', 0, 'system')",
        )
        .bind(name)
        .bind(alg)
        .bind(vec![0_u8; nonce_len])
        .bind(vec![0_u8; 32])
        .execute(p)
    };
    let short = rejected(secret("s1", "aes-256-gcm", 24).await);
    assert!(
        short.starts_with("CHECK constraint failed: alg <> 'aes-256-gcm'"),
        "{short}"
    );
    secret("s2", "aes-256-gcm", 12).await.unwrap();
    secret("s3", "xchacha20-poly1305", 24).await.unwrap();
}

// The A2A seams are NULL and the fail-safe defaults hold (design/13 §1.3, design/15).
#[tokio::test]
async fn defaults_and_seams() {
    let t = migrated(Db::State).await;
    let p = &t.pool;
    seed(p).await;
    approval(p, "AP1", [1; 32], "pending").await.unwrap();
    let approval: (i64, i64, String, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT widen_allowed, required_approvals, step_up, caller_chain_json, refusal_reason \
         FROM approvals WHERE id = 'AP1'",
    )
    .fetch_one(p)
    .await
    .unwrap();
    assert_eq!(approval, (0, 1, "any".to_owned(), None, None));
    let agent: (i64, i64, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT generation, stopped, parent_id, policy_apply_id FROM agents WHERE id = 'A1'",
    )
    .fetch_one(p)
    .await
    .unwrap();
    assert_eq!(agent, (0, 0, None, None));
    // R72: `refusal_reason` is open text and admits `policy_changed`.
    sqlx::query("UPDATE approvals SET state = 'refused', refusal_reason = 'policy_changed'")
        .execute(p)
        .await
        .unwrap();
}

// RBAC-001: the four built-in roles are seeded for the default org.
#[tokio::test]
async fn builtin_roles_seeded() {
    let t = migrated(Db::State).await;
    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM roles WHERE org_id = 'default' AND builtin = 1 ORDER BY name",
    )
    .fetch_all(&t.pool)
    .await
    .unwrap();
    assert_eq!(roles, ["admin", "approver", "operator", "viewer"]);
}

// L-L6 (design/15 §9 #2–#3): the bundled SQLite version, and `query!` inference on
// STRICT tables. Regenerate `.sqlx/` after changing a `query!` here: see `.sqlx/README.md`.
#[tokio::test]
async fn l_l6_sqlite_version_and_query_inference() {
    let t = migrated(Db::State).await;
    let p = &t.pool;
    let version: String = sqlx::query_scalar("SELECT sqlite_version()")
        .fetch_one(p)
        .await
        .unwrap();
    println!("bundled SQLite {version}");
    let mut parts = version.split('.').map(|n| n.parse::<u32>().unwrap());
    let major_minor = (parts.next().unwrap(), parts.next().unwrap());
    assert!(
        major_minor >= (3, 46),
        "SQLite {version} is older than 3.46 (`PRAGMA optimize` auto-analysis, design/15 §9 #2)"
    );

    sqlx::query(
        "INSERT INTO plugins (name, kind, version, protocol_version, endpoint, manifest_json, \
         manifest_version, manifest_sha256, status, registered_at, registered_by, updated_at) \
         VALUES ('sig', 'signal', '1.0.0', '1.0', 'unix:/x', '{}', 1, ?1, 'ready', 0, 'system', 0)",
    )
    .bind(HASH.to_vec())
    .execute(p)
    .await
    .unwrap();
    // A STRICT INTEGER boolean infers as i64; `as "x: bool"` overrides it.
    let plugin = sqlx::query!(
        r#"SELECT enabled, enabled AS "enabled_flag: bool", storage_sha256, last_seen_at
           FROM plugins WHERE name = ?1"#,
        "sig"
    )
    .fetch_one(p)
    .await
    .unwrap();
    let enabled: i64 = plugin.enabled;
    let flag: bool = plugin.enabled_flag;
    let sha: Option<Vec<u8>> = plugin.storage_sha256;
    let seen: Option<i64> = plugin.last_seen_at;
    assert_eq!((enabled, flag, sha, seen), (1, true, None, None));

    // Nullability through a partial index (`approvals_due`).
    seed(p).await;
    approval(p, "AP1", [1; 32], "pending").await.unwrap();
    let due = sqlx::query!(
        "SELECT id, state, expires_at, decided_at, slack_message_ts FROM approvals \
         WHERE state = 'pending' AND expires_at <= ?1 ORDER BY expires_at",
        2000_i64
    )
    .fetch_one(p)
    .await
    .unwrap();
    let not_null: (String, String, i64) = (due.id, due.state, due.expires_at);
    let nullable: (Option<i64>, Option<String>) = (due.decided_at, due.slack_message_ts);
    assert_eq!(not_null, ("AP1".to_owned(), "pending".to_owned(), 1000));
    assert_eq!(nullable, (None, None));
    // Served from `approvals_due` alone (a covering partial index): still NOT NULL.
    let due_at: i64 = sqlx::query_scalar!(
        "SELECT expires_at FROM approvals WHERE state = 'pending' ORDER BY expires_at"
    )
    .fetch_one(p)
    .await
    .unwrap();
    assert_eq!(due_at, 1000);
}
