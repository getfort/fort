//! Migration 0009 (`apply_step_ups`, AUTH-019, ARC-011): the table and its CHECKs refuse rows
//! that break the apply step-up rules, and its indexes exist.
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    reason = "test-only schema inspection"
)]

use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

static STATE: Migrator = sqlx::migrate!("migrations/state");

async fn pool() -> SqlitePool {
    let p = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .in_memory(true)
                .foreign_keys(true),
        )
        .await
        .unwrap();
    STATE.run(&p).await.unwrap();
    sqlx::query(
        "INSERT INTO principals (id, kind, oidc_iss, oidc_sub, created_at, created_by)
         VALUES ('u1', 'user', 'https://idp.example', 'sub', 1, 'system')",
    )
    .execute(&p)
    .await
    .unwrap();
    p
}

/// A valid waiting row `id`; `set` replaces column `name`'s value (a SQL literal) in it.
fn insert(id: &str, set: &[(&str, &str)]) -> String {
    let mut cols: Vec<(&str, String)> = vec![
        ("id", format!("'{id}'")),
        ("purpose", "'apply'".into()),
        ("challenger_id", "'principal:u1'".into()),
        ("principal_id", "'u1'".into()),
        ("bundle_hash", "zeroblob(32)".into()),
        ("base_hash", "zeroblob(32)".into()),
        ("widening_digest", "zeroblob(32)".into()),
        ("summary_json", "'{}'".into()),
        ("binding_digest", "zeroblob(32)".into()),
        ("nonce", "'n'".into()),
        ("state", "'waiting'".into()),
        ("created_at", "1".into()),
        ("expires_at", "1000".into()),
    ];
    for (name, value) in set {
        match cols.iter_mut().find(|(c, _)| c == name) {
            Some(c) => (*value).clone_into(&mut c.1),
            None => cols.push((name, (*value).to_owned())),
        }
    }
    let names: Vec<&str> = cols.iter().map(|c| c.0).collect();
    let values: Vec<&str> = cols.iter().map(|c| c.1.as_str()).collect();
    format!(
        "INSERT INTO apply_step_ups ({}) VALUES ({})",
        names.join(", "),
        values.join(", ")
    )
}

async fn accepts(p: &SqlitePool, id: &str, set: &[(&str, &str)]) {
    let sql = insert(id, set);
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(p)
        .await
        .unwrap();
}

async fn refuses(p: &SqlitePool, what: &str, set: &[(&str, &str)]) {
    let sql = insert(&format!("bad-{what}"), set);
    let refused = sqlx::query(sqlx::AssertSqlSafe(sql)).execute(p).await;
    assert!(refused.is_err(), "{what} was accepted");
}

// contract: ARC-011, AUTH-019
#[tokio::test]
async fn auth_019_apply_step_ups_checks_refuse_bad_rows() {
    let p = pool().await;
    accepts(&p, "ok-waiting", &[]).await;
    accepts(&p, "ok-no-base", &[("base_hash", "NULL")]).await;
    let completed = [
        ("state", "'completed'"),
        ("completed_at", "5"),
        ("valid_until", "9"),
        ("evidence_json", "'{}'"),
    ];
    accepts(&p, "ok-completed", &completed).await;
    let mut consumed = completed.to_vec();
    consumed.extend([("consumed_at", "6"), ("consumed_by_apply", "'a1'")]);
    accepts(&p, "ok-consumed", &consumed).await;

    refuses(&p, "purpose", &[("purpose", "'approve'")]).await;
    refuses(&p, "state", &[("state", "'unknown'")]).await;
    refuses(&p, "digest-length", &[("widening_digest", "zeroblob(31)")]).await;
    refuses(&p, "bundle-length", &[("bundle_hash", "zeroblob(33)")]).await;
    refuses(&p, "base-length", &[("base_hash", "zeroblob(31)")]).await;
    refuses(&p, "binding-length", &[("binding_digest", "zeroblob(31)")]).await;
    refuses(&p, "expiry", &[("expires_at", "1")]).await;
    refuses(&p, "no-such-principal", &[("principal_id", "'ghost'")]).await;
    // `completed` needs its time, its lifetime and its evidence together.
    for (what, drop) in [
        ("no-completed-at", "completed_at"),
        ("no-valid-until", "valid_until"),
        ("no-evidence", "evidence_json"),
    ] {
        let partial: Vec<_> = completed
            .iter()
            .filter(|(c, _)| *c != drop)
            .copied()
            .collect();
        refuses(&p, what, &partial).await;
    }
    // …and only `completed` carries all three.
    let waiting_with_them = [
        ("completed_at", "5"),
        ("valid_until", "9"),
        ("evidence_json", "'{}'"),
    ];
    refuses(&p, "completed-facts-while-waiting", &waiting_with_them).await;
    // A spent proof names the apply that spent it, and only a completed row is spent.
    let mut half = completed.to_vec();
    half.push(("consumed_at", "6"));
    refuses(&p, "consumed-without-apply", &half).await;
    refuses(
        &p,
        "consumed-while-waiting",
        &[("consumed_at", "6"), ("consumed_by_apply", "'a1'")],
    )
    .await;
    // The snapshot cap is in bytes: 40,000 two-byte characters are 80,000 bytes.
    let wide = format!("'{}'", "é".repeat(40_000));
    refuses(&p, "summary-bytes", &[("summary_json", wide.as_str())]).await;
    let edge = format!("'{}'", "x".repeat(65_536));
    accepts(
        &p,
        "ok-summary-at-the-cap",
        &[("summary_json", edge.as_str())],
    )
    .await;
}

// contract: ARC-011
#[tokio::test]
async fn auth_019_apply_step_ups_indexes_exist() {
    let p = pool().await;
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM pragma_index_list('apply_step_ups') WHERE name LIKE 'apply_step_%' ORDER BY name",
    )
    .fetch_all(&p)
    .await
    .unwrap();
    assert_eq!(
        names,
        [
            "apply_step_final",
            "apply_step_open",
            "apply_step_valid",
            "apply_step_waiting"
        ]
    );
}
