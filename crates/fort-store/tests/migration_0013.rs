//! `state.db` schema version 13 (SPA-636, APR-003 rule a'): an upgrade names, for every agent
//! that existed before it, the widening applies that may have changed it, read from the applies'
//! own stored diffs, once: the one that certainly did in `agents.widening_apply_id`, and each it
//! cannot rule out in `agent_legacy_wideners`, so the history never lifts a bar the live path
//! keeps; a diff that does not read stops start-up (ENF-011: never an agent left unbarred).
#![allow(
    clippy::disallowed_methods,
    reason = "tests build old schemas and inspect files with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

#[path = "migrate/support.rs"]
mod support;

use support::*;

/// The pre-approver the envelopes name.
const PRE: &str = "01JD0000000000000000000001";

async fn run(path: &Path, sql: String) {
    let pool = raw(path).await;
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
}

/// A committed apply finished at `at`, pre-approved by [`PRE`] when `widening`, whose version-1
/// envelope's diff holds `changes` (a JSON array), as a version-12 database holds it.
fn apply(id: &str, at: i64, widening: bool, changes: &str) -> String {
    let envelope = format!(r#"{{"diff":{{"changes":{changes}}},"response_pb":"","noop":false}}"#);
    stored(id, at, widening, &envelope)
}

/// [`apply`] with `envelope` as its whole stored `diff_json`.
fn stored(id: &str, at: i64, widening: bool, envelope: &str) -> String {
    let by = if widening {
        format!("'{PRE}'")
    } else {
        "NULL".to_owned()
    };
    format!(
        "INSERT INTO applies (id, bundle_hash, applied_by, state, diff_json, diff_version,
           created_at, finished_at, authorised_by)
         VALUES ('{id}', zeroblob(32), 'system', 'committed', '{envelope}', 1, {at}, {at}, {by})"
    )
}

/// A widening change of `project`/`agent` (JSON values, `null` allowed).
fn widen(project: &str, agent: &str) -> String {
    format!(r#"{{"class":"widening","project":{project},"agent":{agent}}}"#)
}

/// Agent `id` named `name` in project `project`, last changed by apply `last`.
fn agent(id: &str, project: &str, name: &str, last: &str) -> String {
    format!(
        "INSERT INTO agents (id, project_id, name, image_digest, spec_json, spec_version,
           intent_static_hash, intent_network_hash, bundle_hash, policy_apply_id, desired, status,
           created_at, updated_at)
         VALUES ('{id}', '{project}', '{name}', 'img@sha256:00', '{{}}', 1, zeroblob(32),
           zeroblob(32), zeroblob(32), '{last}', 'present', 'running', 1, 1)"
    )
}

fn project(id: &str) -> String {
    format!(
        "INSERT INTO projects (id, name, openshell_workspace, desired, state, created_at,
           updated_at) VALUES ('{id}', '{id}', '{id}', 'present', 'ready', 1, 1)"
    )
}

/// `agent_legacy_wideners` as `(agent, apply)` rows.
async fn legacy(path: &Path) -> Vec<(String, String)> {
    let pool = raw(path).await;
    let rows = sqlx::query_as(
        "SELECT agent_id, apply_id FROM agent_legacy_wideners ORDER BY agent_id, apply_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    pool.close().await;
    rows
}

fn pairs(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    rows.iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

async fn widening(path: &Path) -> Vec<(String, Option<String>)> {
    let pool = raw(path).await;
    let rows = sqlx::query_as("SELECT id, widening_apply_id FROM agents ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    rows
}

fn want(rows: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
    rows.iter()
        .map(|(id, by)| ((*id).to_owned(), by.map(str::to_owned)))
        .collect()
}

/// A version-12 `state.db` holding projects `sre` and `ops` and then `rows`, migrated as fortd
/// starts it; returns the outcome, the database, its path and its directory.
async fn upgrade(
    name: &str,
    rows: Vec<String>,
) -> (Result<(), StoreError>, SqliteDb, PathBuf, PathBuf) {
    let dir = scratch(name);
    let db = state_at(&dir, 12).await;
    let path = dir.join("state.db");
    run(
        &path,
        "INSERT INTO bundles (hash, ir_hash, schema_version, ir_version, compiler_version,
           engine_id, source_tar, ir_json, cedar_schema, cedar_policies, created_at, created_by)
         VALUES (zeroblob(32), zeroblob(32), 1, 1, 'c', 'cedar', x'00', '{}', '', '', 1, 'system')"
            .to_owned(),
    )
    .await;
    for sql in [project("sre"), project("ops")].into_iter().chain(rows) {
        run(&path, sql).await;
    }
    let done = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await;
    (done.map(|_| ()), db, path, dir)
}

/// [`upgrade`], which must succeed.
async fn upgraded(name: &str, rows: Vec<String>) -> (SqliteDb, PathBuf, PathBuf) {
    let (done, db, path, dir) = upgrade(name, rows).await;
    assert_eq!(done, Ok(()));
    (db, path, dir)
}

/// Whether the backfill's marker is in `schema_meta`.
async fn marked(path: &Path) -> bool {
    let pool = raw(path).await;
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM schema_meta WHERE key = 'agents_widening_apply_backfilled'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    n == 1
}

// contract: APR-003 (rule a' for agents made before the upgrade: each gets the newest
// proof-bearing apply whose diff names it as widened or narrowed; a later non-widening apply does
// not count; an agent none names that way has no widener, and every proof-bearing apply the
// history cannot rule out stays a possible one)
#[tokio::test]
async fn migration_0013_backfills_the_last_widening() {
    let rows = vec![
        apply(
            "w1",
            10,
            true,
            &format!("[{}]", widen(r#""sre""#, r#""a""#)),
        ),
        apply("w2", 20, true, &format!("[{}]", widen(r#""ops""#, "null"))),
        apply(
            "n3",
            30,
            false,
            &format!("[{}]", widen(r#""sre""#, r#""a""#)),
        ),
        agent("ag-a", "sre", "a", "n3"),
        agent("ag-b", "sre", "b", "n3"),
        agent("ag-c", "ops", "c", "w2"),
    ];
    let (_db, path, _dir) = upgraded("m0013-last", rows).await;
    let got = widening(&path).await;
    assert_eq!(
        got,
        want(&[("ag-a", Some("w1")), ("ag-b", None), ("ag-c", Some("w2"))])
    );
    // No chain here (the fixture's bundles are one), so nothing is provably older or newer, and
    // an apply whose diff omits an agent is never ruled out (Codex P0 on #441, round 3).
    assert_eq!(
        legacy(&path).await,
        pairs(&[
            ("ag-a", "w2"),
            ("ag-b", "w1"),
            ("ag-b", "w2"),
            ("ag-c", "w1")
        ])
    );
}

// contract: APR-003 (Codex P0 on #441: a widening whose diff reads but does not list its changes,
// or names no project, or names only the agent's project, may have changed the agent or not; it
// never replaces the agent's own widening, and both bars stay)
#[tokio::test]
async fn migration_0013_keeps_every_widener_it_cannot_rule_out() {
    let no_changes = r#"{"diff":{},"response_pb":"","noop":false}"#;
    let no_project = format!("[{}]", widen("null", "null"));
    let in_sre = format!("[{}]", widen(r#""sre""#, "null"));
    for (n, w2) in [
        (1, stored("w2", 20, true, no_changes)),
        (2, apply("w2", 20, true, &no_project)),
        (3, apply("w2", 20, true, &in_sre)),
    ] {
        let rows = vec![
            apply(
                "w1",
                10,
                true,
                &format!("[{}]", widen(r#""sre""#, r#""a""#)),
            ),
            w2,
            apply("n3", 30, false, "[]"),
            agent("ag-a", "sre", "a", "n3"),
            agent("ag-c", "ops", "c", "n3"),
        ];
        let (_db, path, _dir) = upgraded(&format!("m0013-unclear-{n}"), rows).await;
        let got = widening(&path).await;
        assert_eq!(got, want(&[("ag-a", Some("w1")), ("ag-c", None)]), "{n}");
        let other = pairs(&[("ag-a", "w2"), ("ag-c", "w1"), ("ag-c", "w2")]);
        assert_eq!(legacy(&path).await, other, "{n}");
    }
}

/// Bundle `n` (hash `n` repeated), for a chain of applies.
fn bundle(n: u8) -> String {
    format!(
        "INSERT INTO bundles (hash, ir_hash, schema_version, ir_version, compiler_version,
           engine_id, source_tar, ir_json, cedar_schema, cedar_policies, created_at, created_by)
         VALUES (x'{h}', zeroblob(32), 1, 1, 'c', 'cedar', x'00', '{{}}', '', '', 1, 'system')",
        h = format!("{n:02x}").repeat(32)
    )
}

/// Apply `id` of bundle `n` on bundle `prev`, committed at `at`, pre-approved by [`PRE`] when
/// `changes` is given (its diff's change list).
fn chained(id: &str, n: u8, prev: Option<u8>, at: i64, changes: Option<&str>) -> Vec<String> {
    let hex = |n: u8| format!("x'{}'", format!("{n:02x}").repeat(32));
    let prev = prev.map_or("NULL".to_owned(), hex);
    let (by, changes) = changes.map_or(("NULL".to_owned(), "[]"), |c| (format!("'{PRE}'"), c));
    let envelope = format!(r#"{{"diff":{{"changes":{changes}}},"response_pb":"","noop":false}}"#);
    vec![
        bundle(n),
        format!(
            "INSERT INTO applies (id, bundle_hash, previous_hash, applied_by, state, diff_json,
               diff_version, created_at, finished_at, authorised_by)
             VALUES ('{id}', {}, {prev}, 'system', 'committed', '{envelope}', 1, {at}, {at}, {by})",
            hex(n)
        ),
    ]
}

/// The active bundle is `n`, made active by apply `id`.
fn active(id: &str, n: u8) -> String {
    format!(
        "INSERT INTO active_bundle (org_id, bundle_hash, apply_id, activated_at)
         VALUES ('default', x'{}', '{id}', 1)",
        format!("{n:02x}").repeat(32)
    )
}

// contract: APR-003 (no apply the commit chain puts after an agent's last changer changed it: a
// later widening of the project is not the agent's widener, and the last changer, when it
// widened, is)
#[tokio::test]
async fn migration_0013_reads_from_the_last_changer_back() {
    let mut rows = chained(
        "w1",
        1,
        None,
        10,
        Some(&format!("[{}]", widen(r#""sre""#, r#""a""#))),
    );
    rows.extend(chained(
        "w2",
        2,
        Some(1),
        20,
        Some(&format!("[{}]", widen(r#""sre""#, "null"))),
    ));
    rows.extend([active("w2", 2), agent("ag-a", "sre", "a", "w1")]);
    let (_db, path, _dir) = upgraded("m0013-last-changer", rows).await;
    assert_eq!(widening(&path).await, want(&[("ag-a", Some("w1"))]));
    assert_eq!(legacy(&path).await, pairs(&[]));
}

// contract: APR-003 (Codex P0 on #441, round 2: order is the commit chain, never the clock: a
// clock that ran backward between Alice's widening and a later plain change never drops her
// widening)
#[tokio::test]
async fn migration_0013_ignores_a_clock_that_ran_backward() {
    let mut rows = chained(
        "w1",
        1,
        None,
        50,
        Some(&format!("[{}]", widen(r#""sre""#, r#""a""#))),
    );
    rows.extend(chained("n2", 2, Some(1), 10, None));
    rows.extend([active("n2", 2), agent("ag-a", "sre", "a", "n2")]);
    let (_db, path, _dir) = upgraded("m0013-clock", rows).await;
    assert_eq!(widening(&path).await, want(&[("ag-a", Some("w1"))]));
    assert_eq!(legacy(&path).await, pairs(&[]));
}

// contract: APR-003 (ENF-011: a widening apply whose stored diff does not read is never taken
// as widening nothing: the backfill fails `Corrupt`, writes nothing and no marker, so start-up
// stops, and the next start refuses the same way)
#[tokio::test]
async fn migration_0013_refuses_an_unreadable_diff() {
    for (n, bad) in [
        (1, stored("w2", 20, true, "{not json")),
        (2, apply("w2", 20, true, "7")),
        (
            3,
            apply("w2", 20, true, r#"[{"class":"widening","project":7}]"#),
        ),
    ] {
        let rows = vec![
            apply("w1", 10, true, &format!("[{}]", widen(r#""sre""#, "null"))),
            bad,
            agent("ag-a", "sre", "a", "w1"),
        ];
        let (done, db, path, dir) = upgrade(&format!("m0013-bad-{n}"), rows).await;
        assert_eq!(done, Err(StoreError::Corrupt), "{n}");
        assert_eq!(
            widening(&path).await,
            want(&[("ag-a", None)]),
            "{n}: rolled back"
        );
        assert!(!marked(&path).await, "{n}: no marker");
        let again = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await;
        assert_eq!(
            again.map(|_| ()),
            Err(StoreError::Corrupt),
            "{n}: next start"
        );
    }
}

// contract: APR-003 (the backfill runs once: an agent row written after the upgrade keeps what
// its own commit wrote, NULL included)
#[tokio::test]
async fn migration_0013_backfill_runs_once() {
    let w1 = apply("w1", 10, true, &format!("[{}]", widen(r#""sre""#, "null")));
    let rows = vec![w1, agent("ag-a", "sre", "a", "w1")];
    let (db, path, dir) = upgraded("m0013-once", rows).await;
    run(&path, agent("ag-b", "sre", "b", "w1")).await;
    let _ = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await.unwrap();
    let got = widening(&path).await;
    assert_eq!(got, want(&[("ag-a", Some("w1")), ("ag-b", None)]));
}
