//! `state.db` schema version 12 (SPA-626, APR-003): an upgrade fills `applies.authorised_by` for
//! the applies committed before it, from the pre-approver each one's envelope already names,
//! once, and refuses to start on an envelope whose pre-approver cannot be read (ENF-011).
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

/// An apply as a version-11 database holds it, with no `authorised_by` column yet.
fn apply(id: &str, state: &str, version: i64, envelope: &str) -> String {
    format!(
        "INSERT INTO applies (id, bundle_hash, applied_by, state, diff_json, diff_version,
           created_at)
         VALUES ('{id}', zeroblob(32), 'system', '{state}', '{envelope}', {version}, 1)"
    )
}

/// A version-1 envelope, with the proof's evidence when `by` is given.
fn envelope(by: Option<&str>) -> String {
    let base = r#""diff":{},"response_pb":"","noop":false,"allow_removals":false"#;
    match by {
        Some(p) => format!(
            r#"{{{base},"authorised_by":{{"kind":"preapproval","principal":"{p}","method":"oidc_device","step_up_ref":"s"}}}}"#
        ),
        None => format!("{{{base}}}"),
    }
}

async fn authorised_by(path: &Path) -> Vec<(String, Option<String>)> {
    let pool = raw(path).await;
    let rows = sqlx::query_as("SELECT id, authorised_by FROM applies ORDER BY id")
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

/// A version-11 `state.db` holding `applies` (one bundle first, for the key), then migrated as
/// fortd starts it; returns the outcome, the database, its path and its directory.
async fn upgrade(
    name: &str,
    applies: Vec<String>,
) -> (Result<(), StoreError>, SqliteDb, PathBuf, PathBuf) {
    let dir = scratch(name);
    let db = state_at(&dir, 11).await;
    let path = dir.join("state.db");
    run(
        &path,
        "INSERT INTO bundles (hash, ir_hash, schema_version, ir_version, compiler_version,
           engine_id, source_tar, ir_json, cedar_schema, cedar_policies, created_at, created_by)
         VALUES (zeroblob(32), zeroblob(32), 1, 1, 'c', 'cedar', x'00', '{}', '', '', 1, 'system')"
            .to_owned(),
    )
    .await;
    for sql in applies {
        run(&path, sql).await;
    }
    let done = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await;
    (done.map(|_| ()), db, path, dir)
}

/// [`upgrade`], which must succeed.
async fn upgraded(name: &str, applies: Vec<String>) -> (SqliteDb, PathBuf, PathBuf) {
    let (done, db, path, dir) = upgrade(name, applies).await;
    assert_eq!(done, Ok(()));
    (db, path, dir)
}

/// Whether the backfill's marker is in `schema_meta`.
async fn marked(path: &Path) -> bool {
    let pool = raw(path).await;
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM schema_meta WHERE key = 'applies_authorised_by_backfilled'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    pool.close().await;
    n == 1
}

// contract: APR-003 (an apply pre-approved before the upgrade bars its pre-approver after it:
// the backfill fills the column from what its envelope recorded; a staged one waits for its
// commit)
#[tokio::test]
async fn migration_0012_backfills_a_recorded_preapprover() {
    let with = envelope(Some(PRE));
    let rows = vec![
        apply("a1-with-key", "committed", 1, &with),
        apply("a2-staged", "staged", 1, &with),
    ];
    let (_db, path, _dir) = upgraded("m0012-key", rows).await;
    let got = authorised_by(&path).await;
    assert_eq!(
        got,
        want(&[("a1-with-key", Some(PRE)), ("a2-staged", None)])
    );
    assert!(marked(&path).await);
}

// contract: APR-003 (an apply that recorded no pre-approver stays NULL: no key, a JSON null
// there, or an envelope of another version, which this backfill does not read)
#[tokio::test]
async fn migration_0012_leaves_an_apply_without_a_preapprover_null() {
    let null_key =
        r#"{"diff":{},"response_pb":"","noop":false,"allow_removals":false,"authorised_by":null}"#;
    let rows = vec![
        apply("a1-no-key", "committed", 1, &envelope(None)),
        apply("a2-null-key", "committed", 1, null_key),
        apply("a3-other-version", "committed", 2, "{not json"),
    ];
    let (_db, path, _dir) = upgraded("m0012-none", rows).await;
    let got = authorised_by(&path).await;
    let none = [
        ("a1-no-key", None),
        ("a2-null-key", None),
        ("a3-other-version", None),
    ];
    assert_eq!(got, want(&none));
    assert!(marked(&path).await);
}

// contract: APR-003 (ENF-011: a version-1 envelope that is not JSON, or names a pre-approver
// that cannot be read, is never taken as naming none: the backfill fails `Corrupt`, writes
// nothing and no marker, so start-up stops, and the next start refuses the same way)
#[tokio::test]
async fn migration_0012_refuses_an_unreadable_envelope() {
    for (name, bad) in [
        ("m0012-not-json", "{not json".to_owned()),
        ("m0012-bad-key", envelope(Some("nobody"))),
    ] {
        let rows = vec![
            apply("a1-with-key", "committed", 1, &envelope(Some(PRE))),
            apply("a2-bad", "committed", 1, &bad),
        ];
        let (done, db, path, dir) = upgrade(name, rows).await;
        assert_eq!(done, Err(StoreError::Corrupt), "{name}");
        let untouched = want(&[("a1-with-key", None), ("a2-bad", None)]);
        assert_eq!(authorised_by(&path).await, untouched, "{name}: rolled back");
        assert!(!marked(&path).await, "{name}: no marker");
        let again = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await;
        assert_eq!(
            again.map(|_| ()),
            Err(StoreError::Corrupt),
            "{name}: next start"
        );
    }
}

// contract: APR-003 (the backfill runs once: a later start reads nothing again, so an apply
// committed after the upgrade keeps the column its own commit wrote, NULL included)
#[tokio::test]
async fn migration_0012_backfill_runs_once() {
    let with = envelope(Some(PRE));
    let rows = vec![apply("a1-before", "committed", 1, &with)];
    let (db, path, dir) = upgraded("m0012-once", rows).await;
    run(&path, apply("a2-after", "committed", 1, &with)).await;
    let _ = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await.unwrap();
    let got = authorised_by(&path).await;
    assert_eq!(got, want(&[("a1-before", Some(PRE)), ("a2-after", None)]));
}
