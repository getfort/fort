//! `check-query-metadata`'s live checker (SPA-484): each query is described on the one fresh
//! database that owns it and compared with its committed metadata (ARC-010, ARC-011).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::compare::{Mode, cache_set, check, check_cache, describe, open};
use super::inventory::{
    Call, Db, Owner, Record, bind, context_fingerprint, load_manifest, sha256_hex,
};

const STATE_SQL: &str = "SELECT key, value_text FROM settings WHERE org_id = ?1";
const LEDGER_SQL: &str = "SELECT seq FROM entries WHERE stream_id = ?1";
const SHARED_SQL: &str = "SELECT name FROM sqlite_master WHERE type = 'table'";
const SRC: &str = "crates/fort-store/src/lib.rs";

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A scratch checkout: the real migrations, a one-file store source, an empty `.sqlx`.
fn fixture(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("fort-qm-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for db in ["state", "ledger"] {
        let from = repo().join(format!("crates/fort-store/migrations/{db}"));
        let to = root.join(format!("crates/fort-store/migrations/{db}"));
        std::fs::create_dir_all(&to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
    write(
        &root,
        "crates/fort-store/Cargo.toml",
        "[package]\nname = \"fixture\"\n",
    );
    write(&root, SRC, "// the fixture's store source\n");
    std::fs::create_dir_all(root.join(".sqlx")).unwrap();
    root
}

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn call(ordinal: u64, sql: &str) -> Call {
    Call {
        path: SRC.into(),
        ordinal,
        line: ordinal * 10,
        sql: sql.into(),
        file: None,
    }
}

fn inventory_text(calls: &[Call]) -> String {
    let calls: Vec<Value> = calls
        .iter()
        .map(|c| json!({"path": c.path, "ordinal": c.ordinal, "line": c.line, "macro": "query", "sql": c.sql, "file": c.file}))
        .collect();
    json!({ "calls": calls }).to_string()
}

/// Reviewed records for `calls` with `owners`, bound to the fixture's current source.
fn review(root: &Path, calls: &[Call], owners: &[&str]) {
    let records: Vec<Value> = calls
        .iter()
        .zip(owners)
        .map(|(c, o)| json!({"path": c.path, "ordinal": c.ordinal, "hash": c.hash(), "owner": o}))
        .collect();
    let group =
        json!({"evidence": "fixture: calls on the receivers named by each test", "calls": records});
    write(
        root,
        "crates/fort-store/query-metadata/fixture.json",
        &group.to_string(),
    );
    let context = context_fingerprint(root, calls).unwrap();
    write(
        root,
        "crates/fort-store/query-metadata/context.json",
        &json!({"version": 1, "context": context}).to_string(),
    );
}

/// The metadata a macro build against `db` alone would commit for `sql`.
async fn cache(root: &Path, sql: &str, db: Db) {
    let mut conn = open(&repo(), db).await.unwrap();
    let describe = describe(&mut conn, sql).await.unwrap();
    let hash = sha256_hex(sql.as_bytes());
    let file = json!({"db_name": "SQLite", "query": sql, "describe": describe, "hash": hash});
    write(
        root,
        &format!(".sqlx/query-{hash}.json"),
        &serde_json::to_string_pretty(&file).unwrap(),
    );
}

async fn run(root: &Path, calls: &[Call]) -> Vec<String> {
    check(root, &inventory_text(calls), &root.join("out"), Mode::Check).await
}

#[tokio::test]
async fn arc_010_wrong_database_is_not_masked() {
    // contract: ARC-010
    // The old recipe's combined schema describes a ledger table from a state handle.
    let mut combined = open(&repo(), Db::State).await.unwrap();
    let ledger = std::fs::read_to_string(
        repo().join("crates/fort-store/migrations/ledger/0001_initial.sql"),
    )
    .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(ledger))
        .execute(&mut combined)
        .await
        .unwrap();
    assert!(
        describe(&mut combined, LEDGER_SQL).await.is_ok(),
        "the combined schema masks it"
    );

    let root = fixture("wrong-db");
    let calls = [call(1, LEDGER_SQL)];
    review(&root, &calls, &["state"]);
    cache(&root, LEDGER_SQL, Db::Ledger).await;
    let errors = run(&root, &calls).await;
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].contains("does not describe on state"),
        "{errors:?}"
    );
    assert!(errors[0].contains("no such table: entries"), "{errors:?}");
    // Owned by ledger, the same call and metadata pass: nothing is retried elsewhere.
    review(&root, &calls, &["ledger"]);
    assert_eq!(run(&root, &calls).await, Vec::<String>::new());
}

#[tokio::test]
async fn arc_010_cache_description_and_hash_are_live() {
    // contract: ARC-010
    let root = fixture("live");
    cache(&root, STATE_SQL, Db::State).await;
    let hash = sha256_hex(STATE_SQL.as_bytes());
    let path = root.join(format!(".sqlx/query-{hash}.json"));
    let base: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut conn = open(&repo(), Db::State).await.unwrap();
    let actual = describe(&mut conn, STATE_SQL).await.unwrap();
    assert_eq!(
        check_cache(&root.join(".sqlx"), &hash, STATE_SQL, &actual),
        Vec::<String>::new()
    );
    assert_eq!(
        actual["nullable"],
        json!([false, true]),
        "the fixture has a nullable column"
    );

    for (expect, mutate) in mutations() {
        let mut changed = base.clone();
        mutate(&mut changed);
        std::fs::write(&path, changed.to_string()).unwrap();
        let found = check_cache(&root.join(".sqlx"), &hash, STATE_SQL, &actual).join("; ");
        assert!(found.contains(expect), "{expect}: {found}");
    }
    std::fs::write(&path, "{ not json").unwrap();
    assert!(
        check_cache(&root.join(".sqlx"), &hash, STATE_SQL, &actual)[0]
            .contains("not a JSON object")
    );
}

/// One edit of a committed metadata file, and the field its failure must name.
type Mutation = (&'static str, fn(&mut Value));

/// Each edit of a committed metadata file, and the field its failure must name.
fn mutations() -> Vec<Mutation> {
    vec![
        ("columns[0].type_info", |v| {
            v["describe"]["columns"][0]["type_info"] = json!("Blob");
        }),
        ("nullable[1]", |v| {
            v["describe"]["nullable"][1] = json!(false);
        }),
        ("nullable[0]", |v| {
            v["describe"]["nullable"][0] = Value::Null;
        }),
        ("columns[0].origin", |v| {
            v["describe"]["columns"][0]["origin"] = json!("Expression");
        }),
        ("columns[0].ordinal", |v| {
            v["describe"]["columns"][0]["ordinal"] = json!(1);
        }),
        ("columns[0].name", |v| {
            v["describe"]["columns"][0]["name"] = json!("k");
        }),
        ("columns[0].name", |v| {
            v["describe"]["columns"].as_array_mut().unwrap().swap(0, 1);
        }),
        ("parameters", |v| {
            v["describe"]["parameters"] = json!({"Right": 2});
        }),
        ("query text", |v| {
            v["query"] = json!("SELECT key FROM settings");
        }),
        ("hash field", |v| v["hash"] = json!("0".repeat(64))),
        ("db_name", |v| v["db_name"] = json!("Postgres")),
        ("unexpected keys", |v| v["extra"] = json!(1)),
    ]
}

#[tokio::test]
async fn arc_010_ownership_is_complete_and_bound() {
    // contract: ARC-010
    let calls = [call(1, STATE_SQL), call(2, STATE_SQL), call(3, SHARED_SQL)];
    let record = |c: &Call, owner| Record {
        path: c.path.clone(),
        ordinal: c.ordinal,
        hash: c.hash(),
        owner,
        group: "g.json".into(),
    };
    let full = vec![
        record(&calls[0], Owner::State),
        record(&calls[1], Owner::State),
        record(&calls[2], Owner::Both),
    ];
    let (bound, errors) = bind(&calls, &full);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(bound.len(), 3, "duplicate SQL keeps both callers");

    let missing = bind(&calls, &full[..2]).1;
    assert!(missing[0].contains("no reviewed owner"), "{missing:?}");
    let mut doubled = full.clone();
    doubled.push(record(&calls[0], Owner::Ledger));
    assert!(
        bind(&calls, &doubled)
            .1
            .iter()
            .any(|e| e.contains("two ownership records"))
    );
    let extra = bind(&calls[..2], &full).1;
    assert!(extra[0].contains("for no call"), "{extra:?}");
    let mut moved = full.clone();
    moved[0].hash = sha256_hex(b"SELECT 1");
    assert!(bind(&calls, &moved).1[0].contains("review its owner again"));

    // The genuinely shared query is described on both databases, which agree.
    let root = fixture("bound");
    review(&root, &calls, &["state", "state", "both"]);
    cache(&root, STATE_SQL, Db::State).await;
    cache(&root, SHARED_SQL, Db::State).await;
    assert_eq!(run(&root, &calls).await, Vec::<String>::new());

    // Any source change invalidates the review before a database is opened.
    write(&root, SRC, "// a new receiver or helper caller\n");
    let stale = run(&root, &calls).await;
    assert!(
        stale[0].contains("source changed since the ownership records were reviewed"),
        "{stale:?}"
    );

    // An unknown owner or a malformed record is an error, never a skipped call.
    write(&root, "crates/fort-store/query-metadata/fixture.json",
        &json!({"evidence": "x", "calls": [{"path": SRC, "ordinal": 1, "hash": calls[0].hash(), "owner": "combined"}]}).to_string());
    assert!(load_manifest(&root).unwrap_err()[0].contains("malformed call record"));
    write(
        &root,
        "crates/fort-store/query-metadata/fixture.json",
        &json!({"calls": []}).to_string(),
    );
    assert!(load_manifest(&root).unwrap_err()[0].contains("evidence"));
}

#[tokio::test]
async fn arc_011_separate_migration_inputs_are_unchanged() {
    // contract: ARC-011
    let mut state = open(&repo(), Db::State).await.unwrap();
    let mut ledger = open(&repo(), Db::Ledger).await.unwrap();
    let names = async |conn: &mut sqlx::SqliteConnection| -> Vec<String> {
        sqlx::query_scalar::<_, String>(sqlx::AssertSqlSafe(SHARED_SQL.to_owned()))
            .fetch_all(conn)
            .await
            .unwrap()
    };
    let (state_tables, ledger_tables) = (names(&mut state).await, names(&mut ledger).await);
    assert!(
        state_tables.contains(&"settings".to_owned())
            && !state_tables.contains(&"entries".to_owned())
    );
    assert!(
        ledger_tables.contains(&"entries".to_owned())
            && !ledger_tables.contains(&"settings".to_owned())
    );

    // A failing run leaves the migrations and the committed metadata byte for byte as they were.
    let root = fixture("inputs");
    let calls = [call(1, STATE_SQL)];
    review(&root, &calls, &["state"]);
    cache(&root, STATE_SQL, Db::State).await;
    let hash = sha256_hex(STATE_SQL.as_bytes());
    let cached = root.join(format!(".sqlx/query-{hash}.json"));
    let mut tampered: Value =
        serde_json::from_str(&std::fs::read_to_string(&cached).unwrap()).unwrap();
    tampered["describe"]["nullable"][1] = json!(false);
    std::fs::write(&cached, tampered.to_string()).unwrap();
    let before = snapshot(&root);
    let errors = run(&root, &calls).await;
    assert!(
        errors[0].contains("stale description (nullable[1])"),
        "{errors:?}"
    );
    assert!(errors[0].contains("candidate:"), "{errors:?}");
    assert_eq!(
        snapshot(&root),
        before,
        "migrations and .sqlx untouched; the candidate goes to out/"
    );
    assert!(root.join(format!("out/query-{hash}.json")).is_file());
}

fn snapshot(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for dir in [
        "crates/fort-store/migrations/state",
        "crates/fort-store/migrations/ledger",
        ".sqlx",
    ] {
        let mut entries: Vec<_> = std::fs::read_dir(root.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            out.push((
                path.display().to_string(),
                sha256_hex(&std::fs::read(&path).unwrap()),
            ));
        }
    }
    out
}

#[tokio::test]
async fn query_metadata_cache_set_is_exact() {
    let root = fixture("set");
    cache(&root, STATE_SQL, Db::State).await;
    let hash = sha256_hex(STATE_SQL.as_bytes());
    let other = sha256_hex(b"SELECT 1");
    let found = cache_set(&root.join(".sqlx"), &[other.clone()].into());
    assert!(
        found
            .iter()
            .any(|f| f.contains(&other) && f.contains("missing")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|f| f.contains(&hash) && f.contains("no inventoried query")),
        "{found:?}"
    );
    // A renamed metadata file is both a missing and an extra file.
    let calls = [call(1, STATE_SQL)];
    review(&root, &calls, &["state"]);
    std::fs::rename(
        root.join(format!(".sqlx/query-{hash}.json")),
        root.join(format!(".sqlx/query-{other}.json")),
    )
    .unwrap();
    let errors = run(&root, &calls).await.join("; ");
    assert!(
        errors.contains("missing or unreadable") && errors.contains("no inventoried query"),
        "{errors}"
    );
    // Zero inventoried queries cannot pass.
    let empty = check(
        &root,
        &json!({"calls": []}).to_string(),
        &root.join("out"),
        Mode::Check,
    )
    .await;
    assert!(empty[0].contains("refusing an empty pass"), "{empty:?}");
}

#[tokio::test]
async fn query_metadata_bootstrap_writes_candidates_for_uncached_queries() {
    // contract: ARC-010
    // A new, uncached call after an earlier review: the context is stale, one call has no owner
    // yet, and the owned new call has no metadata.
    let root = fixture("bootstrap");
    let reviewed = [call(1, STATE_SQL)];
    review(&root, &reviewed, &["state"]);
    cache(&root, STATE_SQL, Db::State).await;
    let calls = [call(1, STATE_SQL), call(2, LEDGER_SQL), call(3, SHARED_SQL)];
    let mut records: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("crates/fort-store/query-metadata/fixture.json"))
            .unwrap(),
    )
    .unwrap();
    records["calls"]
        .as_array_mut()
        .unwrap()
        .push(json!({"path": SRC, "ordinal": 2, "hash": calls[1].hash(), "owner": "ledger"}));
    write(
        &root,
        "crates/fort-store/query-metadata/fixture.json",
        &records.to_string(),
    );
    write(&root, SRC, "// a new ledger query and a new shared query\n");
    let out = root.join("out");
    let text = inventory_text(&calls);

    // The check stops at the stale review and writes nothing.
    let checked = check(&root, &text, &out, Mode::Check).await;
    assert_eq!(checked.len(), 1, "{checked:?}");
    assert!(checked[0].contains("source changed since"), "{checked:?}");
    assert!(!out.exists());

    // Bootstrap reports everything and writes the owned new call's candidate, from its owner.
    let boot = check(&root, &text, &out, Mode::Bootstrap).await.join("; ");
    assert!(boot.contains("source changed since"), "{boot}");
    assert!(
        boot.contains(&format!("#3, {}): no reviewed owner", calls[2].hash())),
        "{boot}"
    );
    let ledger_hash = calls[1].hash();
    assert!(
        boot.contains(&format!("query-{ledger_hash}.json: missing")),
        "{boot}"
    );
    let candidate: Value = serde_json::from_str(
        &std::fs::read_to_string(out.join(format!("query-{ledger_hash}.json"))).unwrap(),
    )
    .unwrap();
    let mut ledger = open(&repo(), Db::Ledger).await.unwrap();
    assert_eq!(
        candidate["describe"],
        describe(&mut ledger, LEDGER_SQL).await.unwrap()
    );
    assert!(
        !root
            .join(format!(".sqlx/query-{ledger_hash}.json"))
            .exists(),
        ".sqlx is never written"
    );
}

#[tokio::test]
async fn query_metadata_bootstrap_never_passes() {
    // contract: ARC-010
    // Everything owned and described, but an extra stale metadata file: the check fails on it,
    // and the bootstrap, which skips the exact set, still fails.
    let root = fixture("bootstrap-never-passes");
    let calls = [call(1, STATE_SQL)];
    review(&root, &calls, &["state"]);
    cache(&root, STATE_SQL, Db::State).await;
    cache(&root, SHARED_SQL, Db::State).await;
    let text = inventory_text(&calls);
    let out = root.join("out");
    let checked = check(&root, &text, &out, Mode::Check).await.join("; ");
    assert!(
        checked.contains("no inventoried query has this hash"),
        "{checked}"
    );
    let boot = check(&root, &text, &out, Mode::Bootstrap).await;
    assert_eq!(boot.len(), 1, "{boot:?}");
    assert!(boot[0].contains("never passes"), "{boot:?}");
}
