//! `check-query-metadata` (SPA-484): the source inventory xtask hands to fort-store's live
//! checker, and the rooted dispatch of that checker (ARC-009, ARC-010, ARC-016).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod common;

use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Output};

use common::{repo_root, scratch, strings, write};
use sqlx::Connection as _;
use sqlx::migrate::{Migrate as _, Migrator};
use xtask::query_metadata::{
    Call, Mode, child, exchange, findings_of, inventory, inventory_json, macro_scratch,
};

const LIB: &str = "crates/fort-store/src/lib.rs";

fn calls_of(name: &str, source: &str) -> Vec<Call> {
    let root = scratch(name);
    write(&root, LIB, source);
    let inv = inventory(&root).unwrap();
    assert!(inv.findings.is_empty(), "{:?}", strings(&inv.findings));
    inv.calls
}

fn findings_for(name: &str, rel: &str, source: &str) -> Vec<String> {
    let root = scratch(name);
    write(&root, rel, source);
    strings(&inventory(&root).unwrap().findings)
}

#[test]
fn arc_016_inventory_uses_exact_supported_literals() {
    // contract: ARC-016
    let source = r##"
// sqlx::query!("SELECT 1 FROM commented_out")
fn a() {
    let _ = "sqlx::query!(\"SELECT 2 FROM in_a_string\")";
    sqlx::query!("SELECT a FROM t WHERE b = ?1\n  AND c = 'x'", 1);
    sqlx::query_as!(Row, r#"SELECT "a" FROM t"#);
    sqlx::query_scalar!("SELECT \x61 FROM t \
                         WHERE d = 1");
    sqlx::query_unchecked!("SELECT \u{62} FROM t");
}
"##;
    let calls = calls_of("qm-literals", source);
    let sql: Vec<&str> = calls.iter().map(|c| c.sql.as_str()).collect();
    // Exact decoded text: escapes resolved, raw kept, a `\` continuation drops the indentation.
    assert_eq!(
        sql,
        [
            "SELECT a FROM t WHERE b = ?1\n  AND c = 'x'",
            "SELECT \"a\" FROM t",
            "SELECT a FROM t WHERE d = 1",
            "SELECT b FROM t",
        ]
    );
    let ordinals: Vec<u32> = calls.iter().map(|c| c.ordinal).collect();
    assert_eq!(ordinals, [1, 2, 3, 4], "per-file ordinals in source order");
    assert!(calls.iter().all(|c| c.path == LIB));
    assert_eq!(calls[0].line, 5);
    assert_eq!(calls[1].kind, "query_as");
}

#[test]
fn arc_016_inventory_scans_tests_and_examples() {
    // contract: ARC-016
    let root = scratch("qm-trees");
    write(&root, LIB, "fn a() { sqlx::query!(\"SELECT 1\"); }\n");
    write(
        &root,
        "crates/fort-store/tests/t.rs",
        "fn b() { sqlx::query!(\"SELECT 2\"); }\n",
    );
    write(
        &root,
        "crates/fort-store/examples/e.rs",
        "fn c() { sqlx::query!(\"SELECT 3\"); }\n",
    );
    let inv = inventory(&root).unwrap();
    let paths: Vec<&str> = inv.calls.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "crates/fort-store/examples/e.rs",
            "crates/fort-store/src/lib.rs",
            "crates/fort-store/tests/t.rs",
        ]
    );
}

#[test]
fn arc_016_hidden_query_forms_fail() {
    // contract: ARC-016
    let cases = [
        (
            "qm-nonliteral",
            "fn a(s: &str) { sqlx::query!(s); }\n",
            "string literal",
        ),
        ("qm-alias", "use sqlx::query as q;\n", "another name"),
        (
            "qm-macros-crate",
            "fn a() { sqlx_macros::expand!(); }\n",
            "sqlx_macros",
        ),
        ("qm-include", "include!(\"generated.rs\");\n", "include!"),
        (
            // Duplicate SQL through a wrapper would pass the cache set and need no owner.
            "qm-wrapper",
            "macro_rules! q { ($m:ident, $s:literal) => { sqlx::$m!($s) }; }\nfn a() { sqlx::query!(\"SELECT 1\"); q!(query, \"SELECT 1\"); }\n",
            "macro_rules!",
        ),
        (
            "qm-wrapper-indirect",
            "macro_rules! q { ($m:path, $s:literal) => { $m!($s) }; }\n",
            "macro_rules!",
        ),
        (
            "qm-path-out",
            "#[path = \"../../elsewhere/x.rs\"]\nmod x;\n",
            "outside",
        ),
        (
            // Both parts also appear directly, so the cache set alone would not notice.
            "qm-concat",
            "fn a() { sqlx::query_scalar!(\"SELECT 1\"); sqlx::query_scalar!(\" FROM entries\"); sqlx::query_scalar!(\"SELECT 1\" + \" FROM entries\"); }\n",
            "concatenated",
        ),
        (
            "qm-file-escape",
            "fn a() { sqlx::query_file!(\"../outside.sql\"); }\n",
            "inside crates/fort-store",
        ),
    ];
    for (name, source, expect) in cases {
        let found = findings_for(name, LIB, source);
        assert!(
            found.iter().any(|f| f.contains(expect)),
            "{name}: {found:?}"
        );
    }
    // A module redirected to an existing non-`.rs` file inside the trees: neither the inventory
    // nor the fingerprint reads it, so it is refused.
    let root = scratch("qm-path-inc");
    write(&root, LIB, "#[path = \"queries.inc\"]\nmod queries;\n");
    write(
        &root,
        "crates/fort-store/src/queries.inc",
        "fn b() { sqlx::query!(\"SELECT 2\"); }\n",
    );
    let found = strings(&inventory(&root).unwrap().findings);
    assert!(found.iter().any(|f| f.contains("queries.inc")), "{found:?}");
}

#[test]
fn arc_016_query_file_contents_are_inventoried() {
    // contract: ARC-016
    let root = scratch("qm-query-file");
    write(
        &root,
        LIB,
        "fn a() { sqlx::query_file!(\"sql/one.sql\"); }\n",
    );
    write(&root, "crates/fort-store/sql/one.sql", "SELECT 1\n");
    let inv = inventory(&root).unwrap();
    assert!(inv.findings.is_empty(), "{:?}", strings(&inv.findings));
    assert_eq!(inv.calls.len(), 1);
    assert_eq!(inv.calls[0].sql, "SELECT 1\n");
    assert_eq!(
        inv.calls[0].file.as_deref(),
        Some("crates/fort-store/sql/one.sql")
    );
    // A missing file is a finding, never a skipped call.
    let root = scratch("qm-query-file-missing");
    write(
        &root,
        LIB,
        "fn a() { sqlx::query_file!(\"sql/none.sql\"); }\n",
    );
    assert_eq!(inventory(&root).unwrap().findings.len(), 1);
}

#[test]
fn query_metadata_inventory_json_round_trips() {
    let calls = calls_of("qm-json", "fn a() { sqlx::query!(\"SELECT 'é'\"); }\n");
    let inv = xtask::query_metadata::Inventory {
        calls,
        findings: Vec::new(),
    };
    let json: serde_json::Value = serde_json::from_str(&inventory_json(&inv).unwrap()).unwrap();
    let call = &json["calls"][0];
    assert_eq!(call["path"], LIB);
    assert_eq!(call["ordinal"], 1);
    assert_eq!(call["sql"], "SELECT 'é'");
    assert_eq!(call["macro"], "query");
}

#[test]
fn query_metadata_dispatch_is_rooted_and_fails() {
    let root = scratch("qm-dispatch");
    let command = child(&root, &Mode::Check);
    let args: Vec<String> = command
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let expect = [
        "test",
        "--locked",
        "--quiet",
        "-p",
        "fort-store",
        "--test",
        "query_metadata",
        "--",
        "--ignored",
        "--exact",
        "live",
        "--nocapture",
    ];
    assert_eq!(args, expect);
    assert_eq!(command.get_current_dir(), Some(root.as_path()));
    let envs: Vec<(String, Option<String>)> = command
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert!(envs.contains(&("SQLX_OFFLINE".into(), Some("true".into()))));
    let root_env = (
        "FORT_QUERY_METADATA_ROOT".into(),
        Some(root.display().to_string()),
    );
    assert!(
        envs.contains(&root_env),
        "the selected root, not the build-time one"
    );
    assert!(
        envs.contains(&("DATABASE_URL".into(), None)),
        "removed, not inherited"
    );

    // The child's failure is the step's failure: its own diagnostics, or the exit status.
    let failed = |stderr: &str, code: i32| Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
    };
    let found = strings(&findings_of(&failed(
        "query-metadata: crates/fort-store/src/a.rs:3 stale description\nnoise\n",
        1,
    )));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("stale description"));
    let found = strings(&findings_of(&failed("error: could not compile\n", 101)));
    assert_eq!(found.len(), 1);
    assert!(found[0].contains("could not compile"), "{found:?}");
    let ok = Output {
        status: ExitStatus::from_raw(0),
        stdout: Vec::new(),
        stderr: Vec::new(),
    };
    assert!(findings_of(&ok).is_empty());
}

#[test]
fn arc_009_database_work_stays_in_store() {
    // contract: ARC-009
    let source = std::fs::read_to_string(repo_root().join("xtask/src/query_metadata.rs")).unwrap();
    let lexed = xtask::rust_lex::lex(&source);
    assert!(
        !lexed.code.contains("sqlx"),
        "the dispatcher opens no database"
    );
    let args: Vec<String> = child(&repo_root(), &Mode::Check)
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert!(args.windows(2).any(|w| w == ["-p", "fort-store"]));
}

#[test]
fn query_metadata_real_inventory_is_complete() {
    let inv = inventory(&repo_root()).unwrap();
    assert!(inv.findings.is_empty(), "{:?}", strings(&inv.findings));
    assert!(
        inv.calls.len() > 250,
        "the store's query macros are all seen"
    );
    assert!(
        inv.calls
            .iter()
            .all(|c| c.path.starts_with("crates/fort-store/"))
    );
}

fn env_of(command: &std::process::Command) -> Vec<(String, Option<String>)> {
    command
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect()
}

#[test]
fn query_metadata_bootstrap_builds_against_the_scaffold_only() {
    // contract: ARC-010
    let root = scratch("qm-bootstrap");
    let db = root.join("target/query-metadata/compile-scaffold.db");
    let envs = env_of(&child(&root, &Mode::Bootstrap(db.clone())));
    assert!(envs.contains(&("SQLX_OFFLINE".into(), Some("false".into()))));
    assert!(envs.contains(&(
        "DATABASE_URL".into(),
        Some(format!("sqlite://{}", db.display()))
    )));
    assert!(envs.contains(&("FORT_QUERY_METADATA_BOOTSTRAP".into(), Some("1".into()))));
    let scratch = macro_scratch(&root);
    assert!(scratch.starts_with(root.join("target")));
    assert!(
        envs.contains(&(
            "SQLX_OFFLINE_DIR".into(),
            Some(scratch.display().to_string())
        )),
        "the macros never write .sqlx"
    );
    let envs = env_of(&child(&root, &Mode::Check));
    assert!(
        envs.contains(&("FORT_QUERY_METADATA_BOOTSTRAP".into(), None)),
        "a check is never a bootstrap"
    );
}

/// sqlx reads an ancestor `.env` for any variable the process lacks, so removing
/// `SQLX_OFFLINE_DIR` would let a `.env` aim the bootstrap's online macros at `.sqlx`. Both
/// modes must set it themselves; an explicit variable wins over `.env`.
#[test]
fn query_metadata_dotenv_cannot_redirect_the_macros() {
    // contract: ARC-010
    let root = scratch("qm-dotenv");
    let sqlx = root.join(".sqlx");
    std::fs::write(
        root.join(".env"),
        format!("SQLX_OFFLINE_DIR={}\n", sqlx.display()),
    )
    .unwrap();
    let db = root.join("target/query-metadata/compile-scaffold.db");
    let dir = |mode: &Mode| {
        env_of(&child(&root, mode))
            .into_iter()
            .find(|(k, _)| k == "SQLX_OFFLINE_DIR")
            .and_then(|(_, v)| v)
    };
    assert_eq!(
        dir(&Mode::Bootstrap(db)),
        Some(macro_scratch(&root).display().to_string()),
        "a bootstrap sets its scratch directory, never leaving it to .env"
    );
    assert_eq!(
        dir(&Mode::Check),
        Some(sqlx.display().to_string()),
        "a check reads the checkout's own .sqlx"
    );
}

#[test]
fn query_metadata_scaffold_holds_both_schemas_for_compiling_only() {
    // contract: ARC-010
    let out = scratch("qm-scaffold");
    let db = xtask::query_scaffold::build(&repo_root(), &out).unwrap();
    // Both migration sets were applied in full, each with its own history table. Read through
    // sqlx's migration API, so the test runs no SQL text of its own (ARC-010).
    let applied = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let url = format!("sqlite://{}", db.display());
            let mut conn = sqlx::sqlite::SqliteConnection::connect(&url).await.unwrap();
            let mut out = Vec::new();
            for (set, history) in [
                ("state", "_sqlx_migrations"),
                ("ledger", "_sqlx_migrations_ledger"),
            ] {
                let dir = repo_root().join("crates/fort-store/migrations").join(set);
                let want: Vec<i64> = Migrator::new(dir)
                    .await
                    .unwrap()
                    .iter()
                    .filter(|m| !m.migration_type.is_down_migration())
                    .map(|m| m.version)
                    .collect();
                let got: Vec<i64> = conn
                    .list_applied_migrations(history)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|m| m.version)
                    .collect();
                out.push((set, want, got));
            }
            conn.close().await.unwrap();
            out
        });
    for (set, want, got) in applied {
        assert!(!want.is_empty(), "{set}: no migrations found");
        assert_eq!(
            got, want,
            "{set}: every migration applied, in its own history"
        );
    }
    // It only applies migrations: no query or description runs in xtask.
    let source = std::fs::read_to_string(repo_root().join("xtask/src/query_scaffold.rs")).unwrap();
    let code = xtask::rust_lex::lex(&source).code;
    assert!(
        !code.contains("query") && !code.contains("describe"),
        "the scaffold runs no query"
    );
}

#[test]
fn query_metadata_exchange_never_deadlocks_on_a_noisy_child() {
    // A child that writes far more than a pipe holds to stderr before reading its stdin (a build
    // with many errors) still finishes, with all of its output collected.
    let input = "x".repeat(400_000);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut command = std::process::Command::new("sh");
        command
            .args(["-c", "head -c 400000 /dev/zero | tr '\\0' e >&2; wc -c"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let _ = tx.send(exchange(&mut command, &input).unwrap());
    });
    let output = rx
        .recv_timeout(std::time::Duration::from_mins(1))
        .expect("exchange deadlocked");
    assert_eq!(output.stderr.len(), 400_000);
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "400000",
        "all of stdin arrived"
    );
}
