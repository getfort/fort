//! `check-sql-portable` (ARC-016, ARC-015) and the additive-only lint (ARC-013) on the
//! design/15 §7 vectors and on the design/15 §2.2/§2.3 DDL that M01f ships.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{fixtures, scratch, strings, write};
use xtask::sql::portable::Origin;
use xtask::sql::{additive, check_sql_portable, lex, lint_text, portable};

/// Distinct codes, in order.
fn portable_codes(sql: &str) -> Vec<&'static str> {
    codes_from(sql, Origin::Migration)
}

fn additive_codes(sql: &str) -> Vec<&'static str> {
    additive::lint(&lex::lex(sql, 1), false)
        .into_iter()
        .map(|(_, code, _)| code)
        .collect()
}

#[test]
fn arc_016_portable_lint_design15_vectors() {
    // contract: ARC-016 (design/15 §7: one snippet per finding P001…P009)
    let vectors = [
        (
            "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT) STRICT;",
            "P001",
        ),
        ("SELECT ifnull(a, b) FROM t;", "P002"),
        ("INSERT INTO t (at) VALUES (datetime('now'));", "P003"),
        (
            "CREATE TRIGGER t_guard BEFORE DELETE ON t BEGIN SELECT RAISE(ABORT, 'no'); END;",
            "P004",
        ),
        ("CREATE TABLE t (flag BOOLEAN NOT NULL) STRICT;", "P005"),
        ("CREATE TABLE t (by TEXT NOT NULL) STRICT;", "P006"),
        ("SELECT a FROM t WHERE a IS NOT '1';", "P007"),
        ("INSERT OR REPLACE INTO t (a) VALUES (1);", "P008"),
        ("SELECT a FROM t WHERE a LIKE 'a%';", "P009"),
    ];
    for (sql, code) in vectors {
        assert_eq!(portable_codes(sql), [code], "{sql}");
    }
}

#[test]
fn arc_016_portable_lint_rest_of_the_forbidden_list() {
    // contract: ARC-016 (design/15 §2.1.4)
    let vectors = [
        ("SELECT rowid FROM t;", "P001"),
        ("SELECT json_extract(a, '$.x') FROM t;", "P002"),
        ("SELECT a FROM t WHERE a GLOB 'x*';", "P002"),
        ("INSERT INTO t (at) VALUES (CURRENT_TIMESTAMP);", "P003"),
        ("CREATE VIEW v AS SELECT a FROM t;", "P004"),
        ("CREATE VIRTUAL TABLE v USING fts5(a);", "P004"),
        ("CREATE TABLE t (n REAL NOT NULL) STRICT;", "P005"),
        ("CREATE TABLE t (n) STRICT;", "P005"),
        ("CREATE TABLE sqlite_x (a TEXT) STRICT;", "P006"),
        ("CREATE TABLE t (camelCase TEXT) STRICT;", "P006"),
        (
            "CREATE TABLE t (a TEXT UNIQUE ON CONFLICT REPLACE) STRICT;",
            "P008",
        ),
        ("REPLACE INTO t (a) VALUES (1);", "P008"),
        ("SELECT a FROM t ORDER BY a COLLATE NOCASE;", "P009"),
        ("PRAGMA foreign_keys = ON;", "P010"),
        ("ATTACH DATABASE 'x.db' AS x;", "P010"),
        ("SELECT \"a\" FROM t;", "P011"),
    ];
    for (sql, code) in vectors {
        assert_eq!(portable_codes(sql), [code], "{sql}");
    }
}

#[test]
fn arc_016_portable_lint_allows_the_portable_forms() {
    // contract: ARC-016
    let ok = "CREATE TABLE ocsf_seen (metadata_uid TEXT NOT NULL PRIMARY KEY, seen_ms INTEGER NOT NULL) STRICT, WITHOUT ROWID;
        INSERT INTO t (a, b) VALUES (?1, ?2) ON CONFLICT (a) DO UPDATE SET b = excluded.b RETURNING a;
        SELECT COALESCE(a, b), replace(c, 'x', 'y') FROM t WHERE a IS NULL AND b IS NOT NULL;
        -- arc:dialect sqlite begin
        CREATE TRIGGER t_guard BEFORE DELETE ON t
        WHEN (SELECT value FROM m WHERE key = 'p') IS NOT '1'
        BEGIN SELECT RAISE(ABORT, 'no'); END;
        -- arc:dialect sqlite end
        CREATE INDEX t_due ON t (expires_at) WHERE state = 'held';";
    assert_eq!(portable_codes(ok), Vec::<&str>::new());
}

#[test]
fn arc_016_portable_lint_dialect_markers() {
    // contract: ARC-016 (P012)
    // Never closed, and the block holds a statement that is not a trigger.
    assert_eq!(
        portable_codes("-- arc:dialect sqlite begin\nSELECT 1;"),
        ["P012"]
    );
    assert_eq!(portable_codes("-- arc:dialect sqlite end\n"), ["P012"]);
    assert_eq!(
        portable_codes(
            "-- arc:dialect sqlite begin\n-- arc:dialect sqlite begin\n-- arc:dialect sqlite end\n"
        ),
        ["P012"]
    );
    assert_eq!(portable_codes("-- arc:dialect postgres begin\n"), ["P012"]);
}

#[test]
fn arc_016_shipped_migrations_have_zero_findings() {
    // contract: ARC-016, ARC-015, ARC-013 (design/15 §2.2 and §2.3 verbatim)
    for name in ["design15_state.sql", "design15_ledger.sql"] {
        let sql = std::fs::read_to_string(fixtures().join("sql").join(name)).unwrap();
        assert_eq!(
            strings(&lint_text(name, &sql, 1, Origin::Migration)),
            Vec::<String>::new(),
            "{name}"
        );
        assert_eq!(additive_codes(&sql), Vec::<&str>::new(), "{name}");
    }
}

#[test]
fn arc_015_core_never_references_ext() {
    // contract: ARC-015 (core half; the plugin-package lint ships with the plugin host)
    let root = scratch("sql-ext");
    write(
        &root,
        "crates/fort-store/migrations/state/0002_x.sql",
        "CREATE INDEX agents_x ON ext_lim_counters (a);\n",
    );
    write(
        &root,
        "crates/fort-store/src/repos/mod.rs",
        "fn f() {\n    sqlx::query!(\"SELECT a FROM ext_lim_counters\");\n}\n",
    );
    write(
        &root,
        "crates/fort-store/src/plugin/mod.rs",
        "fn f() { sqlx::query!(\"SELECT a FROM ext_lim_t\"); }\n",
    );
    assert_eq!(
        strings(&check_sql_portable(&root).unwrap()),
        [
            "ARC-015: crates/fort-store/migrations/state/0002_x.sql:1: names plugin table `ext_lim_counters`; core SQL never references ext_*",
            "ARC-015: crates/fort-store/src/repos/mod.rs:2: names plugin table `ext_lim_counters`; core SQL never references ext_*",
        ]
    );
}

#[test]
fn arc_016_store_query_macros_are_linted() {
    // contract: ARC-016 (store SQL, not only migrations)
    let root = scratch("sql-query-macros");
    let src = "fn f() {\n    let _ = sqlx::query_as!(\n        Row,\n        r#\"SELECT a FROM t\n           WHERE a LIKE 'x%'\"#\n    );\n    let _ = \"SELECT ifnull(a, b) FROM t\";\n}\n";
    write(&root, "crates/fort-store/src/repos/agents.rs", src);
    assert_eq!(
        strings(&check_sql_portable(&root).unwrap()),
        [
            "ARC-016 P009: crates/fort-store/src/repos/agents.rs:5: LIKE / COLLATE / pattern operators behave differently in Postgres (use exact match or ranges)"
        ]
    );
}

#[test]
fn arc_013_additive_only_design15_vectors() {
    // contract: ARC-013 (design/15 §7: M001, M002, M003)
    assert_eq!(
        additive_codes("ALTER TABLE agents DROP COLUMN status_reason;"),
        ["M001"]
    );
    assert_eq!(
        additive_codes("ALTER TABLE agents ADD COLUMN x INTEGER NOT NULL;"),
        ["M002"]
    );
    assert_eq!(additive_codes("UPDATE entries SET kind = 'x';"), ["M003"]);
    assert_eq!(
        additive_codes("ALTER TABLE entries RENAME COLUMN kind TO k;"),
        ["M003"]
    );
}

#[test]
fn arc_013_additive_only_allowed_and_rejected_forms() {
    // contract: ARC-013
    let marked = "-- arc:destructive approvals.step_up deprecated-in 0.3\nALTER TABLE approvals DROP COLUMN step_up;";
    assert_eq!(additive_codes(marked), Vec::<&str>::new());
    let wrong_column = "-- arc:destructive approvals.other deprecated-in 0.3\nALTER TABLE approvals DROP COLUMN step_up;";
    assert_eq!(additive_codes(wrong_column), ["M001"]);
    assert_eq!(
        additive_codes("-- arc:destructive step_up\nSELECT 1;"),
        ["M001"]
    );
    assert_eq!(additive_codes("DROP TABLE agents;"), ["M001"]);
    assert_eq!(
        additive_codes("ALTER TABLE agents RENAME TO agents_old;"),
        ["M001"]
    );
    assert_eq!(
        additive_codes("DELETE FROM checkpoints WHERE seq = 1;"),
        ["M003"]
    );
    assert_eq!(
        additive_codes("INSERT OR REPLACE INTO entries (a) VALUES (1);"),
        ["M003"]
    );
    let marked_ledger =
        "-- arc:destructive entries.kind deprecated-in 0.3\nALTER TABLE entries DROP COLUMN kind;";
    assert_eq!(additive_codes(marked_ledger), ["M003"]);
    let trigger_body =
        "CREATE TRIGGER x AFTER INSERT ON streams BEGIN UPDATE entries SET kind = 'y'; END;";
    assert_eq!(additive_codes(trigger_body), ["M003"]);
    let ok = "ALTER TABLE agents ADD COLUMN x INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE entries ADD COLUMN y TEXT;
        UPDATE agents SET x = 1;
        INSERT INTO streams (a) VALUES (1);
        CREATE TRIGGER g BEFORE UPDATE ON entries BEGIN SELECT RAISE(ABORT, 'x'); END;";
    assert_eq!(additive_codes(ok), Vec::<&str>::new());
}

fn codes_from(sql: &str, origin: Origin) -> Vec<&'static str> {
    let mut codes: Vec<&'static str> = portable::lint(&lex::lex(sql, 1), origin)
        .into_iter()
        .map(|(_, code, _)| code)
        .collect();
    codes.dedup();
    codes
}

#[test]
fn arc_016_portable_lint_review_gaps() {
    // contract: ARC-016
    let vectors = [
        ("SELECT a FROM t WHERE a IS NOT -1;", "P007"),
        ("SELECT a FROM t WHERE a IS x'00';", "P007"),
        ("SELECT last_insert_rowid();", "P001"),
        ("SELECT [a] FROM t;", "P011"),
        ("SELECT a FROM t WHERE a == 1;", "P002"),
        ("SELECT printf('%d', a) FROM t;", "P002"),
        ("SELECT a FROM t WHERE a REGEXP 'x';", "P009"),
    ];
    for (sql, code) in vectors {
        assert_eq!(portable_codes(sql), [code], "{sql}");
    }
}

#[test]
fn arc_016_dialect_blocks_only_in_migrations_and_only_triggers() {
    // contract: ARC-016 (design/15 §2.1.4: dialect blocks hold the ledger immutability triggers)
    let hidden = "-- arc:dialect sqlite begin\nSELECT json_extract(spec_json, '$.a') FROM agents\n-- arc:dialect sqlite end";
    assert_eq!(codes_from(hidden, Origin::Store), ["P012", "P002", "P012"]);
    assert_eq!(codes_from(hidden, Origin::Migration), ["P012"]);
    let trigger = "-- arc:dialect sqlite begin\nCREATE TRIGGER g BEFORE UPDATE ON entries BEGIN SELECT RAISE(ABORT, 'x'); END;\n-- arc:dialect sqlite end";
    assert_eq!(codes_from(trigger, Origin::Migration), Vec::<&str>::new());
}

#[test]
fn arc_016_maintenance_statements_only_in_store_maintenance() {
    // contract: ARC-016 (design/15 §3.1/§3.2 maintenance runs PRAGMA and VACUUM INTO)
    for sql in ["PRAGMA integrity_check;", "VACUUM INTO ?1;"] {
        assert_eq!(
            codes_from(sql, Origin::StoreMaintenance),
            Vec::<&str>::new(),
            "{sql}"
        );
        assert_eq!(codes_from(sql, Origin::Store), ["P010"], "{sql}");
        assert_eq!(codes_from(sql, Origin::Migration), ["P010"], "{sql}");
    }
    assert_eq!(
        codes_from("ATTACH DATABASE 'x' AS x;", Origin::StoreMaintenance),
        ["P010"]
    );
}

#[test]
fn arc_016_query_file_and_escapes_are_linted() {
    // contract: ARC-016, ARC-015
    let root = scratch("sql-query-file");
    write(
        &root,
        "crates/fort-store/queries/agents.sql",
        "SELECT a FROM t WHERE a LIKE 'x';\n",
    );
    let src = "fn f() {\n    sqlx::query_file!(\"queries/agents.sql\");\n    sqlx::query_file!(\"queries/missing.sql\");\n    sqlx::query!(\"SELECT a FROM\\next_lim_t\");\n}\n";
    write(&root, "crates/fort-store/src/repos/agents.rs", src);
    assert_eq!(
        strings(&check_sql_portable(&root).unwrap()),
        [
            "ARC-015: crates/fort-store/src/repos/agents.rs:4: names plugin table `ext_lim_t`; core SQL never references ext_*",
            "ARC-016 P009: crates/fort-store/queries/agents.sql:1: LIKE / COLLATE / pattern operators behave differently in Postgres (use exact match or ranges)",
            "ARC-016: crates/fort-store/src/repos/agents.rs:3: query_file! names `queries/missing.sql`, which cannot be read",
        ]
    );
}

#[test]
fn arc_013_additive_only_review_gaps() {
    // contract: ARC-013
    let column_only = "-- arc:destructive status_reason deprecated-in 0.2.0\nALTER TABLE agents DROP COLUMN status_reason;";
    assert_eq!(additive_codes(column_only), Vec::<&str>::new());
    assert_eq!(
        additive_codes("ALTER TABLE main.agents DROP COLUMN x;"),
        ["M001"]
    );
    assert_eq!(
        additive_codes("UPDATE main.entries SET kind = 'x';"),
        ["M003"]
    );
    assert_eq!(additive_codes("DELETE FROM main.checkpoints;"), ["M003"]);
    assert_eq!(
        additive_codes("INSERT INTO entries (a) VALUES (1);"),
        ["M003"]
    );
}

fn ledger_codes(sql: &str) -> Vec<&'static str> {
    additive::lint(&lex::lex(sql, 1), true)
        .into_iter()
        .map(|(_, code, _)| code)
        .collect()
}

#[test]
fn arc_013_additive_only_indexes_ledger_rows_and_quoting() {
    // contract: ARC-013, LED-002
    assert_eq!(
        additive_codes("DROP INDEX approvals_one_pending;"),
        ["M001"]
    );
    let marked =
        "-- arc:destructive agents_old deprecated-in 0.3\nDROP INDEX IF EXISTS agents_old;";
    assert_eq!(additive_codes(marked), Vec::<&str>::new());
    let disarm = "UPDATE ledger_meta SET value = '1' WHERE key = 'purge_in_progress';";
    assert_eq!(ledger_codes(disarm), ["M003"]);
    assert_eq!(
        additive_codes(disarm),
        Vec::<&str>::new(),
        "state.db backfills are allowed"
    );
    assert_eq!(
        ledger_codes("INSERT INTO ledger_meta (key, value) VALUES ('x', '1');"),
        Vec::<&str>::new()
    );
    assert_eq!(
        additive_codes("UPDATE \"entries\" SET kind = 'x';"),
        ["M003"]
    );
    let implication = "ALTER TABLE agents ADD COLUMN paused_at INTEGER CHECK (paused_at IS NULL OR paused_by IS NOT NULL);";
    assert_eq!(additive_codes(implication), Vec::<&str>::new());
}

#[test]
fn arc_016_tables_are_strict_without_rowid_aliases() {
    // contract: ARC-016 (design/15 S4, §2.4 R-19, §9 decision 6)
    assert_eq!(
        portable_codes("CREATE TABLE t (id INTEGER PRIMARY KEY) STRICT;"),
        ["P001"]
    );
    assert_eq!(
        portable_codes("CREATE TABLE t (id TEXT NOT NULL PRIMARY KEY);"),
        ["P013"]
    );
    assert_eq!(
        portable_codes("CREATE TABLE t (id TEXT NOT NULL PRIMARY KEY) STRICT, WITHOUT ROWID;"),
        ["P001"]
    );
    let catalogue = "SELECT name FROM pragma_table_info('agents');";
    assert_eq!(codes_from(catalogue, Origin::Store), ["P010"]);
    assert_eq!(
        codes_from(catalogue, Origin::StoreMaintenance),
        Vec::<&str>::new()
    );
    assert_eq!(
        codes_from("SELECT sql FROM sqlite_schema;", Origin::Store),
        ["P010"]
    );
}

#[test]
fn arc_016_sqlx_type_overrides_are_portable() {
    // contract: ARC-016 (design/15 §9: repositories use `as "x: bool"` overrides)
    let sql = "SELECT id, stopped AS \"stopped: bool\", COUNT(*) AS \"n!: i64\" FROM agents WHERE id = ?1;";
    assert_eq!(codes_from(sql, Origin::Store), Vec::<&str>::new());
    assert_eq!(
        codes_from("SELECT \"Id\" FROM agents;", Origin::Store),
        ["P011"]
    );
}

#[test]
fn arc_016_maintenance_modules_lint_plain_queries() {
    // contract: ARC-016 (plain calls are allowed there, and still linted)
    let root = scratch("sql-maintenance");
    let src = "fn f() {\n    sqlx::query(\"PRAGMA optimize\");\n    sqlx::query(\"SELECT json_extract(a, '$.x') FROM t\");\n    sqlx::query(sql);\n}\n";
    write(&root, "crates/fort-store/src/sqlite/maintenance.rs", src);
    write(
        &root,
        "crates/fort-store/src/maintenance_extra.rs",
        "fn f() { sqlx::query!(\"PRAGMA optimize\"); }\n",
    );
    let found = strings(&check_sql_portable(&root).unwrap());
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].starts_with("ARC-016 P002: crates/fort-store/src/sqlite/maintenance.rs:3:"));
    assert!(found[1].starts_with("ARC-016 P010: crates/fort-store/src/maintenance_extra.rs:1:"));
}

#[test]
fn arc_016_maintenance_module_statements_allowed() {
    // contract: ARC-016 (design/15 §3.2 statements pass only in the store's maintenance module)
    let root = scratch("sql-maintenance-module");
    let src = "fn f() {\n    sqlx::query!(\"PRAGMA optimize\");\n    sqlx::query!(\"PRAGMA wal_checkpoint(TRUNCATE)\");\n    sqlx::query!(\"VACUUM INTO ?1\");\n}\n";
    write(&root, "crates/fort-store/src/sqlite/maintenance.rs", src);
    assert_eq!(
        strings(&check_sql_portable(&root).unwrap()),
        Vec::<String>::new()
    );
    write(&root, "crates/fort-store/src/sqlite/meta.rs", src);
    let found = strings(&check_sql_portable(&root).unwrap());
    assert_eq!(found.len(), 3, "{found:#?}");
    let p010 = "ARC-016 P010: crates/fort-store/src/sqlite/meta.rs:";
    assert!(found.iter().all(|f| f.starts_with(p010)), "{found:#?}");
}

#[test]
fn arc_016_bypass_renamed_query_macro() {
    // contract: ARC-016, ARC-011 (a renamed, wrapped or direct proc macro hides its SQL)
    let root = scratch("sql-bypass-renamed");
    let src = r#"use sqlx::query as q;
use sqlx::{query_as as qa};

fn f() {
    let _ = q!("SELECT IFNULL(a, 1) FROM ext_foo_t WHERE rowid = 1");
    let _ = sqlx_macros::expand_query!(source = "SELECT 1");
    let _ = sqlx::query_as!(Row, "SELECT a FROM t");
    sqlx::migrate!("migrations2");
    sqlx::migrate!("./migrations/state");
}
"#;
    write(&root, "crates/fort-store/src/repos/hidden.rs", src);
    let wrapped =
        "macro_rules! wrapped {\n    ($sql:literal) => {\n        sqlx::query!($sql)\n    };\n}\n";
    write(&root, "crates/fort-store/src/repos/wrapped.rs", wrapped);
    let rel = "crates/fort-store/src/repos/hidden.rs";
    assert_eq!(
        strings(&check_sql_portable(&root).unwrap()),
        [
            format!(
                "ARC-011: {rel}:8: `migrate!` must name `migrations/state` or `migrations/ledger`, the sets the migration checks read"
            ),
            format!(
                "ARC-016: {rel}:1: imports `sqlx::query` under another name; call the query macros as `sqlx::query!` so the portable lint reads them"
            ),
            format!(
                "ARC-016: {rel}:2: imports `sqlx::query_as` under another name; call the query macros as `sqlx::query!` so the portable lint reads them"
            ),
            format!(
                "ARC-016: {rel}:6: calls `sqlx_macros` directly; use the `sqlx::query!` family"
            ),
            "ARC-016: crates/fort-store/src/repos/wrapped.rs:3: a query macro takes its SQL (or SQL file) as a string literal, so the portable lint reads it".to_owned(),
        ]
    );
}

#[test]
fn arc_016_bypass_renamed_sqlx_root() {
    // contract: ARC-016 (a rename of `sqlx`, or of a query macro under another prefix)
    let root = scratch("sql-bypass-renamed-root");
    let src = "use sqlx as s;\nuse s::query as q;\nmod m {\n    pub(crate) use sqlx::query;\n}\nuse m::query as q2;\n";
    write(&root, "crates/fort-store/src/repos/root.rs", src);
    let rel = "crates/fort-store/src/repos/root.rs";
    let msg = |path: &str, line: usize| {
        format!(
            "ARC-016: {rel}:{line}: imports `{path}` under another name; call the query macros as `sqlx::query!` so the portable lint reads them"
        )
    };
    assert_eq!(
        strings(&check_sql_portable(&root).unwrap()),
        [msg("sqlx", 1), msg("s::query", 2), msg("m::query", 6)]
    );
}

#[test]
fn arc_011_bypass_other_migration_folders() {
    // contract: ARC-011, ARC-009, ARC-012, ARC-013 (only the two checked sets hold SQL
    // files; another folder would escape the immutability, schema and additive checks)
    let root = scratch("sql-bypass-folders");
    for rel in [
        "crates/fort-store/migrations/state/0002_ok.sql",
        "crates/fort-store/migrations/ledger/0002_ok.sql",
        "crates/fort-store/migrations2/0001_x.sql",
        "crates/fort-store/migrations/audit/0001_x.sql",
        "crates/fort-store/migrations/state/nested/0003_x.sql",
        "crates/fort-api/src/q.sql",
        "crates/fort-api/src/upper.SQL",
    ] {
        write(
            &root,
            rel,
            "CREATE TABLE audit (id TEXT PRIMARY KEY) STRICT;\n",
        );
    }
    let only = "SQL files live only in crates/fort-store/migrations/state and crates/fort-store/migrations/ledger, the sets the migration checks read";
    assert_eq!(
        strings(&xtask::migrations::sql_files(&root).unwrap()),
        [
            "ARC-009: crates/fort-api/src/q.sql: crate fort-api contains SQL; only fort-store may"
                .to_owned(),
            "ARC-009: crates/fort-api/src/upper.SQL: crate fort-api contains SQL; only fort-store may"
                .to_owned(),
            format!("ARC-011: crates/fort-store/migrations/audit/0001_x.sql: {only}"),
            format!("ARC-011: crates/fort-store/migrations/state/nested/0003_x.sql: {only}"),
            format!("ARC-011: crates/fort-store/migrations2/0001_x.sql: {only}"),
        ]
    );
}

#[test]
fn arc_009_bypass_lowercase_sql_outside_store() {
    // contract: ARC-009 (keywords in any case outside the store)
    let root = scratch("sql-bypass-lowercase");
    write(
        &root,
        "crates/fort-api/src/lib.rs",
        "pub const Q: &str = \"delete from entries where seq = 1\";\n",
    );
    assert_eq!(
        strings(&xtask::source_rules::check(&root).unwrap()),
        ["ARC-009: crates/fort-api/src/lib.rs:1: crate fort-api contains SQL; only fort-store may"]
    );
}
