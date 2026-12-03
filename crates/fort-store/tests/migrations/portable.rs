//! A stand-in for `xtask check-sql-portable` (M01b) over the shipped migrations: the
//! portable subset of design/15 §2.1.4 and the identifier rules of S7.

use fort_store::sqlite::Db;
use sqlx::SqlitePool;
use sqlx::sqlite::SqlitePoolOptions;

use super::migrated;

/// Words that may not appear outside the dialect block.
const FORBIDDEN_WORDS: &[&str] = &[
    "AUTOINCREMENT",
    "ROWID",
    "IFNULL",
    "IIF",
    "GLOB",
    "DATETIME",
    "STRFTIME",
    "JULIANDAY",
    "UNIXEPOCH",
    "CURRENT_TIMESTAMP",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "ATTACH",
    "DETACH",
    "PRAGMA",
    "NOCASE",
    "LIKE",
    "TRIGGER",
    "VIEW",
    "VIRTUAL",
    "REAL",
    "FLOAT",
    "DOUBLE",
    "NUMERIC",
    "DECIMAL",
    "BOOLEAN",
    "VARCHAR",
    "CHAR",
];

/// Functions that are only forbidden as calls (the words can be identifiers).
const FORBIDDEN_CALLS: &[&str] = &["DATE", "TIME", "JSON"];

/// Conflict resolutions of a column- or table-level `ON CONFLICT` (SQLite only); the
/// upsert form `ON CONFLICT (…) DO …` is portable.
const CONFLICT_RESOLUTIONS: &[&str] = &["ROLLBACK", "ABORT", "FAIL", "IGNORE", "REPLACE"];

/// Reserved words that may not name a table, index or column (S7).
const RESERVED: &[&str] = &["by", "user", "group", "order", "references"];

/// The SQL outside the dialect block, without comments and string contents (quotes kept).
fn portable_part(sql: &str) -> String {
    let mut kept = String::new();
    let mut in_dialect = false;
    for line in sql.lines() {
        if line.starts_with("-- arc:dialect sqlite begin") {
            in_dialect = true;
        } else if line.starts_with("-- arc:dialect sqlite end") {
            in_dialect = false;
        } else if !in_dialect {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    let mut out = String::new();
    let mut chars = kept.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, chars.peek()) {
            ('\'', _) => {
                // A doubled quote inside a literal is an escaped quote.
                while let Some(s) = chars.next() {
                    if s == '\'' && chars.next_if_eq(&'\'').is_none() {
                        break;
                    }
                }
                out.push_str("''");
            }
            ('-', Some('-')) => {
                chars.by_ref().find(|&s| s == '\n');
                out.push('\n');
            }
            ('/', Some('*')) => {
                chars.next();
                while let Some(s) = chars.next() {
                    if s == '*' && chars.next_if_eq(&'/').is_some() {
                        break;
                    }
                }
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    out
}

/// Words and single punctuation characters, uppercased.
fn tokens(body: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut word = String::new();
    for c in body.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c.to_ascii_uppercase());
            continue;
        }
        if !word.is_empty() {
            out.push(std::mem::take(&mut word));
        }
        if !c.is_whitespace() {
            out.push(c.to_string());
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// The text half: syntax outside the portable subset, outside the dialect block.
fn lint_text(sql: &str) -> Vec<String> {
    let toks = tokens(&portable_part(sql));
    let mut findings = Vec::new();
    for (i, tok) in toks.iter().enumerate() {
        let next = |n: usize| toks.get(i + n).map_or("", String::as_str);
        let flagged = FORBIDDEN_WORDS.contains(&tok.as_str())
            || tok.starts_with("JSON_")
            || (FORBIDDEN_CALLS.contains(&tok.as_str()) && next(1) == "(")
            || ["\"", "`", "["].contains(&tok.as_str())
            || (tok == "-" && next(1) == ">")
            || (tok == "INSERT" && next(1) == "OR")
            || (tok == "REPLACE" && next(1) == "INTO")
            || (tok == "ON" && next(1) == "CONFLICT" && CONFLICT_RESOLUTIONS.contains(&next(2)))
            // `IS [NOT]` only before NULL or `DISTINCT FROM`.
            || (tok == "IS" && {
                let after = toks.iter().skip(i + 1).find(|t| *t != "NOT");
                !matches!(after.map(String::as_str), Some("NULL" | "DISTINCT"))
            });
        if flagged {
            findings.push(format!("{tok} at token {i}"));
        }
    }
    findings
}

/// The schema half: table, index and column names and column types as SQLite recorded them.
async fn lint_schema(pool: &SqlitePool) -> Vec<String> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_schema WHERE type IN ('table', 'index') AND sql IS NOT NULL \
         AND name <> '_sqlx_migrations'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut findings = Vec::new();
    for name in &names {
        let bad_prefix = ["ext_", "sqlite_", "_"].iter().any(|p| name.starts_with(p));
        if bad_prefix || RESERVED.contains(&name.as_str()) {
            findings.push(format!("name {name}"));
        }
        let columns: Vec<(String, String)> =
            sqlx::query_as("SELECT name, type FROM pragma_table_info(?1)")
                .bind(name)
                .fetch_all(pool)
                .await
                .unwrap();
        for (column, ty) in columns {
            if !["TEXT", "INTEGER", "BLOB"].contains(&ty.as_str()) {
                findings.push(format!("{name}.{column} type {ty}"));
            }
            if RESERVED.contains(&column.as_str()) {
                findings.push(format!("{name}.{column} reserved"));
            }
        }
    }
    findings
}

/// Snippets each outside the portable subset (design/15 §7 `arc_016_portable_lint`).
const NON_PORTABLE: &[&str] = &[
    "CREATE TABLE t (id INTEGER PRIMARY KEY AUTOINCREMENT) STRICT;",
    "CREATE INDEX i ON t (ifnull(a, b));",
    "CREATE TABLE t (a INTEGER DEFAULT (datetime('now'))) STRICT;",
    "CREATE TRIGGER x BEFORE UPDATE ON t BEGIN SELECT 1; END;",
    "CREATE INDEX i ON t (a) WHERE a IS NOT '1';",
    "CREATE INDEX i ON t (a) WHERE a IS 1;",
    "INSERT OR REPLACE INTO t (a) VALUES (1);",
    "INSERT\nOR IGNORE INTO t (a) VALUES (1);",
    "REPLACE INTO t (a) VALUES (1);",
    "CREATE INDEX i ON t (a) WHERE a LIKE 'x%';",
    "CREATE TABLE \"t\" (a TEXT COLLATE NOCASE) STRICT;",
    "CREATE TABLE [t] (a TEXT) STRICT;",
    "SELECT json_extract(a, '$.b'), a ->> 'b', json(a) FROM t;",
    "CREATE TABLE t (a TEXT CHECK (a <> '--'), id INTEGER PRIMARY KEY AUTOINCREMENT) STRICT;",
    "CREATE TABLE t (a TEXT UNIQUE ON CONFLICT IGNORE) STRICT;",
    "CREATE TABLE t (a INTEGER DEFAULT (unixepoch()), b TEXT DEFAULT (date('now'))) STRICT;",
    "CREATE INDEX i ON t (CAST(a AS REAL));",
];

/// Snippets the lint must accept.
const PORTABLE: &[&str] = &[
    "INSERT INTO t (a) VALUES ('it''s -- not a comment') ON CONFLICT (a) DO NOTHING;",
    "/* LIKE in a block comment */ SELECT replace(a, 'x', 'y') FROM t WHERE a IS NOT NULL;",
    "SELECT a FROM t WHERE a IS NOT DISTINCT FROM b;",
    "-- arc:dialect sqlite begin\nCREATE TRIGGER x BEFORE DELETE ON t WHEN a IS NOT '1' \
     BEGIN SELECT RAISE(ABORT, 'no'); END;\n-- arc:dialect sqlite end\n",
];

// contract: ARC-016 (a stand-in until `xtask check-sql-portable` from M01b runs in CI)
#[tokio::test]
async fn arc_016_portable_lint() {
    for snippet in NON_PORTABLE {
        assert!(!lint_text(snippet).is_empty(), "not caught: {snippet}");
    }
    for snippet in PORTABLE {
        assert_eq!(lint_text(snippet), Vec::<String>::new(), "{snippet}");
    }
    let bad = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query("CREATE TABLE ext_t (\"by\" TEXT, b BOOLEAN)")
        .execute(&bad)
        .await
        .unwrap();
    assert_eq!(
        lint_schema(&bad).await.len(),
        3,
        "prefix, reserved column, type"
    );

    let state = include_str!("../../migrations/state/0001_initial.sql");
    let ledger = include_str!("../../migrations/ledger/0001_initial.sql");
    // `WITHOUT ROWID` is enumerated in §2.1.4 for `ocsf_seen` only.
    let ledger_body = ledger.replace(") STRICT, WITHOUT ROWID;", ") STRICT;");
    assert_eq!(ledger.len() - ledger_body.len(), ", WITHOUT ROWID".len());
    assert!(!state.contains("arc:dialect"));
    assert_eq!(ledger.matches("-- arc:dialect sqlite begin").count(), 1);
    assert_eq!(lint_text(state), Vec::<String>::new());
    assert_eq!(lint_text(&ledger_body), Vec::<String>::new());
    for (db, without_rowid) in [(Db::State, vec![]), (Db::Ledger, vec!["ocsf_seen"])] {
        let t = migrated(db).await;
        assert_eq!(lint_schema(&t.pool).await, Vec::<String>::new(), "{db:?}");
        let found: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM pragma_table_list WHERE schema = 'main' AND wr = 1",
        )
        .fetch_all(&t.pool)
        .await
        .unwrap();
        assert_eq!(found, without_rowid, "{db:?}: WITHOUT ROWID");
    }
}
