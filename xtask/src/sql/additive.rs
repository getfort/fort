//! ARC-013 additive-only lint for migrations added relative to the baseline (design/15 S2):
//!
//! | Code | Finding |
//! |---|---|
//! | M001 | a drop, rename or rebuild; `DROP COLUMN` (and `DROP INDEX`) needs `-- arc:destructive <column> deprecated-in <version>` naming it (`<column>` may be written `<table>.<column>`) |
//! | M002 | `ADD COLUMN … NOT NULL` without `DEFAULT` |
//! | M003 | any write to `entries`/`checkpoints` rows (insert, update, delete, replace), any drop or rename on those tables, and any `UPDATE`/`DELETE` in a ledger.db migration (backfills are state.db only) |
//!
//! Schema-qualified (`main.entries`) and quoted (`"entries"`) names are matched as the table.

use std::collections::BTreeSet;

use super::lex::{Kind, Sql, Token};
use super::portable::Hit;
use crate::rules::sql::{DESTRUCTIVE_MARKER, LEDGER_IMMUTABLE_TABLES};

/// Lints one added migration; `ledger` is true for the ledger.db set.
pub fn lint(sql: &Sql, ledger: bool) -> Vec<Hit> {
    let mut out = Vec::new();
    let markers = markers(sql, &mut out);
    for statement in &sql.statements {
        let owned = normalised(&statement.tokens);
        let t: Vec<&Token> = owned.iter().collect();
        drops_and_renames(&t, &markers, &mut out);
        ledger_rows(&t, ledger, &mut out);
    }
    out.sort();
    out.dedup();
    out
}

/// The tokens with schema qualifiers (`main.`, `temp.`, …) removed and quoted identifiers
/// turned into words.
fn normalised(tokens: &[Token]) -> Vec<Token> {
    let qualifier = |k: usize| {
        let named =
            |t: Option<&Token>| t.is_some_and(|t| matches!(t.kind, Kind::Word | Kind::Quoted));
        named(tokens.get(k))
            && tokens.get(k + 1).is_some_and(|t| t.is_punct('.'))
            && named(tokens.get(k + 2))
    };
    let mut out = Vec::with_capacity(tokens.len());
    let mut k = 0;
    while let Some(token) = tokens.get(k) {
        if qualifier(k) {
            k += 2;
            continue;
        }
        let mut token = token.clone();
        if token.kind == Kind::Quoted {
            token.text.retain(|c| !matches!(c, '"' | '`'));
            token.kind = Kind::Word;
        }
        out.push(token);
        k += 1;
    }
    out
}

/// A marker: `(table, column)`, the table absent when the marker names only the column.
type Marker = (Option<String>, String);

fn immutable(token: Option<&&Token>) -> bool {
    token.is_some_and(|t| LEDGER_IMMUTABLE_TABLES.iter().any(|name| t.is(name)))
}

/// The columns named by well-formed `arc:destructive` markers.
fn markers(sql: &Sql, out: &mut Vec<Hit>) -> BTreeSet<Marker> {
    let mut found = BTreeSet::new();
    for comment in sql
        .comments
        .iter()
        .filter(|c| c.text.starts_with(DESTRUCTIVE_MARKER))
    {
        let words: Vec<&str> = comment.text.split_whitespace().collect();
        match words.as_slice() {
            [_, column, "deprecated-in", _version, ..] => {
                let lower = column.to_ascii_lowercase();
                found.insert(match lower.split_once('.') {
                    Some((table, col)) => (Some(table.to_owned()), col.to_owned()),
                    None => (None, lower),
                });
            }
            _ => out.push((
                comment.line,
                "M001",
                "malformed marker (expected `-- arc:destructive <column> deprecated-in <version>`)"
                    .to_owned(),
            )),
        }
    }
    found
}

fn marked(markers: &BTreeSet<Marker>, table: &str, column: &str) -> bool {
    markers
        .iter()
        .any(|(t, c)| c == column && t.as_ref().is_none_or(|t| t == table))
}

fn drops_and_renames(t: &[&Token], markers: &BTreeSet<Marker>, out: &mut Vec<Hit>) {
    let word = |k: usize, w: &str| t.get(k).is_some_and(|x| x.is(w));
    let line = t.first().map(|x| x.line).unwrap_or_default();
    if word(0, "DROP") && word(1, "INDEX") {
        let index = if word(2, "IF") { t.get(4) } else { t.get(3) };
        let name = index
            .map(|x| x.text.to_ascii_lowercase())
            .unwrap_or_default();
        if !marked(markers, "", &name) {
            out.push((
                line,
                "M001",
                format!("DROP INDEX {name} without `-- arc:destructive {name} deprecated-in <version>` (an index can carry a guarantee)"),
            ));
        }
    }
    if word(0, "DROP") && (word(1, "TABLE") || word(1, "VIEW") || word(1, "TRIGGER")) {
        let target = if word(2, "IF") { t.get(4) } else { t.get(3) };
        let code = if immutable(target) { "M003" } else { "M001" };
        out.push((
            line,
            code,
            "migrations never drop tables, views or triggers (additive only)".to_owned(),
        ));
    }
    if word(0, "ALTER") && word(1, "TABLE") {
        alter_table(t, line, markers, out);
    }
}

fn alter_table(t: &[&Token], line: usize, markers: &BTreeSet<Marker>, out: &mut Vec<Hit>) {
    let word = |k: usize, w: &str| t.get(k).is_some_and(|x| x.is(w));
    let table = t.get(2);
    let ledger = immutable(table);
    if word(3, "RENAME") {
        let code = if ledger { "M003" } else { "M001" };
        out.push((
            line,
            code,
            "migrations never rename a table or column (two-release process)".to_owned(),
        ));
    } else if word(3, "DROP") {
        let column = if word(4, "COLUMN") {
            t.get(5)
        } else {
            t.get(4)
        };
        let pair = (
            table
                .map(|x| x.text.to_ascii_lowercase())
                .unwrap_or_default(),
            column
                .map(|x| x.text.to_ascii_lowercase())
                .unwrap_or_default(),
        );
        if ledger {
            out.push((
                line,
                "M003",
                "entries and checkpoints columns are never dropped".to_owned(),
            ));
        } else if !marked(markers, &pair.0, &pair.1) {
            out.push((
                line,
                "M001",
                format!(
                    "DROP COLUMN {}.{} without `-- arc:destructive {} deprecated-in <version>`",
                    pair.0, pair.1, pair.1
                ),
            ));
        }
    } else if word(3, "ADD") {
        let not_null = column_not_null(t);
        if not_null && !t.iter().any(|x| x.is("DEFAULT")) {
            out.push((
                line,
                "M002",
                "ADD COLUMN … NOT NULL needs a DEFAULT".to_owned(),
            ));
        }
    }
}

/// M003: `UPDATE`, `DELETE FROM`, `INSERT [OR …] INTO` or `REPLACE INTO` on an immutable table,
/// anywhere in the statement (trigger bodies included; trigger headers such as
/// `BEFORE UPDATE ON entries` do not match).
/// `NOT NULL` as a column constraint: outside parentheses (a CHECK may say `IS NOT NULL`)
/// and not preceded by `IS`.
fn column_not_null(t: &[&Token]) -> bool {
    let mut depth = 0usize;
    for (i, token) in t.iter().enumerate() {
        if token.is_punct('(') {
            depth += 1;
        } else if token.is_punct(')') {
            depth = depth.saturating_sub(1);
        } else if depth == 0
            && token.is("NOT")
            && t.get(i + 1).is_some_and(|n| n.is("NULL"))
            && !i
                .checked_sub(1)
                .and_then(|p| t.get(p))
                .is_some_and(|p| p.is("IS"))
        {
            return true;
        }
    }
    false
}

fn ledger_rows(t: &[&Token], ledger: bool, out: &mut Vec<Hit>) {
    for (i, token) in t.iter().enumerate() {
        let after_or = if t.get(i + 1).is_some_and(|x| x.is("OR")) {
            i + 3
        } else {
            i + 1
        };
        let target = if token.is("UPDATE") {
            t.get(after_or)
        } else if token.is("DELETE") && t.get(i + 1).is_some_and(|x| x.is("FROM")) {
            t.get(i + 2)
        } else if (token.is("REPLACE") || token.is("INSERT"))
            && t.get(after_or).is_some_and(|x| x.is("INTO"))
        {
            t.get(after_or + 1)
        } else {
            None
        };
        if immutable(target) {
            out.push((
                token.line,
                "M003",
                "migrations never write entries or checkpoints rows (LED-002)".to_owned(),
            ));
        } else if ledger && (token.is("UPDATE") || token.is("DELETE")) && rewrites(target) {
            out.push((
                token.line,
                "M003",
                "ledger.db migrations never rewrite rows (backfills are state.db only)".to_owned(),
            ));
        }
    }
}

/// Whether an `UPDATE`/`DELETE` target names a table (trigger headers read `UPDATE ON`/`OF`).
fn rewrites(target: Option<&&Token>) -> bool {
    target.is_some_and(|t| t.kind == Kind::Word && !t.is("ON") && !t.is("OF"))
}
