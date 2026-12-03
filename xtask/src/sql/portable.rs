//! `check-sql-portable` (ARC-016): SQLite-only syntax outside `arc:dialect` blocks
//! (design/15 §2.1.4, S4, S7). Codes P001–P009 are the design/15 §7 vectors; P010–P012
//! cover the rest of the §2.1.4 forbidden list.
//!
//! | Code | Forbidden |
//! |---|---|
//! | P001 | `AUTOINCREMENT`, `rowid`, `last_insert_rowid()`, an `INTEGER PRIMARY KEY` column (rowid alias), `WITHOUT ROWID` outside `ocsf_seen` |
//! | P002 | `IFNULL`, `IIF`, `GLOB`, `json_*` and other SQLite-only functions, `==` |
//! | P003 | date functions, `CURRENT_TIMESTAMP` |
//! | P004 | `CREATE TRIGGER`/`VIEW`/`VIRTUAL TABLE` outside a dialect block |
//! | P005 | a column type other than `TEXT`/`INTEGER`/`BLOB` |
//! | P006 | a reserved word, non-snake-case or `ext_`/`sqlite_`/`_` name |
//! | P007 | `IS [NOT] <non-NULL literal>` (strings, numbers, blobs, booleans) |
//! | P008 | `INSERT OR …`, `REPLACE INTO`, column-level `ON CONFLICT` |
//! | P009 | `LIKE`, `COLLATE`, `REGEXP`, `MATCH` |
//! | P010 | `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM`, the SQLite catalogue (the store's maintenance code may use all but `ATTACH`/`DETACH`) |
//! | P011 | double-quoted, backtick or bracketed identifiers and strings |
//! | P012 | a malformed `arc:dialect` marker, a marker outside a migration, or anything but a trigger inside a block |
//! | P013 | a table that is not `STRICT` (design/15 §9 decision 6, R-19) |

use super::ddl;
use super::lex::{Kind, Sql, Token};
use crate::rules::sql::{
    CATALOGUE_FUNCTION_PREFIX, CATALOGUE_TABLES, CONFLICT_RESOLUTIONS, CONNECTION_STATEMENTS,
    DATE_FUNCTIONS, DATE_KEYWORDS, JSON_FUNCTION_PREFIX, MAINTENANCE_STATEMENTS, PORTABLE_TYPES,
    ROWID_WORDS, SQLITE_ONLY_FUNCTIONS,
};

/// One lint result: (line, code, message).
pub type Hit = (usize, &'static str, String);

/// Where a SQL text comes from; decides which exceptions apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A core migration: `arc:dialect` blocks may hold the ledger guard triggers.
    Migration,
    /// Repository SQL in `fort-store`: no dialect blocks.
    Store,
    /// The SQLite backend's open, migrate, backup and maintenance code (design/15 §3.1,
    /// §3.2): may also run `PRAGMA` and `VACUUM` statements.
    StoreMaintenance,
}

/// Lints a lexed SQL text from `origin`.
pub fn lint(sql: &Sql, origin: Origin) -> Vec<Hit> {
    let mut out = super::dialect::lint(sql, origin == Origin::Migration);
    for statement in &sql.statements {
        let keep = |t: &&Token| origin != Origin::Migration || !t.dialect;
        let tokens: Vec<&Token> = statement.tokens.iter().filter(keep).collect();
        if tokens.is_empty() {
            continue;
        }
        statement_shape(&tokens, origin, &mut out);
        for (i, token) in tokens.iter().enumerate() {
            token_rules(&tokens, i, token, &mut out);
        }
    }
    out.sort();
    out.dedup();
    out
}

pub(super) fn word_in(token: &Token, list: &[&str]) -> bool {
    token.kind == Kind::Word && list.iter().any(|w| token.is(w))
}

/// A token and its neighbours, for the per-token rules.
struct Ctx<'a> {
    tokens: &'a [&'a Token],
    i: usize,
    t: &'a Token,
}

impl Ctx<'_> {
    fn at(&self, offset: usize) -> Option<&Token> {
        self.tokens.get(self.i + offset).copied()
    }

    fn next_is(&self, f: impl Fn(&Token) -> bool) -> bool {
        self.at(1).is_some_and(f)
    }

    fn prev_is(&self, word: &str) -> bool {
        self.i
            .checked_sub(1)
            .and_then(|p| self.tokens.get(p))
            .is_some_and(|p| p.is(word))
    }

    fn call(&self) -> bool {
        self.next_is(|n| n.is_punct('('))
    }
}

type TokenRule = (&'static str, &'static str, fn(&Ctx) -> bool);

/// Per-token rules: (code, message, predicate).
const TOKEN_RULES: &[TokenRule] = &[
    (
        "P001",
        "rowid features are not portable (use ULID ids)",
        |c| word_in(c.t, ROWID_WORDS) && !(c.t.is("ROWID") && c.prev_is("WITHOUT")),
    ),
    (
        "P002",
        "SQLite-only function or operator (use COALESCE / CASE / exact match; JSON is read in Rust)",
        |c| {
            let double_equals = c.t.is_punct('=') && c.next_is(|n| n.is_punct('='));
            let json = c.t.kind == Kind::Word
                && c.t
                    .text
                    .to_ascii_uppercase()
                    .starts_with(JSON_FUNCTION_PREFIX);
            (word_in(c.t, SQLITE_ONLY_FUNCTIONS) && (c.call() || c.t.is("GLOB")))
                || (json && c.call())
                || double_equals
        },
    ),
    (
        "P003",
        "date functions are not portable (timestamps are INTEGER ms from the Clock)",
        |c| (word_in(c.t, DATE_FUNCTIONS) && c.call()) || word_in(c.t, DATE_KEYWORDS),
    ),
    (
        "P007",
        "`IS [NOT]` with a non-NULL literal is SQLite-only (use = / <>)",
        |c| {
            let k = if c.next_is(|n| n.is("NOT")) { 2 } else { 1 };
            let literal = c.at(k).is_some_and(|a| {
                matches!(a.kind, Kind::Str | Kind::Number) || a.is("TRUE") || a.is("FALSE")
            });
            let signed = c.at(k).is_some_and(|a| a.is_punct('-') || a.is_punct('+'))
                && c.at(k + 1).is_some_and(|n| n.kind == Kind::Number);
            let blob = c.at(k).is_some_and(|a| a.is("X"))
                && c.at(k + 1).is_some_and(|n| n.kind == Kind::Str);
            c.t.is("IS") && (literal || signed || blob)
        },
    ),
    (
        "P008",
        "conflict clause is SQLite-only (use INSERT … ON CONFLICT (…) DO …)",
        |c| {
            let or_clause = (c.t.is("INSERT") || c.t.is("UPDATE")) && c.next_is(|n| n.is("OR"));
            let replace_into = c.t.is("REPLACE") && c.next_is(|n| n.is("INTO"));
            let column = c.t.is("CONFLICT")
                && c.prev_is("ON")
                && c.next_is(|n| word_in(n, CONFLICT_RESOLUTIONS));
            or_clause || replace_into || column
        },
    ),
    (
        "P009",
        "LIKE / COLLATE / pattern operators behave differently in Postgres (use exact match or ranges)",
        |c| {
            ["LIKE", "COLLATE", "REGEXP", "MATCH"]
                .iter()
                .any(|w| c.t.is(w))
        },
    ),
    (
        "P011",
        "quoted or bracketed identifiers and double-quoted strings are not portable",
        |c| (c.t.kind == Kind::Quoted && !sqlx_override(c)) || c.t.is_punct('['),
    ),
];

/// A sqlx type override after `AS` (`AS "stopped: bool"`, `AS "n!: i64"`, design/15 §9):
/// a lower-case column name, then `!` or `?` and/or `: Type`.
fn sqlx_override(c: &Ctx) -> bool {
    let inner =
        c.t.text
            .strip_prefix('"')
            .and_then(|t| t.strip_suffix('"'))
            .unwrap_or("");
    let name_len =
        inner.find(|ch: char| !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_'));
    let rest = name_len.map_or("", |n| inner.get(n..).unwrap_or(""));
    let shaped = inner.starts_with(|ch: char| ch.is_ascii_lowercase())
        && (rest.is_empty() || rest.starts_with(['!', '?', ':']));
    c.prev_is("AS") && shaped
}

fn token_rules(tokens: &[&Token], i: usize, t: &Token, out: &mut Vec<Hit>) {
    let ctx = Ctx { tokens, i, t };
    for (code, message, applies) in TOKEN_RULES {
        if applies(&ctx) {
            out.push((t.line, code, (*message).to_owned()));
        }
    }
    if t.is("CAST") {
        cast_type(tokens, i, out);
    }
}

fn cast_type(tokens: &[&Token], i: usize, out: &mut Vec<Hit>) {
    let ty = tokens
        .iter()
        .skip(i)
        .position(|t| t.is("AS"))
        .and_then(|p| tokens.get(i + p + 1));
    if let Some(ty) = ty.filter(|ty| !word_in(ty, PORTABLE_TYPES)) {
        out.push((
            ty.line,
            "P005",
            format!("type `{}` is not TEXT, INTEGER or BLOB", ty.text),
        ));
    }
}

fn statement_shape(tokens: &[&Token], origin: Origin, out: &mut Vec<Hit>) {
    let first = tokens.first().map(|t| t.line).unwrap_or_default();
    let word = |k: usize, w: &str| tokens.get(k).is_some_and(|t| t.is(w));
    let temp = usize::from(word(1, "TEMP") || word(1, "TEMPORARY"));
    if word(0, "CREATE")
        && (word(1 + temp, "TRIGGER")
            || word(1 + temp, "VIEW")
            || (word(1, "VIRTUAL") && word(2, "TABLE")))
    {
        out.push((
            first,
            "P004",
            "triggers, views and virtual tables belong in an arc:dialect block".to_owned(),
        ));
    }
    let maintenance = origin == Origin::StoreMaintenance
        && tokens
            .first()
            .is_some_and(|t| word_in(t, MAINTENANCE_STATEMENTS));
    if !maintenance
        && tokens
            .first()
            .is_some_and(|t| word_in(t, CONNECTION_STATEMENTS))
    {
        out.push((
            first,
            "P010",
            "connection and file statements never appear in SQL (pragmas are runtime-only)"
                .to_owned(),
        ));
    }
    if origin != Origin::StoreMaintenance && tokens.iter().any(|t| catalogue(t)) {
        out.push((
            first,
            "P010",
            "the SQLite catalogue (sqlite_schema, pragma_* functions) is backend-specific"
                .to_owned(),
        ));
    }
    if word(0, "CREATE") && word(1 + temp, "TABLE") {
        ddl::create_table(tokens, 2 + temp, out);
    } else if word(0, "CREATE") && (word(1, "INDEX") || (word(1, "UNIQUE") && word(2, "INDEX"))) {
        let at = if word(1, "UNIQUE") { 3 } else { 2 };
        if let Some(name) = ddl::name_after_if_not_exists(tokens, at) {
            ddl::check_name(name, true, out);
        }
    } else if word(0, "ALTER") && word(1, "TABLE") {
        ddl::alter_table(tokens, out);
    }
}

fn catalogue(t: &Token) -> bool {
    let upper = t.text.to_ascii_uppercase();
    t.kind == Kind::Word
        && (CATALOGUE_TABLES.contains(&upper.as_str())
            || upper.starts_with(CATALOGUE_FUNCTION_PREFIX))
}
