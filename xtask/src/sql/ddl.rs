//! DDL shape rules of the portable lint: column types (P005), names (P006), rowid aliases
//! and `WITHOUT ROWID` (P001), and `STRICT` tables (P013).

use super::lex::{Kind, Token};
use super::portable::{Hit, word_in};
use crate::rules::sql::{
    FORBIDDEN_NAME_PREFIXES, PORTABLE_TYPES, RESERVED_WORDS, WITHOUT_ROWID_TABLES,
};

const COLUMN_CONSTRAINTS: &[&str] = &[
    "CONSTRAINT",
    "PRIMARY",
    "NOT",
    "NULL",
    "UNIQUE",
    "CHECK",
    "DEFAULT",
    "COLLATE",
    "REFERENCES",
    "GENERATED",
    "AS",
];
const TABLE_CONSTRAINTS: &[&str] = &["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"];

pub(super) fn name_after_if_not_exists<'a>(tokens: &[&'a Token], at: usize) -> Option<&'a Token> {
    let skip = if tokens.get(at).is_some_and(|t| t.is("IF")) {
        3
    } else {
        0
    };
    tokens.get(at + skip).copied()
}

pub(super) fn create_table(tokens: &[&Token], at: usize, out: &mut Vec<Hit>) {
    let Some(name) = name_after_if_not_exists(tokens, at) else {
        return;
    };
    check_name(name, true, out);
    let Some(open) = tokens.iter().position(|t| t.is_punct('(')) else {
        return;
    };
    let mut depth = 0usize;
    let mut def: Vec<&Token> = Vec::new();
    let mut close = tokens.len();
    for (k, token) in tokens.iter().enumerate().skip(open + 1) {
        match (
            token.is_punct('('),
            token.is_punct(')'),
            token.is_punct(','),
        ) {
            (true, _, _) => depth += 1,
            (_, true, _) if depth == 0 => {
                close = k;
                break;
            }
            (_, true, _) => depth -= 1,
            (_, _, true) if depth == 0 => {
                column_def(&def, out);
                def.clear();
                continue;
            }
            _ => {}
        }
        def.push(token);
    }
    column_def(&def, out);
    table_options(name, tokens.get(close + 1..).unwrap_or_default(), out);
}

/// `STRICT` (P013) and `WITHOUT ROWID` only where design/15 allows it (P001).
fn table_options(name: &Token, options: &[&Token], out: &mut Vec<Hit>) {
    if !options.iter().any(|t| t.is("STRICT")) {
        out.push((
            name.line,
            "P013",
            format!("table `{}` is not STRICT", name.text),
        ));
    }
    let without_rowid = options
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.is("WITHOUT") && b.is("ROWID")));
    if without_rowid && !WITHOUT_ROWID_TABLES.iter().any(|t| name.is(t)) {
        out.push((
            name.line,
            "P001",
            format!(
                "WITHOUT ROWID is reserved for {}",
                WITHOUT_ROWID_TABLES.join(", ")
            ),
        ));
    }
}

fn column_def(def: &[&Token], out: &mut Vec<Hit>) {
    let Some(name) = def.first() else { return };
    if word_in(name, TABLE_CONSTRAINTS) {
        return;
    }
    check_name(name, false, out);
    match def.get(1) {
        Some(ty) if ty.kind == Kind::Word && !word_in(ty, COLUMN_CONSTRAINTS) => {
            let primary = def
                .windows(2)
                .any(|w| matches!(w, [a, b] if a.is("PRIMARY") && b.is("KEY")));
            if ty.is("INTEGER") && primary {
                out.push((
                    ty.line,
                    "P001",
                    format!(
                        "column `{}` is an INTEGER PRIMARY KEY (a rowid alias; use a ULID TEXT id)",
                        name.text
                    ),
                ));
            }
            if !word_in(ty, PORTABLE_TYPES) {
                out.push((
                    ty.line,
                    "P005",
                    format!(
                        "column `{}` has type `{}` (use TEXT, INTEGER or BLOB)",
                        name.text, ty.text
                    ),
                ));
            }
        }
        _ => out.push((
            name.line,
            "P005",
            format!("column `{}` has no type", name.text),
        )),
    }
}

pub(super) fn alter_table(tokens: &[&Token], out: &mut Vec<Hit>) {
    let action = tokens.get(3);
    if action.is_some_and(|a| a.is("ADD")) {
        let at = if tokens.get(4).is_some_and(|t| t.is("COLUMN")) {
            5
        } else {
            4
        };
        column_def(tokens.get(at..).unwrap_or_default(), out);
    } else if action.is_some_and(|a| a.is("RENAME"))
        && let Some(to) = tokens
            .iter()
            .position(|t| t.is("TO"))
            .and_then(|p| tokens.get(p + 1))
    {
        check_name(to, tokens.get(4).is_some_and(|t| t.is("TO")), out);
    }
}

/// P006 for a table/index (`object`) or column name.
pub(super) fn check_name(name: &Token, object: bool, out: &mut Vec<Hit>) {
    if name.kind != Kind::Word {
        return;
    }
    let lower = name.text.to_ascii_lowercase();
    let snake = name
        .text
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase())
        && name
            .text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    let problem = if RESERVED_WORDS.contains(&lower.as_str()) {
        Some("is a reserved word in SQLite or Postgres")
    } else if object && FORBIDDEN_NAME_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        Some("starts with a reserved prefix (ext_, sqlite_, _)")
    } else if !snake {
        Some("is not lowercase snake_case")
    } else {
        None
    };
    if let Some(problem) = problem {
        out.push((
            name.line,
            "P006",
            format!("identifier `{}` {problem} (design/15 S7)", name.text),
        ));
    }
}
