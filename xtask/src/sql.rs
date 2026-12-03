//! `check-sql-portable` (ARC-016) and the core half of ARC-015 over the core migrations and
//! the store's `query!` SQL.

use std::path::Path;

use crate::fsutil;
use crate::reach::{literal_argument, normalize};
use crate::report::{Finding, Result};
use crate::rules::sql::SCHEMA_SETS;
use crate::rules::sql::{
    MIGRATIONS_DIR, PLUGIN_TABLE_PREFIX, STORE_CRATE, STORE_MAINTENANCE, STORE_PLUGIN, STORE_SRC,
    in_module,
};
use crate::rust_lex::{self, Lexed, Squeezed};
use crate::source_rules::words;
use crate::use_tree;
use portable::Origin;

pub mod additive;
pub mod ddl;
pub mod dialect;
pub mod lex;
pub mod portable;
pub mod rust_sql;

/// Portable-subset and plugin-table findings for one SQL text from `origin` at `rel`,
/// starting at `first_line`.
pub fn lint_text(rel: &str, sql: &str, first_line: usize, origin: Origin) -> Vec<Finding> {
    let lexed = lex::lex(sql, first_line);
    let mut out: Vec<Finding> = portable::lint(&lexed, origin)
        .into_iter()
        .map(|(line, code, message)| {
            Finding::new("ARC-016", message)
                .with_code(code)
                .at(format!("{rel}:{line}"))
        })
        .collect();
    out.extend(ext_references(rel, &lexed));
    out
}

/// `arc_015_core_never_references_ext`: core SQL never names an `ext_` table.
fn ext_references(rel: &str, sql: &lex::Sql) -> Vec<Finding> {
    sql.statements
        .iter()
        .flat_map(|s| &s.tokens)
        .filter(|t| {
            matches!(t.kind, lex::Kind::Word | lex::Kind::Quoted)
                && t.text
                    .trim_matches(['"', '`'])
                    .to_ascii_lowercase()
                    .starts_with(PLUGIN_TABLE_PREFIX)
        })
        .map(|t| {
            Finding::new(
                "ARC-015",
                format!(
                    "names plugin table `{}`; core SQL never references ext_*",
                    t.text
                ),
            )
            .at(format!("{rel}:{}", t.line))
        })
        .collect()
}

/// Lints every core migration and the SQL of every `query!`/`query_file!` invocation in
/// `fort-store` (the plugin module excepted, ARC-015).
pub fn check_sql_portable(root: &Path) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    for path in fsutil::files(root, MIGRATIONS_DIR, &["sql"])? {
        let rel = fsutil::rel(root, &path);
        out.extend(lint_text(&rel, &fsutil::read(&path)?, 1, Origin::Migration));
    }
    for path in fsutil::files(root, STORE_SRC, &["rs"])? {
        let rel = fsutil::rel(root, &path);
        if in_module(&rel, STORE_PLUGIN) {
            continue;
        }
        let maintenance = STORE_MAINTENANCE.iter().any(|m| in_module(&rel, m));
        let origin = if maintenance {
            Origin::StoreMaintenance
        } else {
            Origin::Store
        };
        let lexed = rust_lex::lex(&fsutil::read(&path)?);
        out.extend(store_macros(&rel, &lexed));
        let mut literals = rust_sql::query_strings(&lexed);
        if maintenance {
            literals.extend(rust_sql::plain_query_strings(&lexed));
        }
        for lit in literals {
            out.extend(lint_text(&rel, &rust_sql::sql_text(lit), lit.line, origin));
        }
        for lit in rust_sql::query_file_paths(&lexed) {
            let file = format!("{STORE_CRATE}/{}", lit.value);
            match fsutil::read(&root.join(&file)) {
                Ok(sql) => out.extend(lint_text(&file, &sql, 1, origin)),
                Err(_) => out.push(
                    Finding::new(
                        "ARC-016",
                        format!("query_file! names `{}`, which cannot be read", lit.value),
                    )
                    .at(format!("{rel}:{}", lit.line)),
                ),
            }
        }
    }
    Ok(out)
}

/// The store's `query!`-family and `migrate!` invocations stay visible to the lints: every
/// `query!` takes its SQL as a literal (a wrapper macro would hide it), no query macro is
/// imported under another name or called through `sqlx_macros` (ARC-016), and `migrate!`
/// names one of the checked migration sets (ARC-011).
fn store_macros(rel: &str, lexed: &Lexed) -> Vec<Finding> {
    let mut out = Vec::new();
    let at = |offset: usize| format!("{rel}:{}", lexed.line_of(offset));
    let macros = [rust_sql::QUERY_MACROS, rust_sql::QUERY_FILE_MACROS].concat();
    for offset in rust_sql::macro_calls(&lexed.code, &macros) {
        if !first_argument_is_literal(lexed, offset) {
            out.push(
                Finding::new("ARC-016", "a query macro takes its SQL (or SQL file) as a string literal, so the portable lint reads it")
                    .at(at(offset)),
            );
        }
    }
    let code = Squeezed::new(&lexed.code);
    for item in use_tree::items(&code.text) {
        let last = item.path.rsplit("::").next().unwrap_or("");
        // Whatever the prefix (`use s::query as q` after `use sqlx as s`), and `sqlx` itself.
        let renamed = item.rename.is_some() || item.glob;
        if renamed && (macros.contains(&last) || item.path == "sqlx") {
            out.push(
                Finding::new("ARC-016", format!("imports `{}` under another name; call the query macros as `sqlx::query!` so the portable lint reads them", item.path))
                    .at(at(code.offset(item.offset))),
            );
        }
    }
    for offset in words(&code.text, "sqlx_macros") {
        out.push(
            Finding::new(
                "ARC-016",
                "calls `sqlx_macros` directly; use the `sqlx::query!` family",
            )
            .at(at(code.offset(offset))),
        );
    }
    for offset in rust_sql::macro_calls(&lexed.code, &["migrate"]) {
        let set = literal_argument(lexed, offset).and_then(|l| normalize(&l.value));
        if !set.is_some_and(|s| {
            SCHEMA_SETS
                .iter()
                .any(|m| s == format!("migrations/{}", m.dir))
        }) {
            out.push(
                Finding::new("ARC-011", "`migrate!` must name `migrations/state` or `migrations/ledger`, the sets the migration checks read")
                    .at(at(offset)),
            );
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Whether the invocation's SQL argument is a string literal: the first argument, or for a
/// `*_as!` macro the one after the record type.
pub(crate) fn first_argument_is_literal(lexed: &Lexed, name_offset: usize) -> bool {
    let code = &lexed.code;
    let name = code
        .get(name_offset..)
        .unwrap_or("")
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("");
    let Some(open) = code
        .get(name_offset..)
        .and_then(|r| r.find(['(', '[', '{']))
        .map(|o| name_offset + o + 1)
    else {
        return false;
    };
    let Some(lit) = lexed.strings.iter().find(|s| s.start >= open) else {
        return false;
    };
    let before = code.get(open..lit.start).unwrap_or("").trim();
    if !name.contains("_as") {
        return before.is_empty();
    }
    before.strip_suffix(',').is_some_and(|ty| {
        !ty.trim().is_empty()
            && ty.chars().all(|c| {
                c.is_alphanumeric() || matches!(c, '_' | ':' | '<' | '>' | ' ' | '\'' | '&')
            })
    })
}
