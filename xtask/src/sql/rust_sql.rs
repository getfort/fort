//! SQL inside Rust sources: the `query!` family's SQL (linted like migrations) and
//! SQL-looking literals where none may be (ARC-009, ARC-010).

use crate::rules::source::SQL_STRING_PATTERNS;
use crate::rust_lex::{Lexed, StrLit};
use crate::source_rules::words;

/// The compile-time checked macros whose first string literal is SQL.
pub const QUERY_MACROS: &[&str] = &[
    "query",
    "query_as",
    "query_scalar",
    "query_unchecked",
    "query_as_unchecked",
    "query_scalar_unchecked",
];
/// The macros whose first string literal is a path (relative to the crate) to a SQL file.
pub const QUERY_FILE_MACROS: &[&str] = &[
    "query_file",
    "query_file_as",
    "query_file_scalar",
    "query_file_unchecked",
    "query_file_as_unchecked",
    "query_file_scalar_unchecked",
];
/// Macros that build strings at run time.
const FORMAT_MACROS: &[&str] = &["format", "format_args", "concat", "write", "writeln"];

/// Whether a string literal looks like SQL. Keywords match in upper case only, unless
/// `any_case` (outside the store, where no SQL may be at all, so `delete from entries`
/// counts too).
pub fn is_sql_like(value: &str, any_case: bool) -> bool {
    let words: Vec<String> = value
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .map(|w| {
            if any_case {
                w.to_ascii_uppercase()
            } else {
                w.to_owned()
            }
        })
        .collect();
    if let Some(select) = words.iter().position(|w| w == "SELECT")
        && words.iter().skip(select).any(|w| w == "FROM")
    {
        return true;
    }
    SQL_STRING_PATTERNS.iter().any(|pattern| {
        words.windows(pattern.len()).any(|window| {
            window
                .iter()
                .zip(pattern.iter())
                .all(|(w, p)| *p == "*" || w == p)
        })
    })
}

/// Offsets of the names of `name!(…)` invocations in code (any bracket).
pub fn macro_calls<'a>(code: &'a str, names: &'a [&str]) -> impl Iterator<Item = usize> + 'a {
    names.iter().flat_map(move |name| {
        words(code, name).into_iter().filter_map(move |offset| {
            let rest = code.get(offset + name.len()..)?;
            let after_bang = rest.trim_start().strip_prefix('!')?.trim_start();
            after_bang.starts_with(['(', '[', '{']).then_some(offset)
        })
    })
}

fn first_string_after(lexed: &Lexed, offset: usize) -> Option<&StrLit> {
    lexed.strings.iter().find(|s| s.start > offset)
}

/// The SQL literal of every `query!`-family invocation.
pub fn query_strings(lexed: &Lexed) -> Vec<&StrLit> {
    let mut out: Vec<&StrLit> = macro_calls(&lexed.code, QUERY_MACROS)
        .filter_map(|o| first_string_after(lexed, o))
        .collect();
    out.sort_by_key(|s| s.start);
    out.dedup_by_key(|s| s.start);
    out
}

/// The plain (non-macro) sqlx calls the store's maintenance modules may make.
const PLAIN_QUERY_CALLS: &[&str] = &[
    "query",
    "query_as",
    "query_scalar",
    "raw_sql",
    "execute",
    "fetch_one",
    "fetch_optional",
    "fetch_all",
];

/// The literal that is the first argument of every plain `query("…")`-style call
/// (maintenance modules). A call whose first argument is not a literal is skipped.
pub fn plain_query_strings(lexed: &Lexed) -> Vec<&StrLit> {
    let code = &lexed.code;
    let mut out: Vec<&StrLit> = PLAIN_QUERY_CALLS
        .iter()
        .flat_map(|name| words(code, name).into_iter().map(move |o| o + name.len()))
        .filter_map(|after| {
            let rest = code.get(after..)?;
            let open = after + rest.find(|c: char| !c.is_whitespace())?;
            (code.get(open..)?.starts_with('(')).then_some(())?;
            // `code` blanks string literals; find the argument in the view that keeps them.
            let text = &lexed.code_and_strings;
            let arg = open + 1 + text.get(open + 1..)?.find(|c: char| !c.is_whitespace())?;
            lexed.strings.iter().find(|s| s.start == arg)
        })
        .collect();
    out.sort_by_key(|s| s.start);
    out.dedup_by_key(|s| s.start);
    out
}

/// The path literal of every `query_file!`-family invocation.
pub fn query_file_paths(lexed: &Lexed) -> Vec<&StrLit> {
    macro_calls(&lexed.code, QUERY_FILE_MACROS)
        .filter_map(|o| first_string_after(lexed, o))
        .collect()
}

/// The SQL a literal denotes: escapes of a non-raw literal resolved to the characters SQL
/// sees (an escaped newline becomes a space, so line numbers stay those of the source; a
/// `\` line continuation keeps its newline and drops the indentation).
pub fn sql_text(lit: &StrLit) -> String {
    if lit.raw {
        return lit.value.clone();
    }
    let mut out = String::with_capacity(lit.value.len());
    let mut chars = lit.value.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n' | 't' | 'r') => out.push(' '),
            Some('\n') => {
                out.push('\n');
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
            }
            Some(other) => out.push(other),
            None => {}
        }
    }
    out
}

/// Lines where a formatting macro's literal looks like SQL.
pub fn formatted_sql(lexed: &Lexed) -> Vec<usize> {
    macro_calls(&lexed.code, FORMAT_MACROS)
        .filter_map(|o| first_string_after(lexed, o))
        .filter(|s| is_sql_like(&s.decoded(), false))
        .map(|s| s.line)
        .collect()
}
