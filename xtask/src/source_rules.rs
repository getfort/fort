//! Forbidden symbols in product sources (`rules::source::SOURCE_RULES`) and SQL strings
//! outside the store (`check_no_sql_strings`, ARC-009/ARC-010).

use std::path::Path;

use crate::fsutil;
use crate::modtree;
use crate::reach;
use crate::report::{Finding, Result};
use crate::rules::source::{Matcher, PRODUCT_DIRS, SOURCE_RULES, SourceRule};
use crate::rules::sql::{STORE_PLUGIN, STORE_SRC, in_module};
use crate::rust_lex::{self, Lexed, Squeezed, StrLit};
use crate::sql::rust_sql;
use crate::use_tree;

/// Runs every source rule and the SQL-string rule on the product code under `root`.
pub fn check(root: &Path) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    let test_only = modtree::test_only_files(root)?;
    for rule in SOURCE_RULES {
        for dir in rule.scope {
            for path in fsutil::files(root, dir, rule.extensions)? {
                let rel = fsutil::rel(root, &path);
                if rule
                    .allowed
                    .iter()
                    .any(|p| p.matches_with(&rel, &test_only))
                {
                    continue;
                }
                let text = fsutil::read(&path)?;
                out.extend(apply(rule, &rel, &text));
            }
        }
    }
    out.extend(sql_strings(root)?);
    out.sort();
    out.dedup();
    Ok(out)
}

/// Applies one rule to one file.
pub fn apply(rule: &SourceRule, rel: &str, text: &str) -> Vec<Finding> {
    let lexed = if Path::new(rel)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
    {
        lex_toml(text)
    } else {
        rust_lex::lex(text)
    };
    matches(rule.matcher, &lexed)
        .into_iter()
        .map(|(offset, found)| {
            let message = rule
                .message
                .replace("{crate}", fsutil::crate_of(rel))
                .replace("{found}", &found);
            Finding::new(rule.contract, message).at(format!("{rel}:{}", lexed.line_of(offset)))
        })
        .collect()
}

/// A TOML file as a lexed source with `#` comment lines dropped. Text rules read code and
/// strings, so TOML strings are matched too; the whole file is one Rust string literal, so
/// a TOML literal string such as `'//'` cannot read as a Rust comment and hide the rest.
fn lex_toml(text: &str) -> Lexed {
    let kept: Vec<&str> = text
        .lines()
        .map(|l| {
            if l.trim_start().starts_with('#') {
                ""
            } else {
                l
            }
        })
        .collect();
    let text = kept.join("\n");
    let longest = text.split(|c| c != '#').map(str::len).max().unwrap_or(0);
    let hashes = "#".repeat(longest + 1);
    rust_lex::lex(&format!("r{hashes}\"{text}\"{hashes}"))
}

/// Matches in squeezed text (`clippy :: x` reads `clippy::x`), at offsets of the original.
fn matches(matcher: Matcher, lexed: &Lexed) -> Vec<(usize, String)> {
    let code = Squeezed::new(&lexed.code);
    let found = match matcher {
        Matcher::MethodCalls(names) => method_calls(&code.text, names),
        Matcher::Path(paths) => module_paths(&code.text, paths),
        Matcher::Text(texts) => {
            let text = Squeezed::new(&lexed.code_and_strings);
            let mut found: Vec<(usize, String)> = Vec::new();
            for t in texts {
                let t = Squeezed::new(t).text;
                found.extend(
                    text.text
                        .match_indices(t.as_str())
                        .map(|(o, _)| (text.offset(o), t.clone())),
                );
            }
            found.extend(joined_literals(lexed, texts));
            return found;
        }
        Matcher::ReExport(crates) => re_exports(&code.text, crates),
        Matcher::PubItem => pub_items(&code.text),
        Matcher::AllowLint(lints) => allow_lints(&code.text, lints),
    };
    found
        .into_iter()
        .map(|(o, f)| (code.offset(o), f))
        .collect()
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// A Text pattern escaped or spread over several string literals (`"/fort\x2ev1."`,
/// `concat!("/fort", ".v1.")`): the decoded literals of the file, joined in order, contain
/// the pattern. A long pattern also matches on its letters and digits alone
/// (`["third_party", "openshell"].join("/")`); a short one would match ordinary names.
fn joined_literals(lexed: &Lexed, texts: &[&str]) -> Vec<(usize, String)> {
    let mut joined = String::new();
    let mut letters = String::new();
    let (mut starts, mut letter_starts) = (Vec::new(), Vec::new());
    for lit in &lexed.strings {
        for c in lit.decoded().chars() {
            joined.push(c);
            starts.extend(std::iter::repeat_n(lit.start, c.len_utf8()));
            if c.is_alphanumeric() {
                letters.push(c);
                letter_starts.extend(std::iter::repeat_n(lit.start, c.len_utf8()));
            }
        }
    }
    let mut out = Vec::new();
    for t in texts {
        let alnum: String = t.chars().filter(|c| c.is_alphanumeric()).collect();
        let mut views = vec![(joined.as_str(), (*t).to_owned(), &starts)];
        if alnum.len() >= LETTERS_ONLY_MIN {
            views.push((letters.as_str(), alnum, &letter_starts));
        }
        for (hay, needle, at) in views {
            for (o, _) in hay.match_indices(needle.as_str()) {
                out.extend(at.get(o).map(|&s| (s, (*t).to_owned())));
            }
        }
    }
    out
}

/// The shortest pattern (in letters and digits) matched on letters and digits alone.
const LETTERS_ONLY_MIN: usize = 12;

/// `Path` matches in squeezed code: each path at identifier boundaries; each import whose
/// flattened path is, or is under, one of `paths` (`use std::{fs}`); and each import or
/// macro fragment of a strict prefix of one (`use std::{os}`, `use std as s`,
/// `use std::os::*`, `std::$m`), which would reach it under another name.
fn module_paths(code: &str, paths: &[&str]) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    for p in paths {
        let p = Squeezed::new(p).text;
        out.extend(words(code, &p).into_iter().map(|o| (o, p.clone())));
    }
    let modules: Vec<&str> = paths.iter().filter(|p| !p.contains(' ')).copied().collect();
    for item in use_tree::items(code) {
        let under = |p: &&&str| item.path == ***p || item.path.starts_with(&format!("{p}::"));
        let prefix_of = |p: &&str| p.starts_with(&format!("{}::", item.path));
        if let Some(p) = modules.iter().find(under) {
            out.push((item.offset, (*p).to_owned()));
        } else if modules.iter().any(prefix_of) {
            let how = match (&item.rename, item.glob) {
                (Some(r), _) => format!(" as {r}"),
                (None, true) => "::*".to_owned(),
                (None, false) => String::new(),
            };
            out.push((item.offset, format!("{}{how}", item.path)));
        }
    }
    // A strict prefix not followed by a plain segment (`std::$m`, or `m!(std)` for a macro
    // that writes `$s::fs`) could reach the path through a macro fragment.
    for p in &modules {
        let segments: Vec<&str> = p.split("::").collect();
        for n in 1..segments.len() {
            let prefix = segments.get(..n).unwrap_or(&[]).join("::");
            for o in words(code, &prefix) {
                let rest = code.get(o + prefix.len()..).unwrap_or("");
                let plain = rest
                    .strip_prefix("::")
                    .is_some_and(|r| r.starts_with(|c: char| is_ident(c) || c == '{' || c == '*'));
                if !plain {
                    out.push((o, format!("{prefix} (a bare path a macro could extend)")));
                }
            }
        }
    }
    out
}

/// Offsets of `needle` in `hay` with identifier boundaries on both sides.
pub fn words(hay: &str, needle: &str) -> Vec<usize> {
    hay.match_indices(needle)
        .filter(|&(o, _)| {
            let before = hay.get(..o).and_then(|s| s.chars().next_back());
            let after = hay.get(o + needle.len()..).and_then(|s| s.chars().next());
            !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
        })
        .map(|(o, _)| o)
        .collect()
}

/// Identifiers in code with their offsets.
fn identifiers(code: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in code
        .char_indices()
        .chain(std::iter::once((code.len(), ' ')))
    {
        match (start, is_ident(c)) {
            (None, true) => start = Some(i),
            (Some(s), false) => {
                if let Some(word) = code
                    .get(s..i)
                    .filter(|w| !w.starts_with(|c: char| c.is_ascii_digit()))
                {
                    out.push((s, word));
                }
                start = None;
            }
            _ => {}
        }
    }
    out
}

/// Lower-case snake-case segments of an identifier (`ReleaseAll` → `release`, `all`).
pub fn segments(ident: &str) -> Vec<String> {
    let mut snake = String::new();
    let mut prev_lower = false;
    for c in ident.chars() {
        if c.is_uppercase() && prev_lower {
            snake.push('_');
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        snake.extend(c.to_lowercase());
    }
    snake
        .split('_')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn method_calls(code: &str, names: &[&str]) -> Vec<(usize, String)> {
    let macros = macro_bodies(code);
    identifiers(code)
        .into_iter()
        .filter(|&(offset, ident)| {
            if !names.contains(&segments(ident).join("_").as_str()) {
                return false;
            }
            let before = code.get(..offset).unwrap_or("");
            let rest = code.get(offset + ident.len()..).unwrap_or("");
            let on_value = before.ends_with('.') || before.ends_with("::");
            if !ident.starts_with(|c: char| c.is_lowercase() || c == '_') {
                return on_value && (rest.starts_with('(') || rest.starts_with("::<"));
            }
            let definition = words(before, "fn")
                .last()
                .is_some_and(|&f| f + 3 == before.len());
            let in_macro = macros.iter().any(|r| r.contains(&offset));
            let field = rest.starts_with(':') && !rest.starts_with("::") && !in_macro;
            !definition && !field
        })
        .map(|(o, ident)| (o, ident.to_owned()))
        .collect()
}

/// The byte ranges of the arguments of every `name!(…)` invocation in squeezed code.
fn macro_bodies(code: &str) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    for (bang, _) in code.match_indices('!') {
        let named = code
            .get(..bang)
            .and_then(|b| b.chars().next_back())
            .is_some_and(is_ident);
        let open = bang + 1;
        if !named
            || !code
                .get(open..)
                .is_some_and(|r| r.starts_with(['(', '[', '{']))
        {
            continue;
        }
        let mut depth = 0usize;
        for (i, c) in code.get(open..).unwrap_or("").char_indices() {
            if matches!(c, '(' | '[' | '{') {
                depth += 1;
            } else if matches!(c, ')' | ']' | '}') {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    out.push(open..open + i);
                    break;
                }
            }
        }
    }
    out
}

fn re_exports(code: &str, crates: &[&str]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for item in use_tree::items(code) {
        let root = item.path.split("::").next().unwrap_or("");
        if !crates.contains(&root) {
            continue;
        }
        if item.public {
            out.push((item.offset, format!("pub use {}", item.path)));
        } else if let Some(name) = item.rename.as_ref().filter(|_| item.path == root) {
            out.push((item.offset, format!("use {root} as {name}")));
        }
    }
    out
}

fn pub_items(code: &str) -> Vec<(usize, String)> {
    words(code, "pub")
        .into_iter()
        .filter(|&o| {
            let rest = code.get(o + 3..).unwrap_or("").trim_start();
            !rest.starts_with('(')
                && !rest.starts_with("fn main(")
                && !rest.starts_with("async fn main(")
        })
        .map(|o| (o, "pub".to_owned()))
        .collect()
}

fn allow_lints(code: &str, lints: &[&str]) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut attrs = Vec::new();
    for (open, _) in code.match_indices("#[").chain(code.match_indices("#![")) {
        let attr = attribute(code, open);
        attrs.push(open..open + attr.len());
        let allows = !words(attr, "allow").is_empty() || !words(attr, "expect").is_empty();
        if allows && attr.contains('$') {
            out.push((open, "allow($…)".to_owned()));
        }
        for lint in lints
            .iter()
            .filter(|l| allows && !words(attr, l).is_empty())
        {
            out.push((open, format!("allow({lint})")));
        }
    }
    for lint in lints.iter().filter(|l| l.starts_with("clippy::")) {
        for o in words(code, lint) {
            if !attrs.iter().any(|r| r.contains(&o)) {
                out.push((o, format!("allow({lint})")));
            }
        }
    }
    out
}

/// The attribute text from `#` at `open` to its closing `]`.
pub fn attribute(code: &str, open: usize) -> &str {
    let mut depth = 0usize;
    for (i, c) in code.get(open..).unwrap_or("").char_indices() {
        match c {
            '[' => depth += 1,
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return code.get(open..=open + i).unwrap_or("");
                }
            }
            _ => {}
        }
    }
    code.get(open..).unwrap_or("")
}

/// `check_no_sql_strings`: no SQL literal outside `fort-store` (ARC-009), and no SQL built
/// with `format!` inside it (ARC-010). Also checks what each file can include (ARC-008).
pub fn sql_strings(root: &Path) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    for dir in PRODUCT_DIRS {
        for path in fsutil::files(root, dir, &["rs"])? {
            let rel = fsutil::rel(root, &path);
            let lexed = rust_lex::lex(&fsutil::read(&path)?);
            out.extend(reach::check_file(&rel, &lexed));
            if !rel.starts_with("crates/fort-store/") {
                let mut lines: Vec<usize> = lexed
                    .strings
                    .iter()
                    .filter(|s| rust_sql::is_sql_like(&s.decoded(), true))
                    .map(|s| s.line)
                    .collect();
                lines.extend(concatenated_sql(&lexed));
                for line in lines {
                    out.push(
                        Finding::new(
                            "ARC-009",
                            format!(
                                "crate {} contains SQL; only fort-store may",
                                fsutil::crate_of(&rel)
                            ),
                        )
                        .at(format!("{rel}:{line}")),
                    );
                }
            } else if rel.starts_with(STORE_SRC) && !in_module(&rel, STORE_PLUGIN) {
                for line in rust_sql::formatted_sql(&lexed) {
                    out.push(
                        Finding::new(
                            "ARC-010",
                            "SQL built with a formatting macro; use sqlx::query! / query_as!",
                        )
                        .at(format!("{rel}:{line}")),
                    );
                }
            }
        }
    }
    Ok(out)
}

/// Lines of `concat!(…)` invocations whose literals, joined, look like SQL
/// (`concat!("DELETE ", "FROM t")`).
fn concatenated_sql(lexed: &Lexed) -> Vec<usize> {
    let code = Squeezed::new(&lexed.code);
    let mut out = Vec::new();
    for body in macro_bodies(&code.text) {
        let name = code.text.get(..body.start.saturating_sub(1)).unwrap_or("");
        if !name.ends_with("concat") || name.ends_with("_concat") {
            continue;
        }
        let (from, to) = (code.offset(body.start), code.offset(body.end));
        let joined: String = lexed
            .strings
            .iter()
            .filter(|s| s.start > from && s.start < to)
            .map(StrLit::decoded)
            .collect();
        if rust_sql::is_sql_like(&joined, true) {
            out.push(lexed.line_of(from));
        }
    }
    out
}
