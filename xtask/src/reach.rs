//! What a module tree can reach (ARC-008 and every source rule): `#[path]` and `include!`
//! name `.rs` files at or below the including file, where the walkers scan them, and
//! `include_str!`/`include_bytes!` read only the data files listed in
//! [`INCLUDE_DATA`].

use crate::report::Finding;
use crate::rules::source::{CODE_INCLUDES, DATA_INCLUDES, INCLUDE_DATA};
use crate::rust_lex::{Lexed, Squeezed, StrLit};
use crate::source_rules::{attribute, words};
use crate::sql::rust_sql::macro_calls;
use crate::use_tree;

/// Findings for the product source file at `rel` (repository-relative).
pub fn check_file(rel: &str, lexed: &Lexed) -> Vec<Finding> {
    let mut out = Vec::new();
    let finding = |offset: usize, message: String| {
        Finding::new("ARC-008", message).at(format!("{rel}:{}", lexed.line_of(offset)))
    };
    // Squeezed, so `# [path = …]` reads `#[path=…]`.
    let code = Squeezed::new(&lexed.code);
    for (open, _) in code.text.match_indices("#[") {
        let attr = attribute(&code.text, open);
        for at in words(attr, "path") {
            if !attr.get(at + 4..).is_some_and(|r| r.starts_with('=')) {
                continue;
            }
            let (from, to) = (code.offset(open + at), code.offset(open + attr.len() - 1));
            let lit = lexed
                .strings
                .iter()
                .find(|s| s.start > from && s.start < to);
            match lit.map(|l| l.value.as_str()) {
                Some(path) if below(path) => {}
                found => out.push(finding(
                    from,
                    format!(
                        "`#[path = {:?}]` must name a `.rs` file at or below this file's directory, where the CI rules scan it",
                        found.unwrap_or("…")
                    ),
                )),
            }
        }
    }
    out.extend(
        renamed_includes(lexed)
            .into_iter()
            .map(|(o, m)| finding(o, m)),
    );
    for (names, data) in [(CODE_INCLUDES, false), (DATA_INCLUDES, true)] {
        for offset in macro_calls(&lexed.code, names) {
            let name = names
                .iter()
                .find(|n| lexed.code.get(offset..).is_some_and(|r| r.starts_with(*n)))
                .copied()
                .unwrap_or("include");
            let ok = match literal_argument(lexed, offset) {
                Some(lit) if data => data_allowed(rel, &lit.value),
                Some(lit) => below(&lit.value),
                None => false,
            };
            if !ok {
                let what = if data {
                    "one of the data files listed in xtask/src/rules/source.rs (INCLUDE_DATA)"
                } else {
                    "a `.rs` file at or below this file's directory"
                };
                out.push(finding(
                    offset,
                    format!("`{name}!` must take a string literal naming {what}, where the CI rules scan it"),
                ));
            }
        }
    }
    out
}

/// `use std::include as inc;`: an include macro under another name, which the checks above
/// would not see. Returns (offset, message).
fn renamed_includes(lexed: &Lexed) -> Vec<(usize, String)> {
    let squeezed = Squeezed::new(&lexed.code);
    let mut out = Vec::new();
    for item in use_tree::items(&squeezed.text) {
        let last = item.path.rsplit("::").next().unwrap_or("");
        let include = CODE_INCLUDES.contains(&last) || DATA_INCLUDES.contains(&last);
        if include && (item.rename.is_some() || item.glob) {
            out.push((
                squeezed.offset(item.offset),
                format!(
                    "imports `{}` under another name; call it as `{last}!` so the CI rules see what it includes",
                    item.path
                ),
            ));
        }
    }
    out
}

/// A relative path with no `..`, `.` or empty component, naming a `.rs` file (exactly `.rs`:
/// the walkers do not scan `.RS`).
fn below(path: &str) -> bool {
    !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
        && std::path::Path::new(path)
            .extension()
            .is_some_and(|e| e == "rs")
}

fn data_allowed(rel: &str, path: &str) -> bool {
    let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
    let Some(target) = normalize(&format!("{dir}/{path}")) else {
        return false;
    };
    INCLUDE_DATA
        .iter()
        .any(|(from, to)| rel.starts_with(from) && to.matches(&target))
}

/// `a/b/../c` → `a/c`; `None` if the path is absolute or climbs above the repository root.
pub fn normalize(path: &str) -> Option<String> {
    if path.starts_with('/') || path.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

/// The macro's argument when it is exactly one string literal (a trailing comma allowed).
pub fn literal_argument(lexed: &Lexed, name_offset: usize) -> Option<&StrLit> {
    let code = &lexed.code;
    let bang = name_offset + code.get(name_offset..)?.find('!')?;
    let after = code.get(bang + 1..)?;
    let open = bang + 1 + after.find(|c: char| !c.is_whitespace())?;
    let text = &lexed.code_and_strings;
    let arg = open + 1 + text.get(open + 1..)?.find(|c: char| !c.is_whitespace())?;
    let lit = lexed.strings.iter().find(|s| s.start == arg)?;
    let rest = code.get(arg..)?.trim_start();
    let rest = rest.strip_prefix(',').map_or(rest, str::trim_start);
    rest.starts_with([')', ']', '}']).then_some(lit)
}
