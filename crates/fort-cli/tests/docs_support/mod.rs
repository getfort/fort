//! Shared by the `docs_*` tests: the guide's files and the command lines in its fenced blocks.
//! Conventions are written at the top of `docs/guide/README.md` (M20b).

#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use std::path::{Path, PathBuf};

/// The repository root.
pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every Markdown file under `docs/guide/`, and the root README, as `(path from the root, text)`.
pub fn guide_files() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![root().join("docs/guide")];
    while let Some(dir) = stack.pop() {
        // An unreadable directory fails the test: never a pass on no input.
        let entries = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
        for e in entries {
            let e = e.unwrap_or_else(|e| panic!("cannot read an entry of {}: {e}", dir.display()));
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "md") {
                out.push(rel(&p));
            }
        }
    }
    if root().join("README.md").exists() {
        out.push(rel(&root().join("README.md")));
    }
    out.sort();
    out.into_iter()
        .map(|r| {
            let text = std::fs::read_to_string(root().join(&r)).unwrap();
            (r, text)
        })
        .collect()
}

fn rel(p: &Path) -> String {
    let base = std::fs::canonicalize(root()).unwrap();
    let full = std::fs::canonicalize(p).unwrap();
    full.strip_prefix(base)
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

/// A guide text of `rel_path` (e.g. `docs/guide/trust.md`).
pub fn guide(rel_path: &str) -> String {
    std::fs::read_to_string(root().join(rel_path))
        .unwrap_or_else(|_| panic!("{rel_path} is missing"))
}

/// One `fort …` command line of a `bash` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub file: String,
    pub line: usize,
    /// The arguments after `fort`, placeholders filled.
    pub args: Vec<String>,
}

/// Splits a command line like a shell would for quotes only: no expansion, no escapes but `\"`.
fn words(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut any) = (Vec::new(), String::new(), None, false);
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '\'' | '"') => {
                quote = Some(c);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (_, c) => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// `<anything>` becomes `x`.
fn fill(w: &str) -> String {
    let mut out = String::new();
    let mut depth = false;
    for c in w.chars() {
        match (depth, c) {
            (false, '<') => {
                depth = true;
                out.push('x');
            }
            (true, '>') => depth = false,
            (true, _) => {}
            (false, c) => out.push(c),
        }
    }
    out
}

/// The commands of `md`: lines starting `fort `, `$ fort ` or `sudo fort ` (after optional
/// `NAME=value` words) inside a fence whose info string is `bash`. A trailing `\` continues a
/// line; the line ends at a `|`, `>`, `>>`, `&&`, `||` or `#` word.
pub fn commands(file: &str, md: &str) -> Vec<Cmd> {
    let mut out = Vec::new();
    let mut in_bash = false;
    let mut in_fence = false;
    let mut pending: Option<(usize, String)> = None;
    let flush = |p: &mut Option<(usize, String)>, out: &mut Vec<Cmd>| {
        if let Some((line, text)) = p.take()
            && let Some(args) = fort_args(&text)
        {
            out.push(Cmd {
                file: file.to_owned(),
                line,
                args,
            });
        }
    };
    for (i, raw) in md.lines().enumerate() {
        let t = raw.trim_start();
        if t.starts_with("```") {
            if in_fence {
                flush(&mut pending, &mut out);
                in_fence = false;
                in_bash = false;
            } else {
                in_fence = true;
                let info = t.trim_start_matches('`').trim();
                in_bash = info == "bash" || info.starts_with("bash ");
            }
            continue;
        }
        if !in_bash {
            continue;
        }
        let line = t.trim_start_matches("$ ").trim();
        match pending.as_mut() {
            Some((_, text)) => {
                text.push(' ');
                text.push_str(line.trim_end_matches('\\'));
            }
            None => pending = Some((i + 1, line.trim_end_matches('\\').to_owned())),
        }
        if !line.ends_with('\\') {
            flush(&mut pending, &mut out);
        }
    }
    out
}

/// The words after `fort`, or `None` when the line is not a `fort` command.
fn fort_args(text: &str) -> Option<Vec<String>> {
    let mut w = words(text);
    while w
        .first()
        .is_some_and(|x| x.contains('=') && !x.starts_with('-'))
    {
        w.remove(0);
    }
    if w.first().is_some_and(|x| x == "sudo") {
        w.remove(0);
    }
    // `fort`, or `fort` run by a path such as `<new-checkout>/target/release/fort`.
    if w.first()
        .is_none_or(|x| x.rsplit('/').next() != Some("fort"))
    {
        return None;
    }
    let mut args = Vec::new();
    for x in w.iter().skip(1) {
        if matches!(x.as_str(), "|" | ">" | ">>" | "&&" | "||") || x.starts_with('#') || x == "2>&1"
        {
            break;
        }
        args.push(fill(x));
    }
    Some(args)
}

/// The Markdown links `](target)` of `md`, with their line numbers.
pub fn links(md: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (i, line) in md.lines().enumerate() {
        let mut rest = line;
        while let Some(at) = rest.find("](") {
            let after = &rest[at + 2..];
            if let Some(end) = after.find(')') {
                out.push((i + 1, after[..end].to_owned()));
                rest = &after[end..];
            } else {
                break;
            }
        }
    }
    out
}

/// The text of the fenced blocks of `md` whose info string is exactly `info`, with the line
/// number of the first line inside each.
pub fn fences(md: &str, info: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut cur: Option<(usize, String)> = None;
    let mut active = false;
    for (i, raw) in md.lines().enumerate() {
        let t = raw.trim_start();
        if t.starts_with("```") {
            if let Some(block) = cur.take() {
                if active {
                    out.push(block);
                }
                active = false;
            } else {
                active = t.trim_start_matches('`').trim() == info;
                cur = Some((i + 2, String::new()));
            }
            continue;
        }
        if let Some((_, text)) = cur.as_mut() {
            text.push_str(raw);
            text.push('\n');
        }
    }
    out
}
