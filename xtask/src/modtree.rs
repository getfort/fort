//! The module trees of the product crates, enough to tell test code apart: a file is test
//! code only when a crate root reaches it and every path there passes a `mod` under
//! `#[cfg(test)]` (build-plan M01o). Anything this reader cannot resolve counts as
//! production code, so a mistake can only make a rule stricter.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::fsutil;
use crate::reach::{literal_argument, normalize};
use crate::report::Result;
use crate::rules::source::{CFG_TEST, PRODUCT_DIRS};
use crate::rust_lex::{self, Lexed, Squeezed};
use crate::source_rules::{attribute, words};
use crate::sql::rust_sql::macro_calls;

/// A `mod` (or `include!`) that loads `target`; `test` when it is under `#[cfg(test)]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Decl {
    target: String,
    test: bool,
}

/// The product source files (repository-relative) that only test builds compile.
pub fn test_only_files(root: &Path) -> Result<BTreeSet<String>> {
    let mut crates: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for dir in PRODUCT_DIRS {
        for path in fsutil::files(root, dir, &["rs"])? {
            let rel = fsutil::rel(root, &path);
            let krate: Vec<&str> = rel.splitn(3, '/').take(2).collect();
            crates.entry(krate.join("/")).or_default().push(rel);
        }
    }
    let mut out = BTreeSet::new();
    for (krate, files) in &crates {
        let roots: Vec<&String> = files.iter().filter(|f| is_root(krate, f)).collect();
        let mut decls = BTreeMap::new();
        let mut opaque = false;
        for file in files {
            let lexed = rust_lex::lex(&fsutil::read(&root.join(file))?);
            let mod_rs = is_root(krate, file) || file.ends_with("/mod.rs");
            let (found, generated) = declarations(file, mod_rs, &lexed, files);
            opaque |= generated;
            decls.insert(file.as_str(), found);
        }
        // A macro that declares a module could load any file: nothing is test-only.
        if opaque {
            continue;
        }
        let all = reachable(&roots, &decls, true);
        let production = reachable(&roots, &decls, false);
        out.extend(all.difference(&production).cloned());
    }
    Ok(out)
}

/// Cargo's default crate roots (custom target paths are rejected by the manifest rules).
fn is_root(krate: &str, file: &str) -> bool {
    let Some(rest) = file.strip_prefix(krate).and_then(|r| r.strip_prefix('/')) else {
        return false;
    };
    let bin = rest
        .strip_prefix("src/bin/")
        .is_some_and(|b| !b.contains('/') || b.split('/').count() == 2 && b.ends_with("/main.rs"));
    bin || matches!(rest, "src/lib.rs" | "src/main.rs" | "build.rs")
}

fn reachable(
    roots: &[&String],
    decls: &BTreeMap<&str, Vec<Decl>>,
    tests: bool,
) -> BTreeSet<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = roots.iter().map(|r| (*r).clone()).collect();
    while let Some(file) = stack.pop() {
        if !seen.insert(file.clone()) {
            continue;
        }
        for decl in decls.get(file.as_str()).into_iter().flatten() {
            if tests || !decl.test {
                stack.push(decl.target.clone());
            }
        }
    }
    seen
}

/// The `mod` declarations and `include!`s of `file`, resolved against `files`, and whether
/// a macro declares a module (`mod $name;`, or any `mod` in a `macro_rules!` body).
fn declarations(file: &str, mod_rs: bool, lexed: &Lexed, files: &[String]) -> (Vec<Decl>, bool) {
    let dir = file.rsplit_once('/').map_or("", |(d, _)| d);
    let stem = file.rsplit_once('/').map_or(file, |(_, n)| n);
    let base = if mod_rs {
        dir.to_owned()
    } else {
        format!("{dir}/{}", stem.trim_end_matches(".rs"))
    };
    let view = Squeezed::new(&lexed.code);
    let mut scan = Scan {
        code: &view.text,
        view: &view,
        lexed,
        files,
        dir,
        base,
        out: Vec::new(),
        generated: false,
        macro_bodies: macro_rules_bodies(&view.text),
        frames: Vec::new(),
        attrs: Vec::new(),
        depth: 0,
    };
    let mut i = 0;
    while i < scan.code.len() {
        i = scan.step(i);
    }
    let generated = scan.generated;
    let mut out = scan.out;
    for offset in macro_calls(&lexed.code, &["include"]) {
        if let Some(lit) = literal_argument(lexed, offset) {
            let target = normalize(&format!("{dir}/{}", lit.value));
            out.extend(target.map(|target| Decl {
                target,
                test: false,
            }));
        }
    }
    (out, generated)
}

/// The byte ranges of the bodies of `macro_rules! name { … }` definitions in squeezed code.
fn macro_rules_bodies(code: &str) -> Vec<std::ops::Range<usize>> {
    let mut out = Vec::new();
    for at in words(code, "macro_rules") {
        let Some(open) = code
            .get(at..)
            .and_then(|r| r.find(['{', '(', '[']))
            .map(|o| at + o)
        else {
            continue;
        };
        let mut depth = 0usize;
        for (i, c) in code.get(open..).unwrap_or("").char_indices() {
            match c {
                '{' | '(' | '[' => depth += 1,
                '}' | ')' | ']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        out.push(open..open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// A forward scan of squeezed code for `mod` items, their outer attributes and the inline
/// modules around them.
struct Scan<'a> {
    code: &'a str,
    view: &'a Squeezed,
    lexed: &'a Lexed,
    files: &'a [String],
    dir: &'a str,
    /// The directory `mod name;` resolves in (the file's own for a mod-rs file).
    base: String,
    out: Vec<Decl>,
    /// A `mod $name`, or a `mod` inside a `macro_rules!` body, was seen.
    generated: bool,
    /// The bodies of the file's `macro_rules!` definitions.
    macro_bodies: Vec<std::ops::Range<usize>>,
    /// Inline modules: (name, under `cfg(test)`, brace depth outside it).
    frames: Vec<(String, bool, usize)>,
    /// Outer attributes since the last item: (squeezed offset, text).
    attrs: Vec<(usize, &'a str)>,
    depth: usize,
}

fn ident(s: &str) -> &str {
    s.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("")
}

impl Scan<'_> {
    /// Handles the token at `i`; returns where the next one starts.
    fn step(&mut self, i: usize) -> usize {
        let rest = self.code.get(i..).unwrap_or("");
        let Some(c) = rest.chars().next() else {
            return self.code.len();
        };
        if rest.starts_with("#[") || rest.starts_with("#![") {
            let attr = attribute(self.code, i);
            if rest.starts_with("#[") {
                self.attrs.push((i, attr));
            }
            return i + attr.len().max(1);
        }
        let word = ident(rest);
        if !word.is_empty() {
            let mut next = i + word.len();
            match word {
                "pub" => {
                    if self.code.get(next..).is_some_and(|r| r.starts_with('(')) {
                        next += self
                            .code
                            .get(next..)
                            .and_then(|r| r.find(')'))
                            .map_or(0, |e| e + 1);
                    }
                    return next;
                }
                "mod" => self.module(next),
                _ => {}
            }
            self.attrs.clear();
            return next;
        }
        match c {
            '{' => self.depth += 1,
            '}' => {
                self.depth = self.depth.saturating_sub(1);
                if self.frames.last().is_some_and(|f| f.2 == self.depth) {
                    self.frames.pop();
                }
            }
            _ => {}
        }
        if c != ' ' {
            self.attrs.clear();
        }
        i + c.len_utf8()
    }

    /// A `mod` keyword ending at `at`: a file module is declared, an inline one opened.
    fn module(&mut self, at: usize) {
        let after = self.code.get(at..).unwrap_or("").trim_start_matches(' ');
        let name = ident(after);
        // A macro's `mod` resolves where the macro is invoked, which this reader cannot follow.
        if after.starts_with('$') || self.macro_bodies.iter().any(|r| r.contains(&at)) {
            self.generated = true;
        }
        let next = after.get(name.len()..).and_then(|r| r.chars().next());
        let test = self.attrs.iter().any(|a| a.1 == CFG_TEST) || self.frames.iter().any(|f| f.1);
        if next == Some('{') {
            self.frames.push((name.to_owned(), test, self.depth));
            return;
        }
        if next != Some(';') {
            return;
        }
        let inner: Vec<&str> = self.frames.iter().map(|f| f.0.as_str()).collect();
        let path = self
            .attrs
            .iter()
            .find_map(|&(start, a)| path_attr(start, a, self.view, self.lexed));
        let target = match path {
            Some(p) if inner.is_empty() => normalize(&format!("{}/{p}", self.dir)),
            Some(p) => normalize(&format!("{}/{}/{p}", self.base, inner.join("/"))),
            None => {
                let at = std::iter::once(self.base.as_str())
                    .chain(inner)
                    .collect::<Vec<_>>()
                    .join("/");
                [format!("{at}/{name}.rs"), format!("{at}/{name}/mod.rs")]
                    .into_iter()
                    .find(|t| self.files.contains(t))
            }
        };
        self.out.extend(target.map(|target| Decl { target, test }));
    }
}

/// The literal of a `path = "…"` inside the squeezed attribute `attr`, which starts at
/// squeezed offset `start`.
fn path_attr(start: usize, attr: &str, view: &Squeezed, lexed: &Lexed) -> Option<String> {
    let at = words(attr, "path")
        .into_iter()
        .find(|&o| attr.get(o + 4..).is_some_and(|r| r.starts_with('=')))?;
    let from = view.offset(start + at);
    let to = view.offset(start + attr.len().saturating_sub(1));
    lexed
        .strings
        .iter()
        .find(|s| s.start > from && s.start < to)
        .map(|s| s.value.clone())
}
