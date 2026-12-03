//! `cargo xtask contracts` (build-plan §9): every contract ID in `docs/CONTRACTS.md`, apart from
//! the §9 exclusions, is cited by at least one test. A release gate, not part of `cargo xtask check`.
//!
//! **Only a test context counts:** a whole file under a `tests/`, `benches/` or `fuzz/` folder, a
//! `*_tests.rs` file, a file an external `#[cfg(test)] mod x;` resolves to (with `#[path]`, and the
//! modules such a file declares), a `test_*.py` file, a `test_*.sh` or `lint_*.sh` script (the
//! CI test scripts, such as `examples/sre/agent/lint_image.sh`), and elsewhere only the item after
//! `#[cfg(test)]`. There, a `contract:` comment cites every `ABC-123` after it on its line, and a
//! test fn named `abc_123_…` cites `ABC-123`. A citation in production code counts for nothing.

use std::collections::{BTreeSet, VecDeque};
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::release::markers::item_end;
use crate::report::{Result, XtaskError};
use crate::rust_lex::{self, Lexed};
use crate::{fsutil, source_rules};

/// Prefixes the check leaves out (build-plan §9).
pub const EXCLUDED_PREFIXES: [&str; 2] = ["A2A-", "CON-"];
/// IDs the check leaves out (build-plan §9).
pub const EXCLUDED_IDS: [&str; 5] = ["ARC-018", "OPS-010", "OPS-014", "SRE-005", "SRE-008"];
/// The folders searched for tests.
const DIRS: [&str; 6] = ["crates", "bins", "xtask", "tests", "fuzz", "examples"];
const TEST_ATTRS: [&str; 3] = ["#[test]", "#[tokio::test", "#[sqlx::test"];

/// Every `- **<ID>** —` in `CONTRACTS.md`.
pub fn ids(contracts_md: &str) -> Vec<String> {
    contracts_md
        .lines()
        .filter_map(|l| l.strip_prefix("- **")?.split_once("** —").map(|(id, _)| id))
        .filter(|id| is_id(id))
        .map(str::to_owned)
        .collect()
}

fn is_id(s: &str) -> bool {
    s.split_once('-').is_some_and(|(p, n)| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && n.len() == 3
            && n.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Whether the check leaves `id` out.
pub fn excluded(id: &str) -> bool {
    EXCLUDED_IDS.contains(&id) || EXCLUDED_PREFIXES.iter().any(|p| id.starts_with(p))
}

/// The exclusions build-plan §9's `cargo xtask contracts` line names (`ABC-123` and `ABC-*`).
pub fn plan_exclusions(build_plan: &str) -> Vec<String> {
    let line = build_plan
        .lines()
        .find(|l| l.contains("checked by `cargo xtask contracts`"));
    let mut out: Vec<String> = line
        .unwrap_or("")
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '*'))
        .filter_map(|w| match w.strip_suffix('*') {
            Some(p) if p.ends_with('-') && is_id(&format!("{p}000")) => Some(p.to_owned()),
            _ => is_id(w).then(|| w.to_owned()),
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn skipped(rel: &str) -> bool {
    format!("/{rel}").contains("/tests/fixtures/")
        || rel
            .split('/')
            .any(|p| matches!(p, "target" | "node_modules" | ".git"))
}

/// Every ID a test cites under `root`.
pub fn cited(root: &Path) -> Result<BTreeSet<String>> {
    let mut rust = Vec::new();
    let mut out = BTreeSet::new();
    for dir in DIRS {
        for path in fsutil::files(root, dir, &["rs", "py", "sh"])? {
            let rel = fsutil::rel(root, &path);
            if skipped(&rel) {
                continue;
            }
            let text = fsutil::read(&path)?;
            if path.extension().is_some_and(|e| e == "py" || e == "sh") {
                let name = rel.rsplit('/').next().unwrap_or("");
                let sh = path.extension().is_some_and(|e| e == "sh");
                if name.starts_with("test_") || (sh && name.starts_with("lint_")) {
                    out.extend(
                        text.lines()
                            .filter_map(|l| l.split_once('#'))
                            .flat_map(|(_, c)| tags(c)),
                    );
                }
            } else {
                rust.push((path, text));
            }
        }
    }
    let whole = test_files(root, &rust)?;
    for (path, src) in &rust {
        let lexed = rust_lex::lex(src);
        let all = 0..src.len();
        let ranges = if whole.contains(path) {
            vec![all]
        } else {
            cfg_test_items(&lexed)
        };
        out.extend(comment_tags(src, &lexed, &ranges));
        out.extend(test_fn_ids(&lexed.code, &ranges));
    }
    Ok(out)
}

/// The IDs after `contract:` in `text` (one line).
fn tags(text: &str) -> Vec<String> {
    let Some((_, rest)) = text.split_once("contract:") else {
        return Vec::new();
    };
    rest.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| is_id(w))
        .map(str::to_owned)
        .collect()
}

fn comment_tags(src: &str, lexed: &Lexed, ranges: &[Range<usize>]) -> Vec<String> {
    let blank = lexed.code_and_strings.as_bytes();
    src.match_indices("contract:")
        .filter(|(at, _)| blank.get(*at) == Some(&b' ') && ranges.iter().any(|r| r.contains(at)))
        .flat_map(|(at, _)| {
            let line_end = src
                .get(at..)
                .and_then(|r| r.find('\n'))
                .map_or(src.len(), |e| at + e);
            tags(src.get(at..line_end).unwrap_or(""))
        })
        .collect()
}

/// `#[cfg(test)]` or `#[cfg(all(test, …))]`, never `any(…)` or `not(test)`.
fn is_cfg_test(attr: &str) -> bool {
    let squeezed: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
    squeezed == "#[cfg(test)]"
        || (squeezed.starts_with("#[cfg(all(test,") && !squeezed.contains("not(test"))
}

/// The attributes before the item at `at`: back to the previous `;`, `{` or `}`.
fn attrs_before(code: &str, at: usize) -> Range<usize> {
    let head = code.get(..at).unwrap_or("");
    head.rfind([';', '{', '}']).map_or(0, |i| i + 1)..at
}

fn any_cfg_test(attrs: &str) -> bool {
    attrs
        .match_indices('#')
        .any(|(at, _)| is_cfg_test(source_rules::attribute(attrs, at)))
}

fn cfg_test_items(lexed: &Lexed) -> Vec<Range<usize>> {
    let code = lexed.code.as_str();
    code.match_indices("#[cfg")
        .filter(|(at, _)| is_cfg_test(source_rules::attribute(code, *at)))
        .map(|(at, _)| at..item_end(code, at + source_rules::attribute(code, at).len()))
        .collect()
}

fn test_fn_ids(code: &str, ranges: &[Range<usize>]) -> Vec<String> {
    let proptest: Vec<Range<usize>> = code
        .match_indices("proptest!")
        .map(|(at, _)| at..item_end(code, at + "proptest!".len()))
        .collect();
    source_rules::words(code, "fn")
        .into_iter()
        .filter(|at| ranges.iter().any(|r| r.contains(at)))
        .filter(|at| {
            let attrs = code.get(attrs_before(code, *at)).unwrap_or("");
            TEST_ATTRS.iter().any(|t| attrs.contains(t)) || proptest.iter().any(|r| r.contains(at))
        })
        .filter_map(|at| {
            let name: String = code
                .get(at + 2..)?
                .trim_start()
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let mut parts = name.split('_');
            let id = format!("{}-{}", parts.next()?.to_ascii_uppercase(), parts.next()?);
            is_id(&id).then_some(id)
        })
        .collect()
}

/// `mod <name>;` declarations in `code`: the path through any inline `mod x { … }` blocks around
/// it (`x/name`), and the range of its attributes.
fn mod_decls(code: &str) -> Vec<(String, Range<usize>)> {
    let named = |at: usize| -> Option<(String, bool)> {
        let rest = code.get(at + 3..)?.trim_start();
        let name: String = rest
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let after = rest.get(name.len()..)?.trim_start();
        (!name.is_empty()).then(|| (name, after.starts_with(';')))
    };
    let words = source_rules::words(code, "mod");
    let blocks: Vec<(String, Range<usize>)> = words
        .iter()
        .filter_map(|&at| match named(at)? {
            (name, false) => Some((name, at..item_end(code, at))),
            _ => None,
        })
        .collect();
    words
        .iter()
        .filter_map(|&at| match named(at)? {
            (name, true) => {
                let outer: Vec<&str> = blocks
                    .iter()
                    .filter(|(_, r)| r.contains(&at))
                    .map(|(n, _)| n.as_str())
                    .collect();
                Some((
                    outer
                        .into_iter()
                        .chain([name.as_str()])
                        .collect::<Vec<_>>()
                        .join("/"),
                    attrs_before(code, at),
                ))
            }
            _ => None,
        })
        .collect()
}

fn refuse(detail: String) -> XtaskError {
    XtaskError::Command {
        command: "contracts".to_owned(),
        detail,
    }
}

/// The file `mod <name>;` in `file` resolves to (`attrs` is its attributes' source text); none
/// or two stop the run rather than skipping it.
fn resolve(file: &Path, name: &str, attrs: &str) -> Result<PathBuf> {
    let dir = file.parent().unwrap_or(Path::new(""));
    let path_attr = attrs
        .find("#[path")
        .and_then(|at| attrs.get(at..)?.split('"').nth(1));
    let candidates = if let Some(path) = path_attr {
        vec![dir.join(path)]
    } else {
        let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        // A crate root (lib, main, an integration test, bench, example or bin) resolves
        // beside itself; any other file in a folder named after it.
        let parent = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let root = matches!(stem, "lib" | "main" | "mod")
            || matches!(parent, "tests" | "benches" | "examples" | "bin");
        let base = if root {
            dir.to_path_buf()
        } else {
            dir.join(stem)
        };
        vec![
            base.join(format!("{name}.rs")),
            base.join(name).join("mod.rs"),
        ]
    };
    let found: Vec<PathBuf> = candidates.into_iter().filter(|p| p.is_file()).collect();
    match found.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(refuse(format!(
            "{}: `mod {name};` resolves to {} files",
            file.display(),
            found.len()
        ))),
    }
}

/// `rel` is repository-relative, so the checkout's own path never counts. Also used by
/// `release::markers`: such a file is never part of a release binary.
pub(crate) fn whole_file(rel: &str) -> bool {
    let mut parts: Vec<&str> = rel.split('/').collect();
    let name = parts.pop().unwrap_or("");
    name.ends_with("_tests.rs")
        || parts
            .iter()
            .any(|p| matches!(*p, "tests" | "benches" | "fuzz"))
}

/// Every whole-file test context among `files`: by path, then every file an external
/// `#[cfg(test)] mod x;` (or any `mod x;` inside a test context) resolves to.
fn test_files(root: &Path, files: &[(PathBuf, String)]) -> Result<BTreeSet<PathBuf>> {
    let mut whole: BTreeSet<PathBuf> = files
        .iter()
        .map(|(p, _)| p)
        .filter(|p| whole_file(&fsutil::rel(root, p)))
        .cloned()
        .collect();
    let mut queue: VecDeque<&(PathBuf, String)> = files.iter().collect();
    while let Some((path, src)) = queue.pop_front() {
        let lexed = rust_lex::lex(src);
        let in_test = whole.contains(path);
        for (name, attrs) in mod_decls(&lexed.code) {
            if in_test || any_cfg_test(lexed.code.get(attrs.clone()).unwrap_or("")) {
                let target = resolve(path, &name, src.get(attrs).unwrap_or(""))?;
                if whole.insert(target.clone()) {
                    queue.extend(files.iter().filter(|(p, _)| *p == target));
                }
            }
        }
    }
    Ok(whole)
}

/// The IDs no test cites, and the cited IDs that are not in `CONTRACTS.md`.
pub fn report(root: &Path) -> Result<(Vec<String>, Vec<String>)> {
    let all = ids(&fsutil::read(&root.join("docs/CONTRACTS.md"))?);
    let cited = cited(root)?;
    let missing = all
        .iter()
        .filter(|id| !excluded(id) && !cited.contains(*id))
        .cloned()
        .collect();
    let unknown = cited
        .iter()
        .filter(|id| !all.contains(id))
        .cloned()
        .collect();
    Ok((missing, unknown))
}

/// `cargo xtask contracts`; whether every required ID is cited.
pub fn run(root: &Path) -> Result<bool> {
    let (missing, unknown) = report(root)?;
    for id in &unknown {
        eprintln!(
            "xtask contracts: warning: a test cites {id}, which CONTRACTS.md does not define"
        );
    }
    for id in &missing {
        eprintln!(
            "xtask contracts: {id} is cited by no test; add `// contract: {id}` to the test that covers it"
        );
    }
    if missing.is_empty() {
        eprintln!("xtask contracts: ok");
    }
    Ok(missing.is_empty())
}
