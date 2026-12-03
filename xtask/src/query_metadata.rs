//! `check-query-metadata` (SPA-484, ARC-010): every `query!`-family call in `fort-store`,
//! inventoried here with its exact SQL, is checked by fort-store's live checker against the one
//! database that owns it. xtask only reads Rust source and starts that checker; the databases are
//! opened inside fort-store (ARC-009).

use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::json;

use crate::report::{Finding, Result, XtaskError};
use crate::rust_lex::{self, Lexed, Squeezed};
use crate::source_rules::words;
use crate::sql::first_argument_is_literal;
use crate::sql::rust_sql::{QUERY_FILE_MACROS, QUERY_MACROS, macro_calls};
use crate::use_tree;
use crate::{cmd, fsutil};

/// The store crate whose calls are inventoried.
const STORE: &str = "crates/fort-store";
/// The trees scanned, relative to the store crate.
const TREES: &[&str] = &["src", "tests", "examples"];
/// The prefix of the checker's own diagnostics on stderr.
const DIAGNOSTIC: &str = "query-metadata: ";

/// One query macro call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// The source file, relative to the repository root.
    pub path: String,
    /// 1-based position of the call among the file's query macro calls, in source order.
    pub ordinal: u32,
    /// 1-based line of the macro name.
    pub line: u32,
    /// The macro (`query`, `query_as`, `query_file`, …).
    pub kind: String,
    /// The exact SQL the macro hashes: the decoded literal, or the query file's contents.
    pub sql: String,
    /// For a `query_file!` call, the file it reads, relative to the repository root.
    pub file: Option<String>,
}

/// The inventory and the source forms it cannot account for.
#[derive(Debug, Default)]
pub struct Inventory {
    /// Every call, sorted by path and ordinal.
    pub calls: Vec<Call>,
    /// Calls or constructs the inventory cannot see through; any one fails the check.
    pub findings: Vec<Finding>,
}

/// Inventories every query macro call in the store's `src/`, `tests/` and `examples/`.
pub fn inventory(root: &Path) -> Result<Inventory> {
    let mut out = Inventory::default();
    for tree in TREES {
        for path in fsutil::files(root, &format!("{STORE}/{tree}"), &["rs"])? {
            let rel = fsutil::rel(root, &path);
            let lexed = rust_lex::lex(&fsutil::read(&path)?);
            out.findings.extend(hidden_forms(root, &rel, &lexed));
            file_calls(root, &rel, &lexed, &mut out);
        }
    }
    out.calls
        .sort_by(|a, b| (&a.path, a.ordinal).cmp(&(&b.path, b.ordinal)));
    out.findings.sort();
    Ok(out)
}

fn file_calls(root: &Path, rel: &str, lexed: &Lexed, out: &mut Inventory) {
    let names = [QUERY_MACROS, QUERY_FILE_MACROS].concat();
    let mut offsets: Vec<usize> = macro_calls(&lexed.code, &names).collect();
    offsets.sort_unstable();
    offsets.dedup();
    for (index, offset) in offsets.into_iter().enumerate() {
        let line = lexed.line_of(offset);
        let at = format!("{rel}:{line}");
        let kind = word_at(&lexed.code, offset);
        let literal = first_argument_is_literal(lexed, offset)
            .then(|| lexed.strings.iter().find(|s| s.start > offset))
            .flatten();
        let Some(literal) = literal else {
            out.findings.push(
                Finding::new("ARC-016", "a query macro takes its SQL (or SQL file) as a string literal, so the inventory reads it")
                    .at(at),
            );
            continue;
        };
        // String literals are blanked in `code`, so what follows the literal is the next code
        // character. sqlx accepts `"a" + "b"`; the inventory reads one literal, so a
        // concatenation would be checked as its first part only.
        let after = lexed.code.get(literal.start..).unwrap_or("").trim_start();
        if after.starts_with('+') {
            out.findings.push(
                Finding::new("ARC-016", "a query macro's SQL is concatenated (`\"a\" + \"b\"`), which the inventory would read as its first literal only; write it as one literal")
                    .at(at),
            );
            continue;
        }
        let (sql, file) = if QUERY_FILE_MACROS.contains(&kind.as_str()) {
            match query_file(root, &literal.decoded()) {
                Ok(found) => (found.1, Some(found.0)),
                Err(message) => {
                    out.findings.push(Finding::new("ARC-016", message).at(at));
                    continue;
                }
            }
        } else {
            (literal.decoded(), None)
        };
        out.calls.push(Call {
            path: rel.to_owned(),
            ordinal: u32::try_from(index + 1).unwrap_or(u32::MAX),
            line: u32::try_from(line).unwrap_or(u32::MAX),
            kind,
            sql,
            file,
        });
    }
}

fn word_at(code: &str, offset: usize) -> String {
    code.get(offset..)
        .unwrap_or("")
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// The `query_file!` path, kept inside the store crate, and the file's exact contents.
fn query_file(root: &Path, literal: &str) -> std::result::Result<(String, String), String> {
    let inside = Path::new(literal)
        .components()
        .all(|c| matches!(c, Component::Normal(_)));
    if !inside {
        return Err(format!(
            "query_file! names `{literal}`; a query file must stay inside crates/fort-store"
        ));
    }
    let rel = format!("{STORE}/{literal}");
    std::fs::read_to_string(root.join(&rel))
        .map(|sql| (rel, sql))
        .map_err(|e| format!("query_file! names `{literal}`, which cannot be read: {e}"))
}

/// Constructs that would hide a query from the inventory: renamed or glob-imported query
/// macros, `sqlx_macros`, `include!`, a `macro_rules!` wrapper around sqlx and a module
/// `#[path]` leading out of the scanned trees.
fn hidden_forms(root: &Path, rel: &str, lexed: &Lexed) -> Vec<Finding> {
    let mut out = Vec::new();
    let at = |offset: usize| format!("{rel}:{}", lexed.line_of(offset));
    let names = [QUERY_MACROS, QUERY_FILE_MACROS].concat();
    let code = Squeezed::new(&lexed.code);
    for item in use_tree::items(&code.text) {
        let last = item.path.rsplit("::").next().unwrap_or("");
        let renamed = item.rename.is_some() || item.glob;
        if renamed && (names.contains(&last) || item.path == "sqlx") {
            out.push(
                Finding::new("ARC-016", format!("imports `{}` under another name; the inventory reads only `sqlx::query!`-family calls", item.path))
                    .at(at(code.offset(item.offset))),
            );
        }
    }
    for offset in words(&code.text, "sqlx_macros") {
        out.push(
            Finding::new(
                "ARC-016",
                "calls `sqlx_macros` directly; the inventory cannot see it",
            )
            .at(at(code.offset(offset))),
        );
    }
    for offset in macro_calls(&lexed.code, &["include"]) {
        out.push(
            Finding::new(
                "ARC-016",
                "`include!` hides generated source from the query inventory",
            )
            .at(at(offset)),
        );
    }
    out.extend(wrappers(rel, lexed));
    out.extend(path_attributes(root, rel, lexed));
    out
}

/// A `macro_rules!` whose body names `sqlx`, a query macro or calls a macro through a
/// metavariable (`$m!`) would expand to a query the inventory never sees.
fn wrappers(rel: &str, lexed: &Lexed) -> Vec<Finding> {
    let names = [QUERY_MACROS, QUERY_FILE_MACROS].concat();
    let code = &lexed.code;
    let mut out = Vec::new();
    let definitions = words(code, "macro_rules").into_iter().filter(|&o| {
        let after = code.get(o + "macro_rules".len()..).unwrap_or("");
        after.trim_start().starts_with('!')
    });
    for offset in definitions {
        let Some(body) = macro_body(code, offset) else {
            continue;
        };
        let indirect = body.match_indices('$').any(|(i, _)| {
            let rest = body.get(i + 1..).unwrap_or("");
            let name_len = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .map(char::len_utf8)
                .sum::<usize>();
            name_len > 0
                && rest
                    .get(name_len..)
                    .unwrap_or("")
                    .trim_start()
                    .starts_with('!')
        });
        let direct = !words(body, "sqlx").is_empty()
            || names
                .iter()
                .any(|n| macro_calls(body, &[n]).next().is_some());
        if indirect || direct {
            out.push(
                Finding::new("ARC-016", "a `macro_rules!` wraps a sqlx query macro, which hides the call from the query inventory; call `sqlx::query!` directly")
                    .at(format!("{rel}:{}", lexed.line_of(offset))),
            );
        }
    }
    out
}

/// The text between the brackets of the `macro_rules!` definition at `offset`.
fn macro_body(code: &str, offset: usize) -> Option<&str> {
    let rest = code.get(offset..)?;
    let open = rest.find(['{', '(', '['])?;
    let (opener, closer) = match rest.get(open..)?.chars().next()? {
        '{' => ('{', '}'),
        '(' => ('(', ')'),
        _ => ('[', ']'),
    };
    let mut depth = 0usize;
    for (i, c) in rest.get(open..)?.char_indices() {
        if c == opener {
            depth += 1;
        } else if c == closer {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return rest.get(open + 1..open + i);
            }
        }
    }
    None
}

/// `#[path = "…"]` must name a `.rs` file inside the scanned store trees: the inventory and the
/// context fingerprint read exactly those, so any other target (`queries.inc`) would compile
/// queries neither sees.
fn path_attributes(root: &Path, rel: &str, lexed: &Lexed) -> Vec<Finding> {
    let dir = Path::new(rel).parent().unwrap_or(Path::new(""));
    let mut out = Vec::new();
    for offset in words(&lexed.code, "path") {
        let before = lexed.code.get(..offset).unwrap_or("").trim_end();
        if !before.ends_with('[') {
            continue;
        }
        let Some(lit) = lexed.strings.iter().find(|s| s.start > offset) else {
            continue;
        };
        let target = normalize(&dir.join(lit.decoded()));
        let scanned = target.as_deref().is_some_and(|t| {
            TREES
                .iter()
                .any(|tree| t.starts_with(&format!("{STORE}/{tree}/")))
        });
        // Exactly `rs`: the inventory and the fingerprint read files with that extension only.
        let rust = target
            .as_deref()
            .is_some_and(|t| Path::new(t).extension().is_some_and(|e| e == "rs"));
        if !scanned || !rust || !root.join(target.unwrap_or_default()).is_file() {
            out.push(
                Finding::new(
                    "ARC-016",
                    format!(
                        "`#[path = \"{}\"]` leads outside the scanned store trees' `.rs` files",
                        lit.value
                    ),
                )
                .at(format!("{rel}:{}", lit.line)),
            );
        }
    }
    out
}

fn normalize(path: &Path) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(p) => parts.push(p.to_string_lossy().into_owned()),
            Component::ParentDir => {
                parts.pop()?;
            }
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

/// The inventory as the checker reads it on stdin.
pub fn inventory_json(inv: &Inventory) -> Result<String> {
    let calls: Vec<serde_json::Value> = inv
        .calls
        .iter()
        .map(|c| {
            json!({
                "path": c.path, "ordinal": c.ordinal, "line": c.line,
                "macro": c.kind, "sql": c.sql, "file": c.file,
            })
        })
        .collect();
    serde_json::to_string(&json!({ "calls": calls })).map_err(|e| XtaskError::Command {
        command: "check-query-metadata".into(),
        detail: e.to_string(),
    })
}

/// How the checker runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// The check: fort-store built offline, so every query needs its committed metadata.
    Check,
    /// `--bootstrap` for a new or changed query: fort-store built against this scaffold database
    /// (both schemas, compile only), and the checker reports everything and writes candidates.
    Bootstrap(std::path::PathBuf),
}

/// The checker from the selected root: fort-store's ignored `live` test in its `query_metadata`
/// test target. For the check, offline with `DATABASE_URL` removed so no macro reaches a
/// database; for a bootstrap, the macros compile against the scaffold.
pub fn child(root: &Path, mode: &Mode) -> Command {
    let mut command = cmd::cargo();
    command
        .current_dir(root)
        .args(["test", "--locked", "--quiet", "-p", "fort-store"])
        .args([
            "--test",
            "query_metadata",
            "--",
            "--ignored",
            "--exact",
            "live",
        ])
        .arg("--nocapture")
        .env("FORT_QUERY_METADATA_ROOT", root)
        .env(
            "FORT_QUERY_METADATA_OUT",
            root.join("target/query-metadata"),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match mode {
        Mode::Check => {
            command
                .env("SQLX_OFFLINE", "true")
                // Set, not removed: sqlx falls back to an ancestor `.env`, which must not
                // point the macros at other metadata.
                .env("SQLX_OFFLINE_DIR", root.join(".sqlx"))
                .env_remove("DATABASE_URL")
                .env_remove("FORT_QUERY_METADATA_BOOTSTRAP");
        }
        Mode::Bootstrap(db) => {
            let mut url = std::ffi::OsString::from("sqlite://");
            url.push(db);
            command
                .env("SQLX_OFFLINE", "false")
                .env("DATABASE_URL", url)
                // Online macros write what they describe to this directory. It is a scratch
                // directory, never `.sqlx`, whatever an ancestor `.env` says.
                .env("SQLX_OFFLINE_DIR", macro_scratch(root))
                .env("FORT_QUERY_METADATA_BOOTSTRAP", "1");
        }
    }
    command
}

/// The checker's result: its own diagnostics, or, when it produced none, its exit status and
/// the end of its stderr (a build failure). A zero exit is a pass.
pub fn findings_of(output: &Output) -> Vec<Finding> {
    if output.status.success() {
        return Vec::new();
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let own: Vec<Finding> = stderr
        .lines()
        .filter_map(|l| l.strip_prefix(DIAGNOSTIC))
        .map(|l| Finding::new("ARC-010", l.to_owned()))
        .collect();
    if !own.is_empty() {
        return own;
    }
    let tail: Vec<&str> = stderr.lines().rev().take(20).collect();
    let tail: Vec<&str> = tail.into_iter().rev().collect();
    vec![Finding::new(
        "ARC-010",
        format!(
            "the query metadata checker failed ({}): {}",
            output.status,
            tail.join(" | ")
        ),
    )]
}

/// Runs `command` with `input` on stdin, collecting its output at the same time: a child that
/// fills its stderr before reading stdin (a build with many errors) cannot deadlock the exchange.
pub fn exchange(command: &mut Command, input: &str) -> Result<Output> {
    let fail = |e: &dyn std::fmt::Display, c: &Command| XtaskError::Command {
        command: cmd::describe(c),
        detail: e.to_string(),
    };
    let mut running = command.spawn().map_err(|e| fail(&e, command))?;
    let writer = running.stdin.take().map(|mut stdin| {
        let input = input.as_bytes().to_vec();
        std::thread::spawn(move || stdin.write_all(&input))
    });
    let output = running.wait_with_output().map_err(|e| fail(&e, command))?;
    if let Some(writer) = writer {
        // A child that exits before reading all of stdin fails on its own; its exit says why.
        let _ = writer.join();
    }
    Ok(output)
}

/// Where a bootstrap's online macros write their own descriptions, which nothing reads.
pub fn macro_scratch(root: &Path) -> PathBuf {
    root.join("target/query-metadata/macro-scratch")
}

/// `check-query-metadata`: inventory, then the live check in fort-store. With `--bootstrap`,
/// a compile scaffold and an empty [`macro_scratch`] are made first (see
/// [`crate::query_scaffold`]), and the run never passes.
pub fn check_query_metadata(root: &Path, bootstrap: bool) -> Result<Vec<Finding>> {
    let inv = inventory(root)?;
    if !inv.findings.is_empty() {
        return Ok(inv.findings);
    }
    let input = inventory_json(&inv)?;
    let mode = if bootstrap {
        let scratch = macro_scratch(root);
        if scratch.exists() {
            std::fs::remove_dir_all(&scratch).map_err(XtaskError::io(&scratch))?;
        }
        std::fs::create_dir_all(&scratch).map_err(XtaskError::io(&scratch))?;
        Mode::Bootstrap(crate::query_scaffold::build(
            root,
            &root.join("target/query-metadata"),
        )?)
    } else {
        Mode::Check
    };
    let output = exchange(&mut child(root, &mode), &input)?;
    Ok(findings_of(&output))
}
