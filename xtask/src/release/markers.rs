//! Keeping the `test_probe_escape` build out of a release (#211 Q4a). Two layers:
//!
//! - **The build path.** [`owned_env`] refuses any caller-set `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`,
//!   `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER` or their `CARGO_BUILD_RUSTC*` forms, then
//!   xtask sets `RUSTFLAGS` itself. On stable Cargo a set `RUSTFLAGS` replaces every
//!   `build.rustflags` and `target.*.rustflags` of any config file, so no config is read for flags;
//!   [`check_config`] refuses a config (the checkout's, any parent folder's, or `CARGO_HOME`'s) that
//!   names the cfg anyway or sets `build.rustc`, `build.rustc-wrapper` or
//!   `build.rustc-workspace-wrapper`, since a wrapper could add the cfg.
//! - **The backstop.** [`check_binary`] refuses a binary carrying any [`ESCAPE_MARKERS`] string,
//!   after the build and in `verify`, whatever route built it.
//!
//! [`source_markers`] keeps the marker in step with the source: every file using the cfg names a
//! marker inside its cfg-gated items, and a marker string appears nowhere else. A `cfg` is
//! invisible to `cargo tree`, so the feature check can't see it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::report::{Finding, Result};
use crate::rust_lex::{self, Lexed};
use crate::{fsutil, source_rules};

/// The strings only an escape build contains: the variable its cfg-gated code reads.
pub const ESCAPE_MARKERS: &[&str] = &["FORTD_TEST_PROBE_ESCAPE_TARGET"];

/// The cfg of the escape build.
pub const ESCAPE_CFG: &str = "test_probe_escape";

/// Variables that would let the caller change how rustc runs; any of them refuses the build.
pub const CALLER_ENV: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
];

/// The `[build]` keys that pick or wrap rustc; a config setting any of them refuses the build.
pub const RUSTC_KEYS: &[&str] = &["rustc", "rustc-wrapper", "rustc-workspace-wrapper"];

/// The Cargo config files a build in `root` reads: `.cargo/config.toml` and `.cargo/config` in
/// `root` and every parent folder, then `CARGO_HOME`'s.
pub fn config_files(root: &Path, cargo_home: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in root.ancestors() {
        out.push(dir.join(".cargo/config.toml"));
        out.push(dir.join(".cargo/config"));
    }
    out.push(PathBuf::from(cargo_home).join("config.toml"));
    out.push(PathBuf::from(cargo_home).join("config"));
    out
}

/// The `RUSTFLAGS` of a release build: static, with the checkout and `CARGO_HOME` paths remapped.
pub fn rustflags(checkout: &str, cargo_home: &str) -> String {
    format!(
        "-C target-feature=+crt-static --remap-path-prefix={checkout}=. --remap-path-prefix={cargo_home}=cargo"
    )
}

/// Refuses a caller-set [`CALLER_ENV`] variable (even an empty one); otherwise the variables the
/// build sets.
pub fn owned_env(
    env: &BTreeMap<String, String>,
    checkout: &str,
    cargo_home: &str,
) -> std::result::Result<Vec<(String, String)>, Vec<Finding>> {
    let refused: Vec<Finding> = CALLER_ENV
        .iter()
        .filter(|key| env.contains_key(**key))
        .map(|key| {
            Finding::new(
                "RELEASE",
                format!("{key} is set; a release build sets its own flags and runs no wrapper (unset it)"),
            )
        })
        .collect();
    if refused.is_empty() {
        Ok(vec![(
            "RUSTFLAGS".to_owned(),
            rustflags(checkout, cargo_home),
        )])
    } else {
        Err(refused)
    }
}

/// Refuses a binary carrying an escape marker.
pub fn check_binary(name: &str, bytes: &[u8]) -> Vec<Finding> {
    ESCAPE_MARKERS
        .iter()
        .filter(|m| super::build::contains(bytes, m.as_bytes()))
        .map(|m| {
            Finding::new(
                "RELEASE",
                format!("carries `{m}`: a test_probe_escape build is never released"),
            )
            .at(name)
        })
        .collect()
}

/// Refuses a Cargo config file (of those that exist) naming the escape cfg, setting a
/// [`RUSTC_KEYS`] key under `[build]`, or not parsing as TOML.
pub fn check_config(files: &[PathBuf]) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    for file in files.iter().filter(|f| f.is_file()) {
        let at = |m: String| Finding::new("RELEASE", m).at(file.display().to_string());
        let text = fsutil::read(file)?;
        if text.contains(ESCAPE_CFG) {
            out.push(at(format!(
                "names `{ESCAPE_CFG}`; remove it before a release"
            )));
        }
        let build = match text.parse::<toml::Table>() {
            Ok(table) => table.get("build").and_then(toml::Value::as_table).cloned(),
            Err(e) => {
                out.push(at(format!("does not parse as TOML: {e}")));
                continue;
            }
        };
        for key in RUSTC_KEYS
            .iter()
            .filter(|k| build.as_ref().is_some_and(|b| b.contains_key(**k)))
        {
            out.push(at(format!(
                "sets build.{key}; a release build runs the toolchain's own rustc, unwrapped (remove it)"
            )));
        }
    }
    Ok(out)
}

/// The byte ranges of the items gated by an attribute naming the cfg (the whole file for an inner
/// `#![cfg(…)]`), and the offsets of any `cfg!(…)` use.
fn gated(lexed: &Lexed) -> (Vec<std::ops::Range<usize>>, Vec<usize>) {
    let code = lexed.code.as_str();
    let mut ranges = Vec::new();
    let mut macros = Vec::new();
    for at in source_rules::words(code, ESCAPE_CFG) {
        let before = code.get(..at).unwrap_or("");
        let Some(open) = before.rfind('#') else {
            macros.extend(before.rfind("cfg!").map(|_| at));
            continue;
        };
        let attr = source_rules::attribute(code, open);
        let in_attr = open + attr.len() > at && attr.contains("cfg");
        // `cfg(not(test_probe_escape))` is in every normal build: not a gated item, so a marker
        // inside it is outside one.
        let negated = attr
            .get(..at.saturating_sub(open))
            .is_some_and(|a| a.contains("not("));
        if in_attr && negated {
            continue;
        }
        if !in_attr {
            macros.extend(before.rfind("cfg!").map(|_| at));
        } else if attr.starts_with("#!") {
            ranges.push(0..code.len());
        } else {
            ranges.push(open..item_end(code, open + attr.len()));
        }
    }
    (ranges, macros)
}

/// The end of the item starting at `from`: its first `;` at depth 0, or the `}` closing its first
/// top-level block (with a `;` right after it), or the end of the enclosing block.
pub fn item_end(code: &str, from: usize) -> usize {
    let mut depth = 0i64;
    for (i, c) in code.char_indices().skip_while(|(i, _)| *i < from) {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' => depth -= 1,
            '}' => {
                depth -= 1;
                if depth < 0 {
                    return i;
                }
                if depth == 0 {
                    let rest = code.get(i + 1..).unwrap_or("").trim_start();
                    return i + 1 + usize::from(rest.starts_with(';'));
                }
            }
            ';' if depth == 0 => return i + 1,
            _ => {}
        }
        if depth < 0 {
            return i;
        }
    }
    code.len()
}

/// Every `crates/` and `bins/` source file breaking the marker rules.
pub fn source_markers(root: &Path) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    for dir in ["crates", "bins"] {
        for path in fsutil::files(root, dir, &["rs"])? {
            let rel = fsutil::rel(root, &path);
            // A whole test file (`*_tests.rs`, under `tests/`) is never in a release binary, so
            // neither rule applies to it; `check_binary` still scans what does ship.
            if crate::contracts::whole_file(&rel) {
                continue;
            }
            out.extend(file_markers(&rel, &fsutil::read(&path)?));
        }
    }
    Ok(out)
}

fn file_markers(rel: &str, src: &str) -> Vec<Finding> {
    let lexed = rust_lex::lex(src);
    let (ranges, macros) = gated(&lexed);
    let finding =
        |line: usize, message: String| Finding::new("RELEASE", message).at(format!("{rel}:{line}"));
    let mut out: Vec<Finding> = macros
        .iter()
        .map(|at| finding(lexed.line_of(*at), format!("`cfg!({ESCAPE_CFG})` compiles both branches into every build; gate the item with #[cfg({ESCAPE_CFG})]")))
        .collect();
    let mut named = false;
    for lit in &lexed.strings {
        let value = lit.decoded();
        for marker in ESCAPE_MARKERS.iter().filter(|m| value.contains(**m)) {
            if ranges.iter().any(|r| r.contains(&lit.start)) {
                named = true;
            } else {
                out.push(finding(
                    lit.line,
                    format!("`{marker}` outside a #[cfg({ESCAPE_CFG})] item"),
                ));
            }
        }
    }
    if let (Some(first), false) = (ranges.first(), named) {
        out.push(finding(
            lexed.line_of(first.start),
            format!("uses cfg({ESCAPE_CFG}) without naming a marker of xtask/src/release/markers.rs ESCAPE_MARKERS in it"),
        ));
    }
    out
}
