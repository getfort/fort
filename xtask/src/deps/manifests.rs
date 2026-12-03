//! Manifest rules: every version pinned once in `[workspace.dependencies]` (ARC-005), and no
//! manifest switches off the lints the source rules rely on (ARC-010, ARC-003).

use std::path::Path;

use toml::{Table, Value};

use crate::fsutil;
use crate::report::{Finding, Result, XtaskError};
use crate::rules::{CARGO_ALIAS, TARGET_SECTIONS};

const DEP_SECTIONS: &[&str] = &["dependencies", "dev-dependencies", "build-dependencies"];
/// Clippy lints whose level only the generated clippy config may decide.
const PROTECTED_LINTS: &[&str] = &["disallowed_methods", "disallowed_types", "style", "all"];

/// `.cargo/config.toml` holds only the `xtask` alias, and the legacy `.cargo/config` (which
/// Cargo also reads) does not exist (ARC-010; the generated clippy config and the ARC-003
/// rules reach clippy only if nothing redirects them).
pub fn cargo_config(root: &Path) -> Result<Vec<Finding>> {
    let mut out = Vec::new();
    let finding = |rel: &str, what: String| {
        Finding::new(
            "ARC-010",
            format!(
                "may contain only `[alias] {} = \"{}\"`; {what}",
                CARGO_ALIAS.0, CARGO_ALIAS.1
            ),
        )
        .at(rel)
    };
    if root.join(".cargo/config").exists() {
        out.push(finding(".cargo/config", "remove this file".to_owned()));
    }
    let path = root.join(".cargo/config.toml");
    if !path.exists() {
        return Ok(out);
    }
    let config = parse(&path)?;
    for (key, value) in &config {
        let alias = value.as_table().filter(|_| key == "alias");
        let only_xtask = alias.is_some_and(|a| {
            a.len() == 1 && a.get(CARGO_ALIAS.0).and_then(Value::as_str) == Some(CARGO_ALIAS.1)
        });
        if !only_xtask {
            out.push(finding(".cargo/config.toml", format!("found `{key}`")));
        }
    }
    Ok(out)
}

/// Parses a manifest.
pub fn parse(path: &Path) -> Result<Table> {
    let text = fsutil::read(path)?;
    text.parse::<Table>().map_err(|e| XtaskError::Toml {
        path: path.to_path_buf(),
        detail: e.to_string(),
    })
}

/// `check_deps_versions_pinned_once` for one member manifest: every dependency in every
/// section (including `[target.*]`) is `{ workspace = true }`, and `[lints]` is inherited.
pub fn member(rel_path: &str, manifest: &Table) -> Vec<Finding> {
    let mut out = Vec::new();
    for (section, deps) in dep_tables(manifest) {
        for (name, value) in deps {
            let inherited = value
                .as_table()
                .and_then(|t| t.get("workspace"))
                .and_then(Value::as_bool);
            if inherited != Some(true) {
                out.push(
                    Finding::new(
                        "ARC-005",
                        format!(
                            "[{section}] `{name}` must be `{{ workspace = true }}` (versions are pinned once in [workspace.dependencies])"
                        ),
                    )
                    .at(rel_path),
                );
            }
        }
    }
    out.extend(target_paths(rel_path, manifest));
    let lints = manifest.get("lints").and_then(Value::as_table);
    let inherits = lints
        .is_some_and(|l| l.len() == 1 && l.get("workspace").and_then(Value::as_bool) == Some(true));
    if !inherits {
        out.push(
            Finding::new("ARC-010", "`[lints]` must be exactly `workspace = true`").at(rel_path),
        );
    }
    out
}

/// Crate roots stay at Cargo's defaults (`src/lib.rs`, `src/main.rs`, `src/bin/`, `build.rs`,
/// `tests/`, …), inside the crate, where the module-tree and source rules find them (ARC-008).
fn target_paths(rel_path: &str, manifest: &Table) -> Vec<Finding> {
    let mut out = Vec::new();
    let build = manifest.get("package").and_then(|p| p.get("build"));
    if build.is_some_and(|b| !b.is_bool() && b.as_str() != Some("build.rs")) {
        out.push(
            Finding::new(
                "ARC-008",
                "`[package] build` must be `build.rs` (the default)",
            )
            .at(rel_path),
        );
    }
    for section in TARGET_SECTIONS {
        let targets: Vec<&Value> = match manifest.get(*section) {
            Some(Value::Array(list)) => list.iter().collect(),
            Some(other) => vec![other],
            None => Vec::new(),
        };
        if targets.iter().any(|t| t.get("path").is_some()) {
            out.push(
                Finding::new(
                    "ARC-008",
                    format!("[{section}] may not set `path`; crate roots stay at Cargo's defaults, where the CI rules scan them"),
                )
                .at(rel_path),
            );
        }
    }
    out
}

fn dep_tables(manifest: &Table) -> Vec<(String, &Table)> {
    let mut out: Vec<(String, &Table)> = DEP_SECTIONS
        .iter()
        .filter_map(|s| {
            manifest
                .get(*s)
                .and_then(Value::as_table)
                .map(|t| ((*s).to_owned(), t))
        })
        .collect();
    let targets = manifest
        .get("target")
        .and_then(Value::as_table)
        .into_iter()
        .flatten();
    for (target, body) in targets {
        for section in DEP_SECTIONS {
            if let Some(t) = body.get(*section).and_then(Value::as_table) {
                out.push((format!("target.{target}.{section}"), t));
            }
        }
    }
    out
}

/// `[patch]`, `[replace]` and `[workspace] exclude`, each of which takes a crate out of the
/// checked graph.
fn overrides(rel_path: &str, manifest: &Table) -> Vec<Finding> {
    let mut out = Vec::new();
    let workspace = manifest.get("workspace").and_then(Value::as_table);
    for (key, why) in [
        ("patch", "it would replace a pinned crate"),
        ("replace", "it would replace a pinned crate"),
    ] {
        if manifest.contains_key(key) {
            out.push(
                Finding::new("ARC-005", format!("`[{key}]` is not allowed ({why})")).at(rel_path),
            );
        }
    }
    if workspace.is_some_and(|w| w.contains_key("exclude")) {
        out.push(
            Finding::new(
                "ARC-017",
                "`[workspace] exclude` is not allowed (every crate in the tree is a member, checked against the table)",
            )
            .at(rel_path),
        );
    }
    out
}

/// The root manifest: each `[workspace.dependencies]` entry is a registry version or the
/// path of a workspace member (`is_member` gets the path as written), no `[patch]`,
/// `[replace]` or `[workspace] exclude` takes a crate out of the checked graph, and protected
/// clippy lints keep their configured level.
pub fn root(rel_path: &str, manifest: &Table, is_member: &dyn Fn(&str) -> bool) -> Vec<Finding> {
    let mut out = overrides(rel_path, manifest);
    let workspace = manifest.get("workspace").and_then(Value::as_table);
    let deps = workspace
        .and_then(|w| w.get("dependencies"))
        .and_then(Value::as_table);
    for (name, value) in deps.into_iter().flatten() {
        let table = value.as_table();
        let has = |key: &str| table.is_some_and(|t| t.contains_key(key));
        let pinned = value.is_str() || has("version") || has("path");
        if !pinned || has("git") {
            out.push(
                Finding::new(
                    "ARC-005",
                    format!("[workspace.dependencies] `{name}` must pin a crates.io version"),
                )
                .at(rel_path),
            );
        }
        let path = table.and_then(|t| t.get("path")).and_then(Value::as_str);
        if let Some(path) = path.filter(|p| !is_member(p)) {
            out.push(
                Finding::new(
                    "ARC-005",
                    format!("[workspace.dependencies] `{name}` is a path to `{path}`, which is not a workspace member (external crates come from crates.io)"),
                )
                .at(rel_path),
            );
        }
    }
    let clippy = workspace
        .and_then(|w| w.get("lints"))
        .and_then(|l| l.get("clippy"))
        .and_then(Value::as_table);
    for lint in PROTECTED_LINTS {
        // Cargo reads `disallowed-methods` and `"clippy::all"` as these lints too.
        let named = |k: &String| k.trim_start_matches("clippy::").replace('-', "_") == *lint;
        if clippy.is_some_and(|c| c.keys().any(named)) {
            out.push(
                Finding::new(
                    "ARC-010",
                    format!("[workspace.lints.clippy] may not set `{lint}`; the disallowed-* rules rely on it"),
                )
                .at(rel_path),
            );
        }
    }
    out
}
