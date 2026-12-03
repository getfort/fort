//! `check-deps`: the architecture §B dependency rules (ARC-001…005, ARC-009, ARC-017) and
//! the forbidden-symbol rules of later contracts (TLH-014, OPM-003).

use std::fs;
use std::path::{Path, PathBuf};

use crate::fsutil;
use crate::report::{Finding, Result};
use crate::rules::source::PRODUCT_DIRS;
use crate::rules::{INSPECT_CRATE, TOOLING};
use crate::source_rules;
use crate::workspace::{self, Workspace};

pub mod features;
pub mod graph;
pub mod manifests;
pub mod test_support;

/// Runs every dependency and symbol rule on the workspace at `root`. `locked` passes
/// `--locked` to `cargo metadata` (CI); fixtures run unlocked.
pub fn check_deps(root: &Path, locked: bool) -> Result<Vec<Finding>> {
    let ws = Workspace::load(root, locked)?;
    let mut out = graph_findings(&ws);
    out.extend(member_dirs_findings(root, &ws));
    out.extend(manifests::cargo_config(root)?);
    let root_manifest = root.join("Cargo.toml");
    let member_dirs: Vec<PathBuf> = ws
        .members
        .iter()
        .filter_map(|p| p.manifest_path.parent())
        .filter_map(|d| fs::canonicalize(d).ok())
        .collect();
    let is_member =
        |path: &str| fs::canonicalize(root.join(path)).is_ok_and(|p| member_dirs.contains(&p));
    out.extend(manifests::root(
        "Cargo.toml",
        &manifests::parse(&root_manifest)?,
        &is_member,
    ));
    for package in &ws.members {
        let rel = fsutil::rel(root, &package.manifest_path);
        out.extend(manifests::member(
            &rel,
            &manifests::parse(&package.manifest_path)?,
        ));
    }
    if ws.member(INSPECT_CRATE).is_some() {
        out.extend(graph::inspect_closure(&workspace::built_closure(
            root,
            INSPECT_CRATE,
            locked,
        )?));
    }
    out.extend(source_rules::check(root)?);
    Ok(out)
}

/// The rules that need only `cargo metadata` (the inspector closure needs `cargo tree`).
pub fn graph_findings(ws: &Workspace) -> Vec<Finding> {
    let mut out = graph::table(ws);
    out.extend(graph::feature_edges(ws));
    out.extend(graph::feature_sets(ws));
    out.extend(graph::exclusive(ws));
    out.extend(test_support::findings(ws));
    out
}

/// `check_deps_graph_matches_table`: every product crate lives at `crates/<name>` or
/// `bins/<name>`, where the source rules scan it (ARC-017).
fn member_dirs_findings(root: &Path, ws: &Workspace) -> Vec<Finding> {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut out = Vec::new();
    for package in ws
        .members
        .iter()
        .filter(|p| !TOOLING.contains(&p.name.as_str()))
    {
        let dir = package
            .manifest_path
            .parent()
            .map(|d| fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()));
        let rel = dir.map(|d| fsutil::rel(&root, &d)).unwrap_or_default();
        let parts: Vec<&str> = rel.split('/').collect();
        let placed = parts.len() == 2 && parts.first().is_some_and(|p| PRODUCT_DIRS.contains(p));
        if !placed {
            out.push(Finding::new(
                "ARC-017",
                format!("crate {} lives at `{rel}`; product crates live in crates/ or bins/, where the source rules scan them", package.name),
            ));
        }
    }
    out
}
