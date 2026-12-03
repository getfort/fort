//! The workspace's own licence (RESOLUTIONS R120): the root `Cargo.toml` names the
//! noncommercial-or-free-trial licence expression (R120), and no workspace member sets a
//! licence of its own. cargo-deny skips the workspace crates (`[licenses.private] ignore = true`
//! in `deny.toml`), so this test is the only check that a member cannot quietly carry a
//! different licence. The separate `fuzz/` workspace is not a member and is not visited.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::repo_root;
use toml::{Table, Value};

/// The licence expression every Fort crate carries (RESOLUTIONS R120). The trial licence is
/// not on the SPDX list, so it is a `LicenseRef-`.
const LICENCE: &str = "PolyForm-Noncommercial-1.0.0 OR LicenseRef-PolyForm-Free-Trial-1.0.0";

fn read_toml(path: &Path) -> Table {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.parse::<Table>()
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Every member directory named by `[workspace].members`, with `dir/*` globs expanded by
/// reading the directory (the only glob shape the root manifest uses).
fn members(root: &Path, manifest: &Table) -> Vec<PathBuf> {
    let list = manifest["workspace"]["members"].as_array().unwrap();
    let mut out = Vec::new();
    for entry in list {
        let pattern = entry.as_str().unwrap();
        if let Some(dir) = pattern.strip_suffix("/*") {
            for child in fs::read_dir(root.join(dir)).unwrap() {
                let child = child.unwrap().path();
                if child.join("Cargo.toml").is_file() {
                    out.push(child);
                }
            }
        } else {
            assert!(!pattern.contains('*'), "unsupported member glob {pattern}");
            out.push(root.join(pattern));
        }
    }
    assert!(out.len() >= 20, "only {} members found", out.len());
    out.sort();
    out
}

#[test]
fn the_workspace_licence_is_the_polyform_pair() {
    let manifest = read_toml(&repo_root().join("Cargo.toml"));
    let licence = manifest["workspace"]["package"]["license"]
        .as_str()
        .unwrap();
    assert_eq!(
        licence, LICENCE,
        "root Cargo.toml [workspace.package].license"
    );
}

#[test]
fn every_workspace_member_inherits_the_licence() {
    let root = repo_root();
    let manifest = read_toml(&root.join("Cargo.toml"));
    for dir in members(&root, &manifest) {
        let path = dir.join("Cargo.toml");
        let package = &read_toml(&path)["package"];
        assert!(
            package.get("license-file").is_none(),
            "{} sets license-file; members take the licence from the root Cargo.toml",
            path.display()
        );
        match package.get("license") {
            Some(Value::Table(t)) if t.get("workspace") == Some(&Value::Boolean(true)) => {}
            None => panic!(
                "{} has no license key; inheritance is opt-in, so it needs `license.workspace = true`",
                path.display()
            ),
            Some(other) => panic!(
                "{} sets its own license ({other}); members inherit it from the root Cargo.toml",
                path.display()
            ),
        }
    }
}
