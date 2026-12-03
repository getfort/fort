//! Runtime root selection, without mutating process-global environment or cwd.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

use super::resolve;

fn workspace(name: &str) -> PathBuf {
    let root = std::env::temp_dir()
        .join(format!("fort-root-tests-{}", std::process::id()))
        .join(name);
    let _ = fs::remove_dir_all(&root);
    for dir in ["xtask", "crates", "bins", "docs"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"xtask\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("xtask/Cargo.toml"),
        "[package]\nname = \"xtask\"\nversion = \"0.0.0\"\n",
    )
    .unwrap();
    fs::write(root.join("docs/CONTRACTS.md"), "# Fort contracts\n").unwrap();
    root
}

#[test]
fn runtime_hint_selects_its_workspace_instead_of_cwd() {
    let a = workspace("hint-a");
    let b = workspace("hint-b");
    assert_eq!(
        resolve(&a, Some(b.join("xtask").as_os_str())).unwrap(),
        fs::canonicalize(b).unwrap()
    );
}

#[test]
fn direct_root_member_and_nested_source_select_same_workspace() {
    let root = workspace("nested");
    let nested = root.join("crates/example/src/deep");
    fs::create_dir_all(&nested).unwrap();
    fs::write(
        root.join("crates/example/Cargo.toml"),
        "[package]\nname = \"example\"\nversion = \"0.0.0\"\n",
    )
    .unwrap();
    for cwd in [&root, &root.join("xtask"), &nested] {
        assert_eq!(
            resolve(cwd, None).unwrap(),
            fs::canonicalize(&root).unwrap()
        );
    }
}

#[test]
fn invalid_present_hint_never_falls_back_to_valid_cwd() {
    let root = workspace("bad-hint");
    for hint in [
        Path::new(""),
        Path::new("xtask"),
        Path::new("/missing-fort-xtask"),
    ] {
        assert!(resolve(&root, Some(hint.as_os_str())).is_err());
    }
    assert!(resolve(&root, Some(root.as_os_str())).is_err());
}

#[test]
fn foreign_nearest_workspace_is_not_skipped() {
    let root = workspace("boundary");
    let foreign = root.join("nested-workspace");
    fs::create_dir_all(foreign.join("src")).unwrap();
    fs::write(foreign.join("Cargo.toml"), "[workspace]\nmembers=[]\n").unwrap();
    assert!(resolve(&foreign.join("src"), None).is_err());
}

#[test]
fn malformed_or_incomplete_workspace_is_refused() {
    for (name, text) in [
        ("malformed", "[workspace"),
        ("no-member", "[workspace]\nmembers=[]\n"),
        (
            "excluded",
            "[workspace]\nmembers=[\"xtask\"]\nexclude=[\"xtask\"]\n",
        ),
        (
            "not-virtual",
            "[workspace]\nmembers=[\"xtask\"]\n[package]\nname=\"other\"\n",
        ),
    ] {
        let root = workspace(name);
        fs::write(root.join("Cargo.toml"), text).unwrap();
        assert!(resolve(&root, None).is_err(), "{name}");
    }
    let root = workspace("missing-marker");
    fs::remove_file(root.join("docs/CONTRACTS.md")).unwrap();
    assert!(resolve(&root, None).is_err());
    let root = workspace("wrong-package");
    fs::write(root.join("xtask/Cargo.toml"), "[package]\nname=\"other\"\n").unwrap();
    assert!(resolve(&root, None).is_err());
}

#[test]
fn symlinked_invocation_is_canonicalized() {
    let root = workspace("canonical");
    let link = root.with_file_name("canonical-link");
    let _ = fs::remove_file(&link);
    std::os::unix::fs::symlink(&root, &link).unwrap();
    assert_eq!(
        resolve(&link, None).unwrap(),
        fs::canonicalize(&root).unwrap()
    );
    assert_eq!(
        resolve(&root, Some(link.join("xtask").as_os_str())).unwrap(),
        fs::canonicalize(root).unwrap()
    );
}

#[test]
fn explicit_workspace_pointer_must_match_selected_root() {
    let root = workspace("explicit-match");
    let alias = root.with_file_name("explicit-match-alias");
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink(&root, &alias).unwrap();
    let pointer = format!("../../{}", alias.file_name().unwrap().to_str().unwrap());
    fs::write(
        root.join("xtask/Cargo.toml"),
        format!("[package]\nname='xtask'\nversion='0.0.0'\nworkspace={pointer:?}\n"),
    )
    .unwrap();
    for hint in [None, Some(root.join("xtask"))] {
        assert_eq!(
            resolve(&root, hint.as_deref().map(Path::as_os_str)).unwrap(),
            fs::canonicalize(&root).unwrap()
        );
    }
}

#[test]
fn explicit_foreign_workspace_pointer_is_refused() {
    let root = workspace("explicit-foreign-member");
    let other = workspace("explicit-foreign-owner");
    fs::write(
        root.join("xtask/Cargo.toml"),
        format!(
            "[package]\nname='xtask'\nversion='0.0.0'\nworkspace={:?}\n",
            other.to_str().unwrap()
        ),
    )
    .unwrap();
    assert!(resolve(&root, None).is_err());
    assert!(resolve(&other, Some(root.join("xtask").as_os_str())).is_err());
}

#[test]
fn independent_xtask_workspace_is_refused() {
    let root = workspace("local-workspace-owner");
    fs::write(
        root.join("xtask/Cargo.toml"),
        "[package]\nname='xtask'\nversion='0.0.0'\n[workspace]\n",
    )
    .unwrap();
    assert!(resolve(&root, None).is_err());
    assert!(resolve(&root, Some(root.join("xtask").as_os_str())).is_err());
}

#[test]
fn malformed_explicit_workspace_pointer_is_not_missing() {
    for (name, value) in [
        ("number", "42"),
        ("array", "[]"),
        ("boolean", "false"),
        ("empty", "''"),
        ("missing-path", "'../missing-owner'"),
    ] {
        let root = workspace(&format!("bad-workspace-{name}"));
        fs::write(
            root.join("xtask/Cargo.toml"),
            format!("[package]\nname='xtask'\nversion='0.0.0'\nworkspace={value}\n"),
        )
        .unwrap();
        assert!(resolve(&root, None).is_err(), "{name}");
        assert!(
            resolve(&root, Some(root.join("xtask").as_os_str())).is_err(),
            "{name}"
        );
    }
}
