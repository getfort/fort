//! `cargo xtask console …`: the version pins and when `cargo xtask check` runs the console step.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{repo_root, scratch, strings, write};
use xtask::cmd;
use xtask::console::changed;
use xtask::console::versions::{NODE, PNPM, version_findings};

const PACKAGE: &str = r#"{"packageManager": "pnpm@10.28.0", "engines": {"node": "22.23.4"}}"#;

#[test]
fn exact_versions_required() {
    assert_eq!(NODE, "22.23.4");
    assert_eq!(PNPM, "10.28.0");
    assert!(version_findings(Some("v22.23.4\n"), Some("10.28.0\n"), PACKAGE).is_empty());
    assert_eq!(
        strings(&version_findings(
            Some("v22.23.5"),
            Some("10.28.1"),
            PACKAGE
        )),
        [
            "CONSOLE: node v22.23.5 found; the console needs exactly v22.23.4 (console/README.md)",
            "CONSOLE: pnpm 10.28.1 found; the console needs exactly 10.28.0 (console/README.md)",
        ]
    );
    assert_eq!(
        strings(&version_findings(None, None, PACKAGE)),
        [
            "CONSOLE: node not found; install exactly v22.23.4 (console/README.md)",
            "CONSOLE: pnpm not found; install exactly 10.28.0 (console/README.md)",
        ]
    );
    let drifted = r#"{"packageManager": "pnpm@10.30.0", "engines": {"node": ">=22"}}"#;
    assert_eq!(
        strings(&version_findings(
            Some("v22.23.4"),
            Some("10.28.0"),
            drifted
        )),
        [
            "CONSOLE: console/package.json engines.node is \">=22\"; it must be \"22.23.4\" (xtask/src/console/versions.rs)",
            "CONSOLE: console/package.json packageManager is \"pnpm@10.30.0\"; it must be \"pnpm@10.28.0\" (xtask/src/console/versions.rs)",
        ]
    );
}

#[test]
fn real_package_json_matches_pins() {
    let package = std::fs::read_to_string(repo_root().join("console/package.json")).unwrap();
    assert!(version_findings(Some("v22.23.4"), Some("10.28.0"), &package).is_empty());
}

#[test]
fn console_step_runs_only_when_console_or_proto_changed() {
    let root = scratch("console-changed");
    let git = |args: &[&str]| {
        assert!(
            cmd::status(cmd::git(&root).args(args)).unwrap(),
            "git {args:?}"
        );
    };
    git(&["init", "-q", "-b", "main"]);
    git(&[
        "-c",
        "user.email=t@t",
        "-c",
        "user.name=t",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "base",
    ]);
    // A missing baseline ref counts as changed (fail closed).
    assert!(changed(&root, "origin/does-not-exist").unwrap());
    assert!(!changed(&root, "main").unwrap());
    write(&root, "crates/x/src/lib.rs", "\n");
    assert!(!changed(&root, "main").unwrap());
    write(&root, "proto/fort/v1/a.proto", "\n"); // untracked
    assert!(changed(&root, "main").unwrap());
    std::fs::remove_dir_all(root.join("proto")).unwrap();
    // A change to the console checks themselves runs them too.
    write(&root, "xtask/src/console/licences.rs", "\n");
    assert!(changed(&root, "main").unwrap());
    std::fs::remove_dir_all(root.join("xtask")).unwrap();
    assert!(!changed(&root, "main").unwrap());
    write(&root, "console/src/a.ts", "\n");
    git(&["add", "console"]); // staged
    assert!(changed(&root, "main").unwrap());
}
