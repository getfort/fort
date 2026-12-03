//! `check-size` (ARC-008). The 400/401/500/501-line fixtures are generated into a scratch
//! tree (with blank and comment lines that must not count) rather than committed.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fmt::Write as _;

use common::{repo_root, scratch, strings, write};
use xtask::size::{check_size, counted_lines, tracked_in_skipped};

/// A Rust file with exactly `n` counted lines, padded with lines that do not count.
fn file_with(n: usize) -> String {
    let mut out = String::from("//! Module doc.\n\n/* A block\n   comment. */\n");
    for i in 0..n {
        let _ = writeln!(
            out,
            "pub const C{i}: u32 = {i}; // trailing comment still counts"
        );
        if i % 7 == 0 {
            out.push_str("\n    // a comment line\n/// a doc line\n");
        }
    }
    out
}

#[test]
fn check_size_counts_non_blank_non_comment() {
    // contract: ARC-008
    assert_eq!(counted_lines(&file_with(3)), 3);
    let tricky = "let s = \"\n// inside a string\n\";\n/* outer /* nested */ still comment */\nlet c = '\"'; // a quote char\n";
    assert_eq!(counted_lines(tricky), 4);
    let raw = "let r = r#\"\n/* not a comment */\n\"#;\n";
    assert_eq!(counted_lines(raw), 3);
}

#[test]
fn check_size_limits_400_401_500_501() {
    // contract: ARC-008
    let root = scratch("size-limits");
    for n in [400, 401, 500, 501] {
        write(&root, &format!("crates/fort-x/src/f{n}.rs"), &file_with(n));
    }
    let report = check_size(&root).unwrap();
    assert_eq!(
        strings(&report.findings),
        [
            "ARC-008: crates/fort-x/src/f501.rs: 501 counted lines (limit 500; split by responsibility)"
        ]
    );
    assert_eq!(
        report.warnings,
        [
            "crates/fort-x/src/f401.rs: 401 counted lines (aim for 400)",
            "crates/fort-x/src/f500.rs: 500 counted lines (aim for 400)",
        ]
    );
}

#[test]
fn check_size_exempts_only_test_fixtures() {
    // contract: ARC-008
    let root = scratch("size-exempt");
    let big = file_with(501);
    for rel in [
        "xtask/tests/fixtures/size/big.rs",
        "crates/fort-store/tests/fixtures/big.rs",
        "target/debug/build/out/big.rs",
        ".claude/worktrees/x/big.rs",
    ] {
        write(&root, rel, &big);
    }
    // A file named like an exempt directory, and code under a vectors directory, still count.
    write(&root, "crates/fort-x/src/fixtures.rs", &big);
    write(&root, "xtask/src/vectors/mod.rs", &big);
    let report = check_size(&root).unwrap();
    assert_eq!(
        strings(&report.findings),
        [
            "ARC-008: crates/fort-x/src/fixtures.rs: 501 counted lines (limit 500; split by responsibility)",
            "ARC-008: xtask/src/vectors/mod.rs: 501 counted lines (limit 500; split by responsibility)",
        ]
    );
}

#[test]
fn arc_008_bypass_generated_and_fixtures_in_src() {
    // contract: ARC-008 (a `generated`, `fixtures` or `migrations` folder in src is code)
    let root = scratch("size-bypass-exempt-dirs");
    let big = file_with(700);
    for rel in [
        "crates/fort-api/src/generated/logic.rs",
        "crates/fort-api/src/fixtures/more.rs",
        "crates/fort-api/src/tests/fixtures/deep.rs",
        "crates/fort-store/migrations/state/helper.rs",
    ] {
        write(&root, rel, &big);
    }
    let report = check_size(&root).unwrap();
    assert_eq!(
        strings(&report.findings),
        [
            "ARC-008: crates/fort-api/src/fixtures/more.rs: 700 counted lines (limit 500; split by responsibility)",
            "ARC-008: crates/fort-api/src/generated/logic.rs: 700 counted lines (limit 500; split by responsibility)",
            "ARC-008: crates/fort-api/src/tests/fixtures/deep.rs: 700 counted lines (limit 500; split by responsibility)",
            "ARC-008: crates/fort-store/migrations/state/helper.rs: 700 counted lines (limit 500; split by responsibility)",
        ]
    );
}

#[test]
fn arc_008_bypass_target_dir_in_src() {
    // contract: ARC-008 (only the repository root's target/ and hidden directories are skipped)
    let root = scratch("size-bypass-dirs");
    let big = file_with(501);
    for rel in [
        "crates/fort-operator-mcp/src/target/mod.rs",
        "crates/fort-api/src/.hid/mod.rs",
        "crates/fort-api/src/node_modules/x.rs",
    ] {
        write(&root, rel, &big);
    }
    let report = check_size(&root).unwrap();
    assert_eq!(
        strings(&report.findings),
        [
            "ARC-008: crates/fort-api/src/.hid/mod.rs: 501 counted lines (limit 500; split by responsibility)",
            "ARC-008: crates/fort-api/src/node_modules/x.rs: 501 counted lines (limit 500; split by responsibility)",
            "ARC-008: crates/fort-operator-mcp/src/target/mod.rs: 501 counted lines (limit 500; split by responsibility)",
        ]
    );
}

#[test]
fn arc_008_bypass_symlink_is_an_error() {
    // contract: ARC-008 (a link would hide what it points at)
    let root = scratch("size-bypass-symlink");
    write(&root, "elsewhere/big.rs", &file_with(501));
    std::fs::create_dir_all(root.join("crates/fort-api/src")).unwrap();
    std::os::unix::fs::symlink(
        root.join("elsewhere/big.rs"),
        root.join("crates/fort-api/src/big.rs"),
    )
    .unwrap();
    let err = check_size(&root).unwrap_err().to_string();
    assert!(err.contains("symbolic links are not allowed"), "{err}");
}

#[test]
fn check_size_real_workspace_is_clean() {
    // contract: ARC-008
    assert_eq!(
        strings(&check_size(&repo_root()).unwrap().findings),
        Vec::<String>::new()
    );
}

#[test]
fn arc_008_console_node_modules_skipped_but_not_elsewhere() {
    // contract: ARC-008 (only the exact path console/node_modules is skipped, M22c)
    let root = scratch("size-console-node-modules");
    let big = file_with(501);
    write(&root, "console/node_modules/pkg/big.rs", &big);
    write(&root, "crates/fort-api/src/node_modules/x.rs", &big);
    write(&root, "console/src/node_modules/y.rs", &big);
    std::os::unix::fs::symlink(
        root.join("console/node_modules/pkg"),
        root.join("console/node_modules/link"),
    )
    .unwrap();
    let report = check_size(&root).unwrap();
    assert_eq!(
        strings(&report.findings),
        [
            "ARC-008: console/src/node_modules/y.rs: 501 counted lines (limit 500; split by responsibility)",
            "ARC-008: crates/fort-api/src/node_modules/x.rs: 501 counted lines (limit 500; split by responsibility)",
        ]
    );
}

#[test]
fn arc_008_tracked_file_in_skipped_path_fails() {
    // contract: ARC-008 (the skip cannot hide committed code)
    let root = scratch("size-tracked-skipped");
    let git = |args: &[&str]| {
        assert!(
            xtask::cmd::status(xtask::cmd::git(&root).args(args)).unwrap(),
            "git {args:?}"
        );
    };
    git(&["init", "-q"]);
    assert!(tracked_in_skipped(&root).unwrap().is_empty());
    write(&root, "console/node_modules/evil.rs", "fn main() {}\n");
    git(&["add", "-f", "console/node_modules/evil.rs"]);
    assert_eq!(
        strings(&tracked_in_skipped(&root).unwrap()),
        [
            "ARC-008: console/node_modules/evil.rs: tracked file in a directory the CI rules skip; remove it from git"
        ]
    );
}
