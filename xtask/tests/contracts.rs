//! `cargo xtask contracts` over fixture trees: only test contexts cite (task M20a, build-plan §9).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::format_collect,
    clippy::indexing_slicing
)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{repo_root, scratch, write};
use xtask::contracts;

fn tree(name: &str, ids: &[&str], files: &[(&str, &str)]) -> PathBuf {
    let root = scratch(&format!("contracts-{name}"));
    let md: String = ids
        .iter()
        .map(|id| format!("- **{id}** — a rule. *Test:* x.\n"))
        .collect();
    write(&root, "docs/CONTRACTS.md", &md);
    for (path, text) in files {
        write(&root, path, text);
    }
    root
}

fn missing(root: &Path) -> Vec<String> {
    contracts::report(root).unwrap().0
}

const BASE: [(&str, &str); 3] = [
    ("tests/a.rs", "// contract: X-001\n#[test]\nfn a() {}\n"),
    (
        "crates/k/src/lib.rs",
        "pub fn f() {}\n#[cfg(test)]\nmod tests {\n    // contract: X-002, X-003\n    #[test]\n    fn x_004_works() {}\n}\n",
    ),
    (
        "crates/k/test_probe.py",
        "# contract: X-005\ndef test_x():\n    pass\n",
    ),
];

#[test]
fn contracts_every_id_cited() {
    let ids = [
        "X-001", "X-002", "X-003", "X-004", "X-005", "X-006", "A2A-001", "ARC-018",
    ];
    let root = tree("every", &ids, &BASE);
    assert_eq!(missing(&root), ["X-006"]);
    assert!(!contracts::run(&root).unwrap());
    write(&root, "tests/b.rs", "// contract: X-006 → X-099\n");
    assert!(contracts::run(&root).unwrap());
    assert_eq!(
        contracts::report(&root).unwrap().1,
        ["X-099"],
        "an unknown ID is only a warning"
    );
}

#[test]
fn contracts_production_citation_not_counted() {
    let prod = "// contract: X-001, X-007\npub fn p() {}\npub fn x_008_helper() {}\n#[cfg(test)]\nmod t {\n    #[test]\n    fn ok() {}\n}\n// contract: X-010\n";
    let mut files = BASE.to_vec();
    files.extend([
        ("crates/k/src/prod.rs", prod),
        ("crates/k/probe.py", "# contract: X-009\n"),
        ("examples/k/run.sh", "# contract: X-011\n"),
        ("examples/k/lint_image.sh", "#!/bin/sh\n# contract: X-012\n"),
    ]);
    let ids = [
        "X-001", "X-002", "X-003", "X-004", "X-005", "X-007", "X-008", "X-009", "X-010", "X-011",
        "X-012",
    ];
    let root = tree("production", &ids, &files);
    // A CI lint script (`lint_*.sh`) counts; any other shell script doesn't.
    assert_eq!(
        missing(&root),
        ["X-007", "X-008", "X-009", "X-010", "X-011"]
    );
    fs::remove_file(root.join("tests/a.rs")).unwrap();
    assert_eq!(
        missing(&root),
        ["X-001", "X-007", "X-008", "X-009", "X-010", "X-011"]
    );
}

#[test]
fn contracts_external_test_module_counted() {
    let files = [
        (
            "crates/m/src/lib.rs",
            "mod render;\nmod compile;\n#[cfg(test)]\n#[path = \"self_test.rs\"]\nmod self_test;\n",
        ),
        ("crates/m/src/render/mod.rs", "#[cfg(test)]\nmod tests;\n"),
        (
            "crates/m/src/render/tests.rs",
            "// contract: X-011\n#[test]\nfn x_012_renders() {}\n",
        ),
        ("crates/m/src/compile.rs", "#[cfg(test)]\nmod props;\n"),
        ("crates/m/src/compile/props.rs", "// contract: X-013\n"),
        ("crates/m/src/self_test.rs", "// contract: X-014\n"),
        (
            "crates/n/src/lib.rs",
            "mod plain;\n#[cfg(any(test, feature = \"x\"))]\nmod anyx;\n",
        ),
        ("crates/n/src/plain.rs", "// contract: X-015\n"),
        ("crates/n/src/anyx.rs", "// contract: X-016\n"),
    ];
    let ids = ["X-011", "X-012", "X-013", "X-014", "X-015", "X-016"];
    let root = tree("external", &ids, &files);
    assert_eq!(missing(&root), ["X-015", "X-016"]);
    write(&root, "crates/e/src/lib.rs", "#[cfg(test)]\nmod gone;\n");
    let err = contracts::report(&root).unwrap_err().to_string();
    assert!(err.contains("mod gone;"), "{err}");
}

#[test]
fn contracts_e2e_step_tag_counted() {
    let step = "// contract: X-017\npub fn e2e_x_017_step() {}\npub fn x_018_step() {}\n#[ignore]\n#[tokio::test]\nasync fn e2e_enforcement() {\n    e2e_x_017_step();\n}\n";
    let root = tree(
        "e2e",
        &["X-017", "X-018"],
        &[("tests/e2e/enforcement/steps/x.rs", step)],
    );
    assert_eq!(
        missing(&root),
        ["X-018"],
        "a step fn's name alone is not a test"
    );
}

#[test]
fn contracts_exclusions_match_build_plan() {
    let plan = fs::read_to_string(repo_root().join("docs/build-plan.md")).unwrap();
    let mut expect: Vec<String> = contracts::EXCLUDED_PREFIXES
        .iter()
        .chain(contracts::EXCLUDED_IDS.iter())
        .map(|s| (*s).to_owned())
        .collect();
    expect.sort();
    assert_eq!(contracts::plan_exclusions(&plan), expect);
    assert!(contracts::excluded("CON-004") && contracts::excluded("SRE-008"));
    assert!(!contracts::excluded("SRE-001"));
    let ids = contracts::ids(&fs::read_to_string(repo_root().join("docs/CONTRACTS.md")).unwrap());
    assert!(ids.len() > 200 && ids.contains(&"OPS-006".to_owned()));
}
