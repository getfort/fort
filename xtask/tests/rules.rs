//! The rule tables themselves, the generated clippy config, the store public-API denylist
//! and the stub subcommands.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::BTreeSet;

use common::repo_root;
use xtask::report::XtaskError;
use xtask::rules::clippy::{
    INSPECT_DISALLOWED_TYPES, WORKSPACE_DISALLOWED_METHODS, WORKSPACE_DISALLOWED_TYPES,
};
use xtask::rules::{CRATE_TABLE, FEATURE_EDGES, TESTKIT};
use xtask::tools::{clippy_config, public_api_findings};

fn order(name: &str) -> u8 {
    CRATE_TABLE
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("{name} not in table"))
        .order
}

#[test]
fn check_deps_table_has_one_declared_order() {
    // contract: ARC-017 (R78: every edge goes to a strictly lower order)
    for row in CRATE_TABLE {
        for dep in row.may_depend_on {
            assert!(
                order(dep) < row.order,
                "{} (order {}) -> {dep} (order {})",
                row.name,
                row.order,
                order(dep)
            );
        }
    }
    for rule in FEATURE_EDGES {
        let row = CRATE_TABLE.iter().find(|r| r.name == rule.from).unwrap();
        assert!(
            row.may_depend_on.contains(&rule.to),
            "{} -> {}",
            rule.from,
            rule.to
        );
    }
}

#[test]
fn check_deps_table_rows_for_fortd_and_testkit() {
    // contract: ARC-017 (fortd: every crate of order <= 4 except operator-mcp; testkit: any of order <= 4)
    let up_to_4: BTreeSet<&str> = CRATE_TABLE
        .iter()
        .filter(|r| r.order <= 4)
        .map(|r| r.name)
        .collect();
    let fortd: BTreeSet<&str> = CRATE_TABLE
        .iter()
        .find(|r| r.name == "fortd")
        .unwrap()
        .may_depend_on
        .iter()
        .copied()
        .collect();
    let mut expected = up_to_4.clone();
    expected.remove("fort-operator-mcp");
    assert_eq!(fortd, expected);
    let testkit: BTreeSet<&str> = CRATE_TABLE
        .iter()
        .find(|r| r.name == TESTKIT)
        .unwrap()
        .may_depend_on
        .iter()
        .copied()
        .collect();
    assert_eq!(testkit, up_to_4);
}

#[test]
fn check_deps_table_covers_every_member() {
    // contract: ARC-017
    let members: BTreeSet<String> = std::fs::read_dir(repo_root().join("crates"))
        .unwrap()
        .chain(std::fs::read_dir(repo_root().join("bins")).unwrap())
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    let table: BTreeSet<String> = CRATE_TABLE.iter().map(|r| r.name.to_owned()).collect();
    assert_eq!(members, table);
}

#[test]
fn arc_010_clippy_config_merges_disallowed_rules() {
    // contract: ARC-010, ARC-003 (generated config keeps the thresholds of clippy.toml)
    let base = "too-many-lines-threshold = 60\n";
    let text = clippy_config(base, WORKSPACE_DISALLOWED_METHODS, INSPECT_DISALLOWED_TYPES).unwrap();
    let parsed: toml::Table = text.parse().unwrap();
    assert_eq!(parsed["too-many-lines-threshold"].as_integer(), Some(60));
    let methods = parsed["disallowed-methods"].as_array().unwrap();
    assert!(
        methods
            .iter()
            .any(|m| m["path"].as_str() == Some("sqlx::query"))
    );
    let types = parsed["disallowed-types"].as_array().unwrap();
    assert!(
        types
            .iter()
            .any(|t| t["path"].as_str() == Some("std::fs::File"))
    );
    let with_existing = "disallowed-types = [{ path = \"a::B\" }]\n";
    let text = clippy_config(with_existing, &[], WORKSPACE_DISALLOWED_TYPES).unwrap();
    let parsed: toml::Table = text.parse().unwrap();
    assert_eq!(
        parsed["disallowed-types"].as_array().unwrap().len(),
        1 + WORKSPACE_DISALLOWED_TYPES.len()
    );
}

#[test]
fn arc_014_no_driver_types() {
    // contract: ARC-009, ARC-014 (`cargo public-api -p fort-store` denylist)
    let listing = "pub mod fort_store\npub mod fort_store::sqlite\n\
        pub fn fort_store::sqlite::open(path: &std::path::Path) -> sqlx::SqlitePool\n\
        pub struct fort_store::types::RowidCursor\n\
        pub fn fort_store::repos::AgentRepo::begin_transaction(&self)\n\
        pub enum fort_store::error::StoreError\n\
        impl core::convert::From<libsqlite3_sys::Error> for fort_store::error::StoreError\n";
    let found: Vec<String> = public_api_findings("fort-store", listing)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(found.len(), 4, "{found:#?}");
    assert!(
        found
            .iter()
            .all(|f| f.starts_with("ARC-009: public API of fort-store names `"))
    );
    assert!(found[0].contains("`sqlx::`"));
    assert!(found[1].contains("`rowid`"));
    assert!(found[2].contains("`transaction`"));
    assert!(found[3].contains("`libsqlite3_sys::`"));
}

#[test]
fn a_stub_subcommand_names_its_task() {
    // `vectors` (M03c), `e2e` (M18a) and `release` (M20a) are all implemented, so no command is a
    // stub today; this keeps the message a future stub prints.
    let err = XtaskError::NotImplemented {
        command: "example",
        task: "M99z",
    };
    assert_eq!(
        err.to_string(),
        "`example` is not yet implemented (task M99z)"
    );
}
