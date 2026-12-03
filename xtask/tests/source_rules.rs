//! The forbidden-symbol and SQL-string rules against `tests/fixtures/source/`, a tree that
//! breaks each rule once (and keeps the allowed forms nearby).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{fixtures, repo_root, strings};
use xtask::report::Finding;
use xtask::source_rules::{check, segments};

fn findings(contract: &str) -> Vec<String> {
    let all: Vec<Finding> = check(&fixtures().join("source")).unwrap();
    strings(&all)
        .into_iter()
        .filter(|f| f.starts_with(&format!("{contract}:")))
        .collect()
}

#[test]
fn check_deps_openshell_only_in_adapter_proto_path() {
    // contract: ARC-001
    assert_eq!(
        findings("ARC-001"),
        [
            "ARC-001: crates/fort-api/build.rs:3: crate fort-api depends on openshell protos (`third_party/openshell`)"
        ]
    );
}

#[test]
fn check_deps_inspect_no_io() {
    // contract: ARC-003
    assert_eq!(
        findings("ARC-003"),
        [
            "ARC-003: crates/fort-warden-inspect/src/grouped.rs:3: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::fs`",
            "ARC-003: crates/fort-warden-inspect/src/grouped.rs:3: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::os::unix::net`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:3: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::fs`",
        ]
    );
}

#[test]
fn check_deps_bins_composition_only() {
    // contract: ARC-004
    assert_eq!(
        findings("ARC-004"),
        [
            "ARC-004: bins/fortd/src/main.rs:4: binary fortd defines a `pub` item; bins contain composition only"
        ]
    );
}

#[test]
fn check_no_sql_strings_outside_store() {
    // contract: ARC-009
    assert_eq!(
        findings("ARC-009"),
        [
            "ARC-009: crates/fort-api/src/lib.rs:5: crate fort-api contains SQL; only fort-store may",
            "ARC-009: crates/fort-api/src/lib.rs:8: crate fort-api contains SQL; only fort-store may",
            "ARC-009: crates/fort-store/src/lib.rs:3: crate fort-store re-exports a database driver (`pub use sqlx::SqlitePool`)",
        ]
    );
}

#[test]
fn check_no_sql_strings_built_in_store_and_allow_confined_to_plugin() {
    // contract: ARC-010
    assert_eq!(
        findings("ARC-010"),
        [
            "ARC-010: crates/fort-api/src/lib.rs:11: crate fort-api allows `allow(clippy::disallowed_methods)`; only fort-store::plugin and the store's maintenance modules may",
            "ARC-010: crates/fort-api/src/old_lint.rs:3: crate fort-api allows `allow(clippy::disallowed_method)`; only fort-store::plugin and the store's maintenance modules may",
            "ARC-010: crates/fort-api/src/old_lint.rs:3: crate fort-api allows `allow(renamed_and_removed_lints)`; only fort-store::plugin and the store's maintenance modules may",
            "ARC-010: crates/fort-config/src/lib.rs:3: crate fort-config allows `allow(warnings)`; only fort-store::plugin and the store's maintenance modules may",
            "ARC-010: crates/fort-store/src/plugins.rs:3: crate fort-store allows `allow(clippy::disallowed_methods)`; only fort-store::plugin and the store's maintenance modules may",
            "ARC-010: crates/fort-store/src/repos/mod.rs:5: SQL built with a formatting macro; use sqlx::query! / query_as!",
        ]
    );
}

#[test]
fn check_deps_reveal_only_in_toolhost_builder() {
    // contract: TLH-014
    assert_eq!(
        findings("TLH-014"),
        [
            "TLH-014: crates/fort-api/src/lib.rs:16: crate fort-api calls `ToolSecrets::reveal`; only fort-toolhost/src/container/builder.rs may"
        ]
    );
}

#[test]
fn check_operator_mcp_forbidden_symbols() {
    // contract: OPM-003 (design/09 §7 opm_001_no_completion_rpc); constants, fields and
    // enum variants that merely name a forbidden word are not calls
    assert_eq!(
        findings("OPM-003"),
        [
            "OPM-003: crates/fort-operator-mcp/src/client.rs:22: crate fort-operator-mcp calls `unlink_slack_user`, which the operator MCP server may not call",
            "OPM-003: crates/fort-operator-mcp/src/client.rs:23: crate fort-operator-mcp names a raw gRPC path (`/fort.v1.`); use the DaemonClient methods",
            "OPM-003: crates/fort-operator-mcp/src/client.rs:5: crate fort-operator-mcp calls `release_agent`, which the operator MCP server may not call",
            "OPM-003: crates/fort-operator-mcp/src/client.rs:7: crate fort-operator-mcp calls `revoke_token`, which the operator MCP server may not call",
        ]
    );
}

#[test]
fn check_operator_mcp_segments_split_camel_and_snake_case() {
    // contract: OPM-003
    assert_eq!(segments("ReleaseAllRequest"), ["release", "all", "request"]);
    assert_eq!(segments("issue_token"), ["issue", "token"]);
    assert_eq!(segments("released_at"), ["released", "at"]);
}

#[test]
fn source_rules_real_workspace_is_clean() {
    // contract: ARC-001, ARC-003, ARC-004, ARC-009, ARC-010, TLH-014, OPM-003
    assert_eq!(strings(&check(&repo_root()).unwrap()), Vec::<String>::new());
}
