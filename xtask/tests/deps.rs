//! `check-deps` against the workspace fixtures of `tests/fixtures/deps/` and the real
//! workspace.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{deps_fixture, deps_fixture_in, repo_root, scratch, strings, write};
use xtask::deps::{check_deps, manifests};

fn assert_fixture(name: &str) {
    let fixture = deps_fixture(name);
    let found = check_deps(&fixture.root, false).unwrap();
    assert_eq!(strings(&found), fixture.expect, "fixture {name}");
}

#[test]
fn check_deps_graph_matches_table_clean_fixture() {
    // contract: ARC-017
    assert_fixture("clean");
}

#[test]
fn check_deps_graph_matches_table_store_to_toolhost() {
    // contract: ARC-017 (the round-3 cycle)
    assert_fixture("store_to_toolhost");
}

#[test]
fn check_deps_graph_matches_table_reconciler_to_api() {
    // contract: ARC-017
    assert_fixture("reconciler_to_api");
}

#[test]
fn check_deps_graph_matches_table_openshell_to_warden_policy() {
    // contract: ARC-017 (build dependencies count)
    assert_fixture("openshell_to_warden_policy");
}

#[test]
fn check_deps_graph_matches_table_testkit_dev_only() {
    // contract: ARC-017
    assert_fixture("testkit_normal_dep");
}

#[test]
fn check_deps_graph_matches_table_unknown_crate() {
    // contract: ARC-017
    assert_fixture("unknown_crate");
}

#[test]
fn check_deps_graph_matches_table_no_product_dep_on_tooling() {
    // contract: ARC-017
    assert_fixture("depends_on_xtask");
}

#[test]
fn check_deps_graph_matches_table_verify_only_has_no_store_edge() {
    // contract: ARC-017
    assert_fixture("ledger_verify_only_store");
}

#[test]
fn check_deps_graph_matches_table_cli_openshell_features() {
    // contract: ARC-017
    assert_fixture("cli_openshell_features");
}

#[test]
fn check_deps_graph_matches_table_features_as_built() {
    // contract: ARC-017
    assert_fixture("operator_mcp_ledger_default");
}

#[test]
fn check_deps_core_has_no_workspace_deps() {
    // contract: ARC-001, ARC-017 (R69)
    assert_fixture("core_workspace_dep");
}

#[test]
fn check_deps_core_has_no_workspace_dev_deps() {
    // contract: ARC-017 (R69)
    assert_fixture("core_dev_testkit");
}

#[test]
fn check_deps_graph_matches_table_all_features_build() {
    // contract: ARC-017
    assert_fixture("cli_optional_feature");
}

#[test]
fn check_deps_openshell_only_in_adapter() {
    // contract: ARC-001
    assert_fixture("api_openshell_protos");
}

#[test]
fn check_deps_testkit_fakes_may_use_non_contract_crates() {
    // contract: ARC-017, ARC-001
    assert_fixture("testkit_fakes");
}

#[test]
fn check_deps_cedar_only_in_warden_cedar() {
    // contract: ARC-002 (dev-dependencies count)
    assert_fixture("api_cedar");
}

#[test]
fn check_deps_sqlx_only_in_store() {
    // contract: ARC-009
    assert_fixture("api_sqlx");
}

#[test]
fn check_deps_inspect_no_io_closure() {
    // contract: ARC-003
    assert_fixture("inspect_tokio");
}

#[test]
fn check_deps_inspect_no_io_target_specific() {
    // contract: ARC-003
    assert_fixture("inspect_sqlx");
}

#[test]
fn check_deps_versions_pinned_once() {
    // contract: ARC-005
    assert_fixture("unpinned_dep");
}

#[test]
fn check_deps_lints_inherited() {
    // contract: ARC-010
    assert_fixture("lints_not_inherited");
}

#[test]
fn check_deps_test_support_clean_dev_only() {
    // contract: TLH-014 (the real pattern: dev-dependencies only, an unshipped forward)
    assert_fixture("tlh_014_dev_only");
}

#[test]
fn check_deps_test_support_refused_normal_dep() {
    // contract: TLH-014
    assert_fixture("tlh_014_normal_dep");
}

#[test]
fn check_deps_test_support_refused_build_dep() {
    // contract: TLH-014
    assert_fixture("tlh_014_build_dep");
}

#[test]
fn check_deps_test_support_refused_target_dep() {
    // contract: TLH-014
    assert_fixture("tlh_014_target_dep");
}

#[test]
fn check_deps_test_support_refused_via_feature() {
    // contract: TLH-014
    assert_fixture("tlh_014_via_feature");
}

#[test]
fn check_deps_test_support_refused_via_default() {
    // contract: TLH-014
    assert_fixture("tlh_014_via_default");
}

#[test]
fn check_deps_test_support_refused_weak_forward() {
    // contract: TLH-014 (`dep?/test-support` on an optional dependency another feature turns on)
    assert_fixture("tlh_014_weak_forward");
}

#[test]
fn check_deps_test_support_refused_through_chain() {
    // contract: TLH-014 (the finding names the two-hop path)
    assert_fixture("tlh_014_chain");
}

#[test]
fn check_deps_test_support_refused_forwarded_through_test_support() {
    // contract: TLH-014 (a forward named `test-support` that a production dependent turns on)
    assert_fixture("tlh_014_forward_named");
}

#[test]
fn check_deps_test_support_refused_forwarded_other_name() {
    // contract: TLH-014 (a forward under another name is refused at its source)
    assert_fixture("tlh_014_forward_other");
}

#[test]
fn check_deps_test_support_generic_other_crate() {
    // contract: TLH-014 (any workspace crate's `test-support`, not only fort-toolhost's)
    assert_fixture("tlh_014_other_crate");
}

#[test]
fn check_deps_real_workspace_is_clean() {
    // contract: ARC-001, ARC-002, ARC-003, ARC-004, ARC-005, ARC-009, ARC-010, ARC-017, TLH-014, OPM-003
    let found = check_deps(&repo_root(), true).unwrap();
    assert_eq!(strings(&found), Vec::<String>::new());
}

#[test]
fn arc_008_bypass_crate_root_outside_crate() {
    // contract: ARC-008
    assert_fixture("lib_path_outside");
}

/// One contract's findings of a fixture, as found and as expected.
fn fixture_contract(name: &str, contract: &str) -> (Vec<String>, Vec<String>) {
    let fixture = deps_fixture_in(name, &format!("deps-{name}-{contract}"));
    let keep = |f: &String| f.starts_with(&format!("{contract}:"));
    let found = strings(&check_deps(&fixture.root, false).unwrap());
    (
        found.into_iter().filter(keep).collect(),
        fixture.expect.into_iter().filter(keep).collect(),
    )
}

#[test]
fn arc_001_bypass_vendored_shim() {
    // contract: ARC-001 (OpenShell protos through a re-exporting crate, target-specific)
    let (found, expect) = fixture_contract("vendored_shim", "ARC-001");
    assert_eq!(found, expect);
}

#[test]
fn arc_002_bypass_vendored_shim() {
    // contract: ARC-002 (cedar-policy as a build dependency of a re-exporting crate)
    let (found, expect) = fixture_contract("vendored_shim", "ARC-002");
    assert_eq!(found, expect);
}

#[test]
fn arc_009_bypass_vendored_shim() {
    // contract: ARC-009, ARC-005 (sqlx through a re-exporting crate outside the workspace)
    assert_fixture("vendored_shim");
}

#[test]
fn arc_017_bypass_member_outside_product_dirs() {
    // contract: ARC-017 (a member the source rules would not scan)
    let root = scratch("deps-bypass-member-dir");
    write(
        &root,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"extra/*\"]\n\n[workspace.package]\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
    );
    write(
        &root,
        "extra/fort-api/Cargo.toml",
        "[package]\nname = \"fort-api\"\nversion.workspace = true\nedition.workspace = true\n\n[lints]\nworkspace = true\n",
    );
    write(&root, "extra/fort-api/src/lib.rs", "");
    assert_eq!(
        strings(&check_deps(&root, false).unwrap()),
        [
            "ARC-017: crate fort-api lives at `extra/fort-api`; product crates live in crates/ or bins/, where the source rules scan them"
        ]
    );
}

#[test]
fn arc_005_bypass_root_overrides() {
    // contract: ARC-005, ARC-017
    let manifest: toml::Table = r#"
[workspace]
members = ["crates/*"]
exclude = ["vendor"]

[workspace.dependencies]
fort-core = { path = "crates/fort-core" }
dbshim = { path = "vendor/dbshim" }

[patch.crates-io]
sqlx = { path = "vendor/sqlx" }

[replace]
"cedar-policy:4.14.0" = { path = "vendor/cedar" }
"#
    .parse()
    .unwrap();
    let is_member = |path: &str| path == "crates/fort-core";
    assert_eq!(
        strings(&manifests::root("Cargo.toml", &manifest, &is_member)),
        [
            "ARC-005: Cargo.toml: [workspace.dependencies] `dbshim` is a path to `vendor/dbshim`, which is not a workspace member (external crates come from crates.io)",
            "ARC-005: Cargo.toml: `[patch]` is not allowed (it would replace a pinned crate)",
            "ARC-005: Cargo.toml: `[replace]` is not allowed (it would replace a pinned crate)",
            "ARC-017: Cargo.toml: `[workspace] exclude` is not allowed (every crate in the tree is a member, checked against the table)",
        ]
    );
}

#[test]
fn arc_010_bypass_lint_spellings() {
    // contract: ARC-010 (`disallowed-methods` and `"clippy::all"` name the protected lints)
    let manifest: toml::Table = "[workspace]\nmembers = []\n\n[workspace.lints.clippy]\ndisallowed-methods = \"allow\"\n\"clippy::all\" = \"allow\"\n"
        .parse()
        .unwrap();
    assert_eq!(
        strings(&manifests::root("Cargo.toml", &manifest, &|_| true)),
        [
            "ARC-010: Cargo.toml: [workspace.lints.clippy] may not set `all`; the disallowed-* rules rely on it",
            "ARC-010: Cargo.toml: [workspace.lints.clippy] may not set `disallowed_methods`; the disallowed-* rules rely on it",
        ]
    );
}
