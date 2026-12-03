//! The bypasses of `cargo xtask check` found by the 2026-10-24 retroactive review (build-plan
//! M01o): each tree under `tests/fixtures/bypass/` once passed with exit 0 and now fails with a
//! message naming its contract.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{fixtures, scratch, strings, write};
use xtask::cmd;
use xtask::deps::manifests::cargo_config;
use xtask::rules::clippy::WORKSPACE_DISALLOWED_METHODS;
use xtask::source_rules::check;
use xtask::tools::{clippy_config, clippy_run};

fn source(case: &str) -> Vec<String> {
    strings(&check(&fixtures().join("bypass").join(case)).unwrap())
}

#[test]
fn arc_008_bypass_target_dir_in_src() {
    // contract: ARC-008, ARC-009, ARC-010, TLH-014, OPM-003
    let path = "crates/fort-operator-mcp/src/target/mod.rs";
    assert_eq!(
        source("target_dir"),
        [
            format!("ARC-009: {path}:7: crate fort-operator-mcp contains SQL; only fort-store may"),
            format!(
                "ARC-010: {path}:3: crate fort-operator-mcp allows `allow(clippy::disallowed_methods)`; only fort-store::plugin and the store's maintenance modules may"
            ),
            format!(
                "OPM-003: {path}:5: crate fort-operator-mcp calls `release_all`, which the operator MCP server may not call"
            ),
            format!(
                "TLH-014: {path}:6: crate fort-operator-mcp calls `ToolSecrets::reveal`; only fort-toolhost/src/container/builder.rs may"
            ),
        ]
    );
}

#[test]
fn arc_008_bypass_include_and_path() {
    // contract: ARC-008, TLH-014
    let lib = "crates/fort-api/src/lib.rs";
    let code = "must take a string literal naming a `.rs` file at or below this file's directory, where the CI rules scan it";
    let data = "must take a string literal naming one of the data files listed in xtask/src/rules/source.rs (INCLUDE_DATA), where the CI rules scan it";
    let path =
        "must name a `.rs` file at or below this file's directory, where the CI rules scan it";
    assert_eq!(
        source("reach"),
        [
            format!("ARC-008: {lib}:12: `include!` {code}"),
            format!("ARC-008: {lib}:14: `include_str!` {data}"),
            format!("ARC-008: {lib}:16: `include_str!` {data}"),
            format!("ARC-008: {lib}:20: `include!` {code}"),
            format!("ARC-008: {lib}:24: `include_str!` {data}"),
            format!("ARC-008: {lib}:6: `#[path = \"../../../third_party/out.rs\"]` {path}"),
            format!("ARC-008: {lib}:9: `#[path = \"sub/../sneaky.rs\"]` {path}"),
            "TLH-014: crates/fort-api/src/.hid/mod.rs:4: crate fort-api calls `ToolSecrets::reveal`; only fort-toolhost/src/container/builder.rs may".to_owned(),
        ]
    );
}

#[test]
fn arc_010_bypass_cargo_config_env() {
    // contract: ARC-010 (a forced `[env]` entry outranked the environment variable xtask set)
    let root = scratch("bypass-cargo-config");
    let package = |name: &str| {
        format!("[package]\nname = \"{name}\"\nversion = \"0.0.0\"\nedition = \"2024\"\n")
    };
    write(
        &root,
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"api\"]\nexclude = [\"sqlx\"]\n",
    );
    write(&root, "sqlx/Cargo.toml", &package("sqlx"));
    write(
        &root,
        "sqlx/src/lib.rs",
        "//! Stand-in.\npub fn query(_: &str) {}\n",
    );
    let api = format!(
        "{}\n[dependencies]\nsqlx = {{ path = \"../sqlx\" }}\n",
        package("api")
    );
    write(&root, "api/Cargo.toml", &api);
    write(
        &root,
        "api/src/lib.rs",
        "//! A non-macro query.\npub fn run() {\n    sqlx::query(\"DELETE FROM t\");\n}\n",
    );
    write(
        &root,
        ".cargo/config.toml",
        "[env]\nCLIPPY_CONF_DIR = { value = \"\", force = true, relative = true }\n",
    );
    let config = clippy_config("", WORKSPACE_DISALLOWED_METHODS, &[]).unwrap();
    write(&root, "conf/clippy.toml", &config);
    let conf = root.join("conf");
    assert!(cmd::status(cmd::cargo().current_dir(&root).arg("generate-lockfile")).unwrap());
    // The bypass: with the config only in the environment, clippy reads another clippy.toml.
    let mut env_only = cmd::cargo();
    env_only
        .current_dir(&root)
        .args(["clippy", "--locked", "--", "-D", "warnings"])
        .env("CLIPPY_CONF_DIR", &conf);
    assert!(cmd::status(&mut env_only).unwrap());
    assert!(!clippy_run(&root, &conf, &["--workspace"]).unwrap());
    assert_eq!(
        strings(&cargo_config(&root).unwrap()),
        [
            "ARC-010: .cargo/config.toml: may contain only `[alias] xtask = \"run --package xtask --\"`; found `env`"
        ]
    );
}

#[test]
fn arc_010_bypass_cargo_config_alias_and_legacy_file() {
    // contract: ARC-010
    let root = scratch("bypass-cargo-alias");
    write(
        &root,
        ".cargo/config.toml",
        "[alias]\nxtask = \"run --package evil --\"\n\n[build]\nrustflags = [\"--cap-lints=allow\"]\n",
    );
    write(
        &root,
        ".cargo/config",
        "[target.x86_64-unknown-linux-gnu]\nrunner = \"true\"\n",
    );
    let only = "may contain only `[alias] xtask = \"run --package xtask --\"`";
    assert_eq!(
        strings(&cargo_config(&root).unwrap()),
        [
            format!("ARC-010: .cargo/config.toml: {only}; found `alias`"),
            format!("ARC-010: .cargo/config.toml: {only}; found `build`"),
            format!("ARC-010: .cargo/config: {only}; remove this file"),
        ]
    );
}

#[test]
fn arc_010_real_cargo_config_is_clean() {
    // contract: ARC-010
    assert_eq!(
        strings(&cargo_config(&common::repo_root()).unwrap()),
        Vec::<String>::new()
    );
}

fn names(contract: &str) -> Vec<String> {
    source("names")
        .into_iter()
        .filter(|f| f.starts_with(&format!("{contract}:")))
        .collect()
}

#[test]
fn arc_001_bypass_split_literals() {
    // contract: ARC-001 (`concat!("third_party/", "openshell/…")` in a build script)
    assert_eq!(
        names("ARC-001"),
        [
            "ARC-001: crates/fort-api/build.rs:3: crate fort-api depends on openshell protos (`third_party/openshell`)",
        ]
    );
}

#[test]
fn arc_003_bypass_aliased_std() {
    // contract: ARC-003 (`use std as s`, `r#std`, globs, `extern crate std as`, `std :: net`, `m!(std)`)
    assert_eq!(
        names("ARC-003"),
        [
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:10: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std (a bare path a macro could extend)`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:15: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::net`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:18: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std (a bare path a macro could extend)`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:18: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std as raw`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:27: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std (a bare path a macro could extend)`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:3: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std (a bare path a macro could extend)`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:3: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std as s`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:4: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::os (a bare path a macro could extend)`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:4: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::os as o`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:5: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::*`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:6: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std (a bare path a macro could extend)`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:6: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std as stdlib`",
        ]
    );
}

#[test]
fn arc_008_bypass_spaced_path_attr() {
    // contract: ARC-008 (`# [path = …]` with a space)
    assert_eq!(
        names("ARC-008"),
        [
            "ARC-008: crates/fort-api/src/spaced.rs:3: `#[path = \"../../../target/evil.rs\"]` must name a `.rs` file at or below this file's directory, where the CI rules scan it",
        ]
    );
}

#[test]
fn arc_009_bypass_reexport_and_split_sql() {
    // contract: ARC-009 (`pub use {sqlx}`, `use sqlx as db`, `r#libsqlite3_sys`, `concat!("DELETE ", "FROM …")`)
    assert_eq!(
        names("ARC-009"),
        [
            "ARC-009: crates/fort-api/src/spaced.rs:6: crate fort-api contains SQL; only fort-store may",
            "ARC-009: crates/fort-store/src/lib.rs:3: crate fort-store re-exports a database driver (`pub use sqlx`)",
            "ARC-009: crates/fort-store/src/lib.rs:4: crate fort-store re-exports a database driver (`use sqlx as db`)",
            "ARC-009: crates/fort-store/src/lib.rs:6: crate fort-store re-exports a database driver (`pub use libsqlite3_sys::sqlite3`)",
        ]
    );
}

#[test]
fn arc_010_bypass_spaced_lint() {
    // contract: ARC-010 (`clippy :: disallowed_methods`, a comment inside the path)
    assert_eq!(
        names("ARC-010"),
        [
            "ARC-010: crates/fort-api/src/lib.rs:3: crate fort-api allows `allow(clippy::disallowed_methods)`; only fort-store::plugin and the store's maintenance modules may",
            "ARC-010: crates/fort-api/src/lib.rs:6: crate fort-api allows `allow(clippy::disallowed_methods)`; only fort-store::plugin and the store's maintenance modules may",
        ]
    );
}

#[test]
fn tlh_014_bypass_pointer_and_macro_arg() {
    // contract: TLH-014 (`<Secrets>::reveal` as a pointer, `call!(s, reveal)`)
    assert_eq!(
        names("TLH-014"),
        [
            "TLH-014: crates/fort-api/src/lib.rs:16: crate fort-api calls `ToolSecrets::reveal`; only fort-toolhost/src/container/builder.rs may",
            "TLH-014: crates/fort-api/src/lib.rs:17: crate fort-api calls `ToolSecrets::reveal`; only fort-toolhost/src/container/builder.rs may",
        ]
    );
}

#[test]
fn opm_003_bypass_pointer_macro_and_test_name() {
    // contract: OPM-003 (function pointer, macro arguments, a split gRPC path, a `*_tests.rs` file compiled into production)
    assert_eq!(
        names("OPM-003"),
        [
            "OPM-003: crates/fort-operator-mcp/src/admin_tests.rs:4: crate fort-operator-mcp calls `release_all`, which the operator MCP server may not call",
            "OPM-003: crates/fort-operator-mcp/src/lib.rs:12: crate fort-operator-mcp calls `release_all`, which the operator MCP server may not call",
            "OPM-003: crates/fort-operator-mcp/src/lib.rs:14: crate fort-operator-mcp calls `apply_bundle`, which the operator MCP server may not call",
            "OPM-003: crates/fort-operator-mcp/src/lib.rs:15: crate fort-operator-mcp calls `delete_role`, which the operator MCP server may not call",
            "OPM-003: crates/fort-operator-mcp/src/lib.rs:16: crate fort-operator-mcp names a raw gRPC path (`/fort.v1.`); use the DaemonClient methods",
        ]
    );
}

#[test]
fn opm_003_bypass_test_named_files_need_cfg_test() {
    // contract: ARC-003, ARC-010, TLH-014, OPM-003 (only files that `#[cfg(test)]` modules
    // load, from a crate root, are test code)
    let source = xtask::modtree::test_only_files(&fixtures().join("source")).unwrap();
    assert_eq!(
        source.into_iter().collect::<Vec<_>>(),
        [
            "crates/fort-store/src/sqlite/pool_tests.rs",
            "crates/fort-toolhost/src/secrets/store_tests.rs",
            "crates/fort-warden-inspect/src/parse_tests.rs",
        ]
    );
    let names = xtask::modtree::test_only_files(&fixtures().join("bypass/names")).unwrap();
    assert!(names.is_empty(), "{names:?}");
}

fn review(case: &str, contract: &str) -> Vec<String> {
    source(case)
        .into_iter()
        .filter(|f| f.starts_with(&format!("{contract}:")))
        .collect()
}

#[test]
fn arc_001_bypass_toml_literal_string() {
    // contract: ARC-001 (a TOML `'//'` literal string read as a Rust comment hid the rest of the line)
    assert_eq!(
        review("round2", "ARC-001"),
        [
            "ARC-001: crates/fort-api/Cargo.toml:1: crate fort-api depends on openshell protos (`third_party/openshell`)",
            "ARC-001: crates/fort-api/Cargo.toml:3: crate fort-api depends on openshell protos (`third_party/openshell`)",
        ]
    );
}

#[test]
fn arc_008_bypass_build_script_cfg_and_renamed_include() {
    // contract: ARC-008 (`cargo::rustc-cfg=test` from a build script, `use std::include as inc`)
    assert_eq!(
        review("round2", "ARC-008"),
        [
            "ARC-008: crates/fort-api/src/lib.rs:3: imports `std::include` under another name; call it as `include!` so the CI rules see what it includes",
            "ARC-008: crates/fort-operator-mcp/build.rs:1: crate fort-operator-mcp sets a `cfg` from a build script (`rustc-cfg`); `cfg(test)` would compile test-only code into production",
        ]
    );
}

#[test]
fn arc_010_bypass_allow_from_macro() {
    // contract: ARC-010 (`#[allow($l)]` with the lint passed to the macro)
    assert_eq!(
        review("round2", "ARC-010"),
        [
            "ARC-010: crates/fort-api/src/lib.rs:1: crate fort-api allows `allow($…)`; only fort-store::plugin and the store's maintenance modules may",
            "ARC-010: crates/fort-api/src/lib.rs:2: crate fort-api allows `allow(clippy::disallowed_methods)`; only fort-store::plugin and the store's maintenance modules may",
        ]
    );
}

#[test]
fn tlh_014_bypass_raw_ident_and_macro_mod() {
    // contract: TLH-014 (`s.r#reveal()`, and a `mod $name;` loading a test-named file)
    assert_eq!(
        review("round2", "TLH-014"),
        [
            "TLH-014: crates/fort-api/src/lib.rs:5: crate fort-api calls `ToolSecrets::reveal`; only fort-toolhost/src/container/builder.rs may",
            "TLH-014: crates/fort-toolhost/src/store_tests.rs:4: crate fort-toolhost calls `ToolSecrets::reveal`; only fort-toolhost/src/container/builder.rs may",
        ]
    );
}

#[test]
fn arc_001_bypass_toml_delimiter() {
    // contract: ARC-001 (a TOML value closing the wrapping raw string early)
    assert_eq!(
        review("round3", "ARC-001"),
        [
            "ARC-001: crates/fort-api/Cargo.toml:1: crate fort-api depends on openshell protos (`third_party/openshell`)",
            "ARC-001: crates/fort-api/Cargo.toml:4: crate fort-api depends on openshell protos (`third_party/openshell`)",
        ]
    );
}

#[test]
fn arc_003_bypass_grouped_prefix_import() {
    // contract: ARC-003 (`use std::{os}`, `use std::os::{unix}`, `{self}`, in a function)
    assert_eq!(
        review("round3", "ARC-003"),
        [
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:3: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::os`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:4: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::os::unix`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:5: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::os::unix`",
            "ARC-003: crates/fort-warden-inspect/src/lib.rs:8: crate fort-warden-inspect performs no I/O and has no async runtime; it uses `std::os::unix`",
        ]
    );
}

#[test]
fn arc_008_bypass_escaped_build_cfg() {
    // contract: ARC-008 (`rustc-cfg=\x74est`)
    assert_eq!(
        review("round3", "ARC-008"),
        [
            "ARC-008: crates/fort-operator-mcp/build.rs:3: crate fort-operator-mcp sets a `cfg` from a build script (`rustc-cfg`); `cfg(test)` would compile test-only code into production",
        ]
    );
}

#[test]
fn arc_009_bypass_escaped_sql() {
    // contract: ARC-009 (`\x46ROM`, `\u{20}`)
    assert_eq!(
        review("round3", "ARC-009"),
        [
            "ARC-009: crates/fort-api/src/lib.rs:3: crate fort-api contains SQL; only fort-store may",
            "ARC-009: crates/fort-api/src/lib.rs:4: crate fort-api contains SQL; only fort-store may",
        ]
    );
}

#[test]
fn opm_003_bypass_macro_body_mod_and_escaped_path() {
    // contract: OPM-003 (a `mod` in a `macro_rules!` body, `/fort\x2ev1.`)
    assert_eq!(
        review("round3", "OPM-003"),
        [
            "OPM-003: crates/fort-operator-mcp/src/inner/admin_tests.rs:4: crate fort-operator-mcp calls `release_all`, which the operator MCP server may not call",
            "OPM-003: crates/fort-operator-mcp/src/lib.rs:17: crate fort-operator-mcp names a raw gRPC path (`/fort.v1.`); use the DaemonClient methods",
        ]
    );
}

#[test]
fn arc_003_bypass_path_io_without_std_fs() {
    // contract: ARC-003 (`Path::exists()` reaches the disk without naming `std::fs`: clippy
    // bans it in the inspector)
    let banned: Vec<&str> = xtask::rules::clippy::INSPECT_DISALLOWED_METHODS
        .iter()
        .map(|d| d.path)
        .collect();
    for path in [
        "std::fs::exists",
        "std::path::Path::exists",
        "std::path::Path::metadata",
    ] {
        assert!(banned.contains(&path), "{path}");
    }
}
