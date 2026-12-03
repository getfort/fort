//! The repository's own CI configuration: `deny.toml` scopes the advisory ignores, and CI
//! installs its tools at pinned versions (build-plan M01o). The deny test runs `cargo deny`,
//! so it needs cargo-deny installed (CI's rust and coverage jobs install it) and may fetch
//! crates.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::fs;

use common::{copy_dir, fixtures, repo_root, scratch};
use xtask::cmd;

#[test]
fn arc_005_bypass_advisory_ignore_scope() {
    // contract: ARC-005 (an ignored advisory may not reach a crate other than openidconnect;
    // the versions come from the workspace's lock; cargo-deny reads every target's crates, so
    // it may download the ones a host build did not fetch)
    let root = scratch("deny-advisory-scope");
    copy_dir(&fixtures().join("deny"), &root);
    fs::copy(repo_root().join("deny.toml"), root.join("deny.toml")).unwrap();
    fs::copy(repo_root().join("Cargo.lock"), root.join("Cargo.lock")).unwrap();
    let out = cmd::output(
        cmd::cargo()
            .current_dir(&root)
            .args(["deny", "--color", "never", "check", "bans"]),
    )
    .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    for banned in [
        "crate 'rsa = 0.9",
        "crate 'p256 = 0.13",
        "crate 'crypto-bigint = 0.5",
    ] {
        assert!(
            stderr.contains(&format!("error[banned]: {banned}")),
            "{stderr}"
        );
    }
}

#[test]
fn arc_005_bypass_unpinned_ci_tools() {
    // contract: ARC-005 (every tool CI installs names an exact version)
    let ci = fs::read_to_string(repo_root().join(".github/workflows/ci.yml")).unwrap();
    let tools: Vec<&str> = ci
        .lines()
        .filter_map(|l| l.trim().strip_prefix("tool:"))
        .flat_map(|t| t.split(','))
        .map(str::trim)
        .collect();
    assert!(!tools.is_empty());
    for tool in tools {
        let version = tool.split_once('@').map_or("", |(_, v)| v);
        let exact = version.split('.').count() == 3
            && version
                .split('.')
                .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
        assert!(exact, "{tool} is not pinned to x.y.z");
    }
}
