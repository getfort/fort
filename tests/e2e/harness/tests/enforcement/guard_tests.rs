//! The guard table the suites write to is the one the runner creates (ARC-006).

use std::path::Path;

use crate::util::GUARD_TABLE;

/// `<repo>/xtask/src/e2e/guard.rs`'s `pub const TABLE: &str = "...";`.
fn runner_table() -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let source = std::fs::read_to_string(root.join("xtask/src/e2e/guard.rs")).unwrap();
    let line = source
        .lines()
        .find(|l| l.starts_with("pub const TABLE: &str = "))
        .expect("guard.rs names its table");
    line.split('"').nth(1).expect("a quoted name").to_owned()
}

#[test]
fn the_guard_table_is_the_one_the_runner_creates() {
    // contract: ARC-006 (M18a renamed the table to `fort_e2e`; a suite still adding to the old
    // `fort-e2e` fails at its first `nft` call, before any step runs)
    assert_eq!(GUARD_TABLE, runner_table());
}
