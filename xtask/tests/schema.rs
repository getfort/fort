//! `check-schema` (ARC-012): migrate empty databases and inspect every table.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{fixtures, repo_root, scratch, strings, write};
use xtask::schema::check_schema;

const STATE_DIR: &str = "crates/fort-store/migrations/state";
const LEDGER_DIR: &str = "crates/fort-store/migrations/ledger";

#[test]
fn arc_012_org_id_present_in_design15_schema() {
    // contract: ARC-012 (design/15 §7: the shipped DDL passes)
    let root = scratch("schema-design15");
    let sql = |f: &str| std::fs::read_to_string(fixtures().join("sql").join(f)).unwrap();
    write(
        &root,
        &format!("{STATE_DIR}/0001_initial.sql"),
        &sql("design15_state.sql"),
    );
    write(
        &root,
        &format!("{LEDGER_DIR}/0001_initial.sql"),
        &sql("design15_ledger.sql"),
    );
    assert_eq!(strings(&check_schema(&root).unwrap()), Vec::<String>::new());
}

#[test]
fn arc_012_org_id_present() {
    // contract: ARC-012 (every table outside the S1 exception list)
    let root = scratch("schema-missing");
    write(
        &root,
        &format!("{STATE_DIR}/0001_initial.sql"),
        "CREATE TABLE schema_meta (key TEXT NOT NULL PRIMARY KEY) STRICT;
         CREATE TABLE agents (id TEXT NOT NULL PRIMARY KEY) STRICT;
         CREATE TABLE grants (id TEXT NOT NULL PRIMARY KEY, org_id TEXT) STRICT;
         CREATE TABLE stops (id TEXT NOT NULL PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'x') STRICT;
         CREATE TABLE ok (id TEXT NOT NULL PRIMARY KEY, org_id TEXT NOT NULL DEFAULT 'default') STRICT;",
    );
    write(
        &root,
        &format!("{STATE_DIR}/0002_later.sql"),
        "ALTER TABLE agents ADD COLUMN org_id INTEGER NOT NULL DEFAULT 0;",
    );
    write(
        &root,
        &format!("{LEDGER_DIR}/0001_initial.sql"),
        "CREATE TABLE entries (seq INTEGER NOT NULL PRIMARY KEY) STRICT;
         CREATE TABLE streams (stream_id TEXT NOT NULL PRIMARY KEY) STRICT;",
    );
    let need = "tenant-scoped tables need `org_id TEXT NOT NULL DEFAULT 'default'` (design/15 S1)";
    assert_eq!(
        strings(&check_schema(&root).unwrap()),
        [
            format!("ARC-012: ledger.db table `streams` has no `org_id` column; {need}"),
            format!("ARC-012: state.db table `agents` has `org_id` that is not TEXT; {need}"),
            format!("ARC-012: state.db table `grants` has a nullable `org_id`; {need}"),
            format!(
                "ARC-012: state.db table `stops` has `org_id` without DEFAULT 'default'; {need}"
            ),
        ]
    );
}

#[test]
fn arc_012_broken_migration_fails_closed() {
    // contract: ARC-012 (a set that does not apply is an error, never a pass)
    let root = scratch("schema-broken");
    write(
        &root,
        &format!("{STATE_DIR}/0001_initial.sql"),
        "CREATE TABLE (;",
    );
    assert!(check_schema(&root).is_err());
}

#[test]
fn arc_012_real_workspace_is_clean() {
    // contract: ARC-012 (no migrations yet = no tables = no findings)
    assert_eq!(
        strings(&check_schema(&repo_root()).unwrap()),
        Vec::<String>::new()
    );
}
