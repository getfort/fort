//! OPS-004's pure checks: which seeded rows the older-schema fixture must hold and which of
//! their columns a migration may not change, and the order of fortd's start-up lines.

use serde_json::Value;

use crate::util::{Res, ensure};

/// Each seeded table (`state-rows.sql`'s `-- seeded:` lines), its key, and the columns a row
/// keeps for life: set when it is written and never updated (state, status, timestamps of later
/// events and other columns fortd may change are left out).
pub const IMMUTABLE: &[(&str, &str, &[&str])] = &[
    (
        "bundles",
        "hash",
        &[
            "hash",
            "ir_hash",
            "schema_version",
            "ir_version",
            "compiler_version",
            "engine_id",
            "created_at",
            "created_by",
        ],
    ),
    (
        "projects",
        "id",
        &["id", "name", "openshell_workspace", "created_at"],
    ),
    (
        "applies",
        "id",
        &["id", "bundle_hash", "applied_by", "created_at"],
    ),
    (
        "agents",
        "id",
        &["id", "project_id", "name", "image_digest", "created_at"],
    ),
    (
        "sandboxes",
        "sandbox_id",
        &[
            "sandbox_id",
            "agent_id",
            "generation",
            "sandbox_name",
            "workspace",
            "created_at",
        ],
    ),
    (
        "approvals",
        "id",
        &[
            "id",
            "project_id",
            "agent_id",
            "generation",
            "bundle_hash",
            "grant_hash",
            "tool",
            "call_jcs",
            "requested_at",
            "expires_at",
            "origin_sandbox_id",
        ],
    ),
    (
        "api_requests",
        "request_id",
        &[
            "request_id",
            "method",
            "fingerprint",
            "key_id",
            "created_at",
        ],
    ),
];

/// The SQL expression that finds a seeded row by its key: `hex(hash)` for `bundles` (a BLOB key,
/// seeded as upper-case hex), the column itself for the others.
pub fn key_expr(table: &str, key: &str) -> String {
    if (table, key) == ("bundles", "hash") {
        "hex(hash)".to_owned()
    } else {
        key.to_owned()
    }
}

/// The fixture builder's report seeds every table of [`IMMUTABLE`], each with at least one id
/// under the key [`IMMUTABLE`] names, and nothing else: a missing or empty table would let the
/// row check pass on nothing.
pub fn seeded_covered(report: &Value) -> Res<()> {
    let seeded = report["seeded"].as_object();
    for (table, key, _) in IMMUTABLE {
        let ids = seeded.and_then(|s| s.get(*table)).and_then(Value::as_array);
        ensure(
            ids.is_some_and(|ids| !ids.is_empty()),
            format!("the fixture seeds no {table} row"),
        )?;
        ensure(
            report["keys"][*table] == *key,
            format!(
                "the fixture's {table} key is {}, want {key}",
                report["keys"][*table]
            ),
        )?;
    }
    for table in seeded.into_iter().flatten().map(|(t, _)| t) {
        ensure(
            IMMUTABLE.iter().any(|(t, _, _)| t == table),
            format!("the fixture seeds {table}, which has no immutable columns listed"),
        )?;
    }
    Ok(())
}

/// The immutable columns of `table` that differ between the seeded row and the migrated one
/// (absent counts as different).
pub fn immutable_changed(table: &str, was: &Value, now: &Value) -> Vec<String> {
    let cols = IMMUTABLE
        .iter()
        .find(|(t, _, _)| *t == table)
        .map_or(&[][..], |(_, _, c)| *c);
    cols.iter()
        .filter(|c| was.get(**c).is_none() || was.get(**c) != now.get(**c))
        .map(|c| (*c).to_owned())
        .collect()
}

/// In fortd's journal (`-o cat`, one JSON object per line; anything else is systemd's own),
/// the start-up order OPS-004 needs: the verified pre-migration backup of `state`, then its
/// migration from `from` to `to` (`database ready`), both before the first listener line
/// (`start-up step done`, `step = listeners`).
pub fn migrated_before_listeners(journal: &str, from: u64, to: u64) -> Res<()> {
    let lines: Vec<Value> = journal
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let first = |pred: &dyn Fn(&Value) -> bool| lines.iter().position(pred);
    let backup = first(&|v| v["message"] == "pre-migration backup verified" && v["db"] == "state");
    let migrated = first(&|v| {
        v["message"] == "database ready" && v["db"] == "state" && v["from"] == from && v["to"] == to
    });
    let listeners = first(&|v| v["message"] == "start-up step done" && v["step"] == "listeners");
    match (backup, migrated, listeners) {
        (Some(b), Some(m), Some(l)) if b < m && m < l => Ok(()),
        found => Err(format!(
            "fortd's journal: backup, migration {from}->{to} and first listener lines at {found:?}, \
             want all three in that order"
        )),
    }
}
