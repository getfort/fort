//! The run record M20a's release gate reads: the plan, each line's fields, and the Vertex
//! half's `blocked: L-I9`.

use std::time::Duration;

use crate::steplog::{line, plan, result_of};

#[test]
fn the_plan_names_every_step_in_order_without_module_paths() {
    let order = [
        "gateway::e2e_gateway_starts",
        "deploy",
        "providers::prv_008_sandbox_env_scan",
    ];
    assert_eq!(
        plan(order),
        serde_json::json!({"steps": ["e2e_gateway_starts", "deploy", "prv_008_sandbox_env_scan"]})
    );
    // The suite's own plan: unique names, and no setup or restore.
    let names: Vec<&str> = crate::ORDER
        .iter()
        .map(|s| crate::steplog::short(s.0))
        .collect();
    let unique: std::collections::BTreeSet<&str> = names.iter().copied().collect();
    assert_eq!(unique.len(), names.len());
    assert!(
        !names
            .iter()
            .any(|n| matches!(*n, "setup" | "restore" | "prv_008_vertex"))
    );
    assert!(names.contains(&"prv_008_sandbox_env_scan"));
}

#[test]
fn every_line_names_the_shipped_binary_and_fortd_at_start_and_end() {
    let l = line(
        "providers::prv_007_catalog_equals_rendered",
        result_of(&Ok(()), None),
        ("aa", "bb"),
        Duration::from_millis(1500),
    );
    assert_eq!(l["name"], "prv_007_catalog_equals_rendered");
    assert_eq!(l["result"], "passed");
    assert_eq!(l["binary"], "shipped");
    assert_eq!(
        (
            l["fortd_sha256_start"].as_str(),
            l["fortd_sha256_end"].as_str()
        ),
        (Some("aa"), Some("bb"))
    );
    assert_eq!(l["duration_ms"], 1500);
}

#[test]
fn a_blocked_vertex_half_is_blocked_l_i9_and_a_failure_is_failed() {
    let block = ("L-I9".to_owned(), "vtx never got Ready".to_owned());
    let (result, detail) = result_of(&Ok(()), Some(&block));
    assert_eq!(result, "blocked: L-I9", "exactly, never `passed`");
    assert_eq!(detail, "vtx never got Ready");
    // The non-Vertex half failed: `failed`, whatever the Vertex half did.
    let failed = result_of(
        &Err("the claude key is in cc's env".to_owned()),
        Some(&block),
    );
    assert_eq!(failed.0, "failed");
    assert_eq!(result_of(&Err("x".to_owned()), None).0, "failed");
}
