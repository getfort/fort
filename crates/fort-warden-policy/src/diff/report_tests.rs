//! The report: the cap never drops a widening, a hash-only change is a widening, and the JSON
//! snapshot of worked example A plus one widened rule.

use fort_core::BundleHash;
use fort_core::policy_ir::IrHash;
use serde_json::{Value, json};

use super::model::{ChangeClass, DiffChange, DiffCode, class};
use super::report::{build, to_json};
use super::vectors_tests::{base, edited, vector};
use crate::diff::{diff, diff_with_limit};

/// The base IR with `widen` added allow rules (widenings) and `narrow` added deny rules
/// (narrowings).
fn with_changes(widen: usize, narrow: usize) -> fort_core::policy_ir::PolicyIr {
    let rules = "/projects/sre/agents/sre-agent/tool_access/ops/rules";
    let mut ops = Vec::new();
    for i in 0..widen {
        ops.push(json!({"op": "copy", "from": format!("{rules}/7"), "path": format!("{rules}/-")}));
        ops.push(json!({"op": "set", "path": format!("{rules}/{}/id", 8 + i), "value": format!("sre/agents/sre-agent#allow-{i}")}));
    }
    for i in 0..narrow {
        let at = 8 + widen + i;
        ops.push(json!({"op": "copy", "from": format!("{rules}/2"), "path": format!("{rules}/-")}));
        ops.push(json!({"op": "set", "path": format!("{rules}/{at}/id"), "value": format!("sre/agents/sre-agent#deny-{i}")}));
    }
    edited(&ops)
}

fn count(changes: &[DiffChange], c: ChangeClass) -> usize {
    changes.iter().filter(|x| x.class == c).count()
}

#[test]
fn pol_017_never_truncates_widenings() {
    // contract: POL-017
    let (from, to) = (base(), with_changes(1_200, 3));
    let r = diff_with_limit(&from, &to, 10);
    assert_eq!(count(&r.changes, ChangeClass::Widening), 1_200);
    assert_eq!(r.widenings, 1_200);
    assert_eq!(count(&r.changes, ChangeClass::Narrowing), 0);
    assert_eq!(r.changes.last().map(|c| c.code), Some(DiffCode::TRUNCATED));

    let r = diff_with_limit(&from, &with_changes(5, 50), 10);
    assert_eq!(count(&r.changes, ChangeClass::Widening), 5);
    assert_eq!(count(&r.changes, ChangeClass::Narrowing), 5);
    assert_eq!(r.changes.len(), 11);
    assert_eq!(r.changes[10].code, DiffCode::TRUNCATED);
    assert!(
        r.changes[..5]
            .iter()
            .all(|c| c.class == ChangeClass::Widening)
    );

    let r = diff(&from, &with_changes(5, 50));
    assert_eq!(
        r.changes.len(),
        55,
        "under the default cap nothing is dropped"
    );
}

#[test]
fn pol_017_hash_only_change_is_widening() {
    // contract: POL-017
    let from = base();
    let mut to = from.clone();
    to.ir_hash = IrHash::from_bytes([7; 32]);
    let r = build(&from, &to, 10);
    assert!(r.semantic_change);
    assert_eq!(r.widenings, 1);
    assert_eq!(r.changes[0].code, DiffCode::UNCLASSIFIED);
    assert_eq!(r.changes[0].class, class(true));

    let mut to = from.clone();
    to.bundle_hash = BundleHash::from_bytes([9; 32]);
    let r = diff(&from, &to);
    assert!(!r.semantic_change && r.changes.is_empty() && r.widenings == 0);
}

#[test]
fn pol_017_example_a_snapshot() {
    // contract: POL-017
    let reads = "/projects/sre/agents/sre-agent/tool_access/ops/rules/7/tools/-";
    let to = edited(&[json!({"op": "set", "path": reads, "value": "restart_deployment"})]);
    let got = to_json(&diff(&base(), &to));
    let want: Value = serde_json::from_str(&vector("diff/example-a-widened.report.json")).unwrap();
    assert_eq!(
        got,
        want,
        "actual:\n{}",
        serde_json::to_string_pretty(&got).unwrap()
    );
}
