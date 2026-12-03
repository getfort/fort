//! T-POL-017-a: one before/after fixture pair per D-code (`tests/vectors/diff/cases.json`). Each
//! case edits worked example A's IR JSON (both sides when `from_ops` is given) and expects
//! exactly the listed codes and classes.

use fort_core::policy_ir::PolicyIr;
use serde_json::Value;

use crate::diff::diff;
use crate::ir::hash::ir_hash;

/// A file under `tests/vectors/`.
pub(crate) fn vector(path: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/vectors/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// Splits a JSON pointer into its parent and last token.
fn split(path: &str) -> (&str, String) {
    let (parent, last) = path.rsplit_once('/').unwrap();
    (parent, last.replace("~1", "/").replace("~0", "~"))
}

/// `set` (object member, array index, or `-` to append), `remove`, and `copy` (a `set` of the
/// value found at `from`).
fn apply(doc: &mut Value, op: &Value) {
    let path = op["path"].as_str().unwrap();
    let value = match op["op"].as_str().unwrap() {
        "remove" => {
            let (parent, key) = split(path);
            match doc.pointer_mut(parent).unwrap() {
                Value::Object(m) => assert!(m.remove(&key).is_some(), "{path}"),
                Value::Array(a) => drop(a.remove(key.parse().unwrap())),
                _ => panic!("{path}"),
            }
            return;
        }
        "copy" => doc.pointer(op["from"].as_str().unwrap()).unwrap().clone(),
        _ => op["value"].clone(),
    };
    let (parent, key) = split(path);
    match doc.pointer_mut(parent).unwrap() {
        Value::Object(m) => drop(m.insert(key, value)),
        Value::Array(a) if key == "-" => a.push(value),
        Value::Array(a) => a[key.parse::<usize>().unwrap()] = value,
        _ => panic!("{path}"),
    }
}

/// The IR after `ops`, with its semantic hash recomputed.
pub(crate) fn edited(ops: &[Value]) -> PolicyIr {
    let mut doc: Value = serde_json::from_str(&vector("decisions/example-a.ir.json")).unwrap();
    for op in ops {
        apply(&mut doc, op);
    }
    let mut ir: PolicyIr = serde_json::from_value(doc).unwrap();
    ir.ir_hash = ir_hash(&ir).unwrap();
    ir
}

pub(crate) fn base() -> PolicyIr {
    edited(&[])
}

#[test]
fn pol_017_vectors() {
    // contract: POL-017
    let cases: Value = serde_json::from_str(&vector("diff/cases.json")).unwrap();
    let base = base();
    assert!(diff(&base, &base).changes.is_empty());
    for case in cases["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        // `from_ops` (optional) edits the `from` side; `ops` builds `to` from the base.
        let from = case["from_ops"]
            .as_array()
            .map_or_else(|| base.clone(), |o| edited(o));
        let to = edited(case["ops"].as_array().unwrap());
        let report = diff(&from, &to);
        let mut got: Vec<(String, &str)> = report
            .changes
            .iter()
            .map(|c| (c.code.to_string(), c.class.as_str()))
            .collect();
        let mut want: Vec<(String, &str)> = case["expect"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["code"].as_str().unwrap().to_owned(),
                    e["class"].as_str().unwrap(),
                )
            })
            .collect();
        got.sort();
        want.sort();
        assert_eq!(got, want, "case {name:?}: {:#?}", report.changes);
        let widening = want.iter().any(|(_, c)| *c == "widening");
        assert_eq!(report.widenings > 0, widening, "case {name:?}");
        assert!(report.semantic_change, "case {name:?}");
    }
}

#[test]
fn pol_017_quorum_decrease_widens() {
    // contract: POL-017 (D155: fewer approvers is a widening, more is a narrowing; design/01 §3.6)
    let path = "/projects/sre/agents/sre-agent/tool_access/ops/rules/0/ask/required_approvals";
    let two = edited(&[serde_json::json!({"op": "set", "path": path, "value": 2})]);
    let one = base();
    let class = |from: &PolicyIr, to: &PolicyIr| {
        let report = diff(from, to);
        let codes: Vec<(String, &str)> = report
            .changes
            .iter()
            .map(|c| (c.code.to_string(), c.class.as_str()))
            .collect();
        assert_eq!(codes.len(), 1, "{codes:?}");
        codes[0].clone()
    };
    assert_eq!(class(&two, &one), ("D155".to_owned(), "widening"));
    assert_eq!(class(&one, &two), ("D155".to_owned(), "narrowing"));
}
