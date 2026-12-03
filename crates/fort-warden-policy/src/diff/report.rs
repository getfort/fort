//! Diff and widening classification: report assembly, ordering, the cap and the JSON form
//! (design/01 §3.6, POL-017).

use fort_core::policy_ir::PolicyIr;
use serde_json::{Value, json};

use super::agents;
use super::model::{ChangeClass, DiffChange, DiffCode, DiffReport, DiffSide, class};

/// Runs every walker, then orders and caps the result (widenings first and never dropped).
pub(super) fn build(from: &PolicyIr, to: &PolicyIr, max_changes: usize) -> DiffReport {
    let mut changes = Vec::new();
    agents::projects(from, to, &mut changes);
    if from.ir_hash != to.ir_hash && changes.is_empty() {
        // Fail closed: a semantic change the walkers cannot see is still a widening.
        let msg = "the semantic hash changed but no classified difference was found";
        changes.push(DiffChange::new(DiffCode::UNCLASSIFIED.0, class(true), msg));
    }
    changes.sort_by(|x, y| order(x).cmp(&order(y)));
    let total = changes.len();
    let widenings = changes
        .iter()
        .filter(|c| c.class == ChangeClass::Widening)
        .count();
    if total > max_changes.max(widenings) {
        changes.truncate(max_changes.max(widenings));
        let msg = format!(
            "{} changes not listed; widenings are never truncated",
            total - changes.len()
        );
        changes.push(DiffChange::new(
            DiffCode::TRUNCATED.0,
            ChangeClass::Other,
            msg,
        ));
    }
    DiffReport {
        from: DiffSide {
            bundle_hash: from.bundle_hash,
            ir_hash: from.ir_hash,
        },
        to: DiffSide {
            bundle_hash: to.bundle_hash,
            ir_hash: to.ir_hash,
        },
        semantic_change: from.ir_hash != to.ir_hash || !changes.is_empty(),
        widenings: u32::try_from(widenings).unwrap_or(u32::MAX),
        changes,
    }
}

/// Widenings first, then by project, agent, code, rule and message.
fn order(c: &DiffChange) -> impl Ord + '_ {
    (
        c.class != ChangeClass::Widening,
        &c.project,
        &c.agent,
        c.code,
        &c.rule,
        &c.message,
    )
}

/// The report as JSON (design/01 §2.12, without the API's `required_permissions`) for the CLI,
/// the operator MCP and snapshots.
pub fn to_json(r: &DiffReport) -> Value {
    let side = |s: &DiffSide| json!({ "bundle_hash": format!("sha256:{}", s.bundle_hash), "ir_hash": format!("sha256:{}", s.ir_hash) });
    let changes: Vec<Value> = r.changes.iter().map(change_json).collect();
    json!({
        "from": side(&r.from),
        "to": side(&r.to),
        "semantic_change": r.semantic_change,
        "widenings": r.widenings,
        "changes": changes,
    })
}

fn change_json(c: &DiffChange) -> Value {
    let text = |v: Option<String>| v.map_or(Value::Null, Value::String);
    json!({
        "code": c.code.to_string(),
        "class": c.class.as_str(),
        "project": text(c.project.as_ref().map(ToString::to_string)),
        "agent": text(c.agent.as_ref().map(ToString::to_string)),
        "rule": text(c.rule.as_ref().map(ToString::to_string)),
        "file": text(c.file.as_ref().map(ToString::to_string)),
        "line": c.line,
        "column": c.column,
        "message": c.message,
        "before": c.before,
        "after": c.after,
    })
}
