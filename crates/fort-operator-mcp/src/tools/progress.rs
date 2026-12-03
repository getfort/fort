//! `ApprovalSummary.approvals` (design/09, design/03 §3.15, APR-025): how many approves count
//! toward the quorum, how many are needed, who recorded each, and who no longer counts. An
//! approve that was voided is listed only under `voided`, never as an approver or in `recorded`.

use fort_proto::v1::{Approval, ApprovalState, Decision, DecisionView};
use serde_json::{Map, Value, json};

use super::views::put_time;
use super::{ToolError, malformed};

/// The approver's display name, else its id.
fn who(d: &DecisionView) -> Result<&str, ToolError> {
    let p = d.principal.as_ref().ok_or_else(malformed)?;
    Ok(if p.display.is_empty() {
        &p.id
    } else {
        &p.display
    })
}

/// `{recorded, required, approvers, voided}`; always present, also for a one-person approval.
pub(crate) fn approvals_view(a: &Approval) -> Result<Value, ToolError> {
    let mut approvers = vec![];
    let mut voided = vec![];
    let given = a
        .decisions
        .iter()
        .filter(|d| d.decision == i32::from(Decision::Approve));
    for d in given {
        if d.voided {
            voided.push(json!({"principal": who(d)?, "reason": d.void_reason}));
            continue;
        }
        let via = ["slack", "oidc", "probe"]
            .into_iter()
            .find(|v| *v == d.via)
            .ok_or_else(malformed)?;
        let mut m = Map::new();
        m.insert("principal".to_owned(), json!(who(d)?));
        m.insert("via".to_owned(), json!(via));
        put_time(&mut m, "at", d.time.as_ref());
        approvers.push(Value::Object(m));
    }
    Ok(json!({
        "recorded": approvers.len(),
        "required": a.required_approvals,
        "approvers": approvers,
        "voided": voided,
    }))
}

/// The explain step for a pending ask that needs more than one approver:
/// `1 of 2 approvals recorded; it needs 1 more approver who has not decided it`.
pub(crate) fn next_step(a: &Approval) -> Option<String> {
    // An ended approval (approved, denied, expired, refused) takes no more decisions.
    if a.state != i32::from(ApprovalState::Pending) {
        return None;
    }
    let counted = u32::try_from(
        a.decisions
            .iter()
            .filter(|d| d.decision == i32::from(Decision::Approve) && !d.voided)
            .count(),
    )
    .ok()?;
    let more = a
        .required_approvals
        .checked_sub(counted)
        .filter(|n| *n > 0)?;
    if a.required_approvals < 2 {
        return None;
    }
    let people = if more == 1 {
        "approver who has"
    } else {
        "approvers who have"
    };
    Some(format!(
        "{counted} of {} approvals recorded; it needs {more} more {people} not decided it",
        a.required_approvals
    ))
}
