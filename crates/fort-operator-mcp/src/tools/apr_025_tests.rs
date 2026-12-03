//! Two-person approvals in the operator MCP (design/09, design/03 §3.15, APR-025):
//! `get_approval`, `list_approvals` and `explain_denial` say how many approvals are recorded of
//! how many are needed and by whom; a voided approve is never counted or named an approver.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use fort_proto::v1::{Approval, Decision, DecisionView, GrantScope, PrincipalRef};
use fort_testkit::mcp_client::ClientOptions;
use serde_json::{Value, json};

use super::harness_tests::{APPROVAL_ID, FakeDaemon, T0, approval, pretty, start, time};

fn by(name: &str, ms: i64, voided: Option<&str>) -> DecisionView {
    DecisionView {
        principal: Some(PrincipalRef {
            id: format!("01JB8Z5Q3W4X6Y7Z8A9B{name}"),
            display: name.into(),
            ..PrincipalRef::default()
        }),
        via: "slack".into(),
        decision: Decision::Approve.into(),
        scope: GrantScope::Once.into(),
        time: time(T0 + ms),
        voided: voided.is_some(),
        void_reason: voided.unwrap_or_default().into(),
        ..DecisionView::default()
    }
}

fn two_person(decisions: Vec<DecisionView>) -> Approval {
    let mut a = approval(APPROVAL_ID, "{}");
    a.required_approvals = 2;
    a.decisions = decisions;
    a
}

async fn shown(a: Approval) -> (Value, Value, Value) {
    let d = FakeDaemon::new();
    d.approvals.lock().unwrap()[0] = a;
    let h = start(d, ClientOptions::default(), |_| {}).await;
    let one = h
        .ok("get_approval", json!({"approval_id": APPROVAL_ID}))
        .await;
    let list = h.ok("list_approvals", json!({})).await;
    let ask = format!("arc_ask_{}", APPROVAL_ID.to_ascii_lowercase());
    let why = h.ok("explain_denial", json!({"reason_code": ask})).await;
    (one, list, why)
}

// contract: APR-025
#[tokio::test]
async fn apr_025_progress_shown() {
    // 0 of 2.
    let (one, list, why) = shown(two_person(vec![])).await;
    let want = json!({"recorded": 0, "required": 2, "approvers": [], "voided": []});
    assert_eq!(one["approval"]["approvals"], want);
    assert_eq!(list["approvals"][0]["approvals"], want);
    assert_eq!(why["approval"]["approvals"], want);
    assert!(
        why["next_steps"].to_string().contains(
            "0 of 2 approvals recorded; it needs 2 more approvers who have not decided it"
        ),
        "{why}"
    );

    // 1 of 2: Alice is named, with how and when.
    let (one, list, why) = shown(two_person(vec![by("Alice", 1_000, None)])).await;
    let approvals = &one["approval"]["approvals"];
    assert_eq!(
        (&approvals["recorded"], &approvals["required"]),
        (&json!(1), &json!(2))
    );
    let who: Vec<_> = approvals["approvers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["principal"].as_str().unwrap(), a["via"].as_str().unwrap()))
        .collect();
    assert_eq!(who, [("Alice", "slack")]);
    assert_eq!(list["approvals"][0]["approvals"], *approvals);
    assert!(
        why["next_steps"]
            .to_string()
            .contains("1 of 2 approvals recorded; it needs 1 more approver who has not decided it"),
        "{why}"
    );

    // 2 of 2: both named, nothing left to say.
    let mut done = two_person(vec![by("Alice", 1_000, None), by("Bob", 2_000, None)]);
    done.state = fort_proto::v1::ApprovalState::Approved.into();
    let (one, _, _) = shown(done).await;
    let names: Vec<_> = one["approval"]["approvals"]["approvers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["principal"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Alice", "Bob"]);
    assert_eq!(one["approval"]["approvals"]["recorded"], 2);
}

// contract: APR-025
#[tokio::test]
async fn apr_025_voided_approve_not_counted() {
    let a = two_person(vec![
        by("Alice", 1_000, Some("no_permission")),
        by("Bob", 2_000, None),
    ]);
    let (one, list, why) = shown(a).await;
    let want = json!({
        "recorded": 1, "required": 2,
        "approvers": [{"principal": "Bob", "via": "slack", "at": one["approval"]["decisions"][1]["at"]}],
        "voided": [{"principal": "Alice", "reason": "no_permission"}],
    });
    assert_eq!(one["approval"]["approvals"], want, "{}", pretty(&one));
    assert_eq!(list["approvals"][0]["approvals"], want);
    let decisions = &one["approval"]["decisions"];
    assert_eq!(
        (
            decisions[0]["voided"].clone(),
            decisions[0]["void_reason"].clone()
        ),
        (json!(true), json!("no_permission"))
    );
    assert_eq!(decisions[1]["voided"], json!(false));
    assert!(decisions[1].get("void_reason").is_none());
    assert!(
        why["next_steps"]
            .to_string()
            .contains("1 of 2 approvals recorded"),
        "Alice is not counted: {why}"
    );
}

// contract: APR-025
#[tokio::test]
async fn apr_025_no_more_approvers_asked_once_ended() {
    use fort_proto::v1::ApprovalState;
    // Alice approved; the approval then ended some other way: nobody can add an approval.
    for state in [
        ApprovalState::Denied,
        ApprovalState::Expired,
        ApprovalState::Refused,
        ApprovalState::Approved,
    ] {
        let mut a = two_person(vec![by("Alice", 1_000, None)]);
        a.state = state.into();
        let (_, _, why) = shown(a).await;
        let steps = why["next_steps"].to_string();
        assert!(!steps.contains("approvals recorded"), "{state:?}: {steps}");
    }
}
