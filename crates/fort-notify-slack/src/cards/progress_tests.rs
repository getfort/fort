#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use fort_core::ActorRef;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, Decision, GrantScope, StepUpVia, VoidReason,
};
use fort_core::identity::PrincipalId;
use fort_core::time::TimestampMs;
use serde_json::{Value, json};
use ulid::Ulid;

use super::{Progress, names_text};
use crate::cards::{Buttons, CardFacts, Status, card, mint_values, status_line};
use crate::mac::ActionKey;
use crate::test_fixtures::{NOW, agent, approval};

fn two_person() -> Approval {
    let mut a = approval(1, "restart_deployment", &json!({}));
    a.required_approvals = 2;
    a
}

fn approve(a: &Approval, who: u128, scope: GrantScope, ms: i64) -> ApprovalDecisionRecord {
    let p = PrincipalId::from_ulid(Ulid::from_parts(5, who));
    ApprovalDecisionRecord {
        local_credential_epoch: None,

        approval_id: a.id,
        decided_by: ActorRef::principal(p),
        principal_id: Some(p),
        via: StepUpVia::Slack,
        step_up_ref: format!("slack:env-{who}"),
        decision: Decision::Approve,
        scope,
        comment: None,
        at: TimestampMs::from_millis(NOW.as_millis() + ms),
        voided: None,
    }
}

/// The names the tests use: principal 1 is Alice, 2 is Bob.
fn named(d: &ApprovalDecisionRecord) -> String {
    match d.principal_id.unwrap().to_string() {
        id if id == PrincipalId::from_ulid(Ulid::from_parts(5, 1)).to_string() => "Alice".into(),
        _ => "Bob".into(),
    }
}

fn live(a: &Approval, p: Option<&Progress>) -> Value {
    let values = mint_values(&ActionKey::from_bytes([0x11; 32]), a, "AAAAAAAAAAAAAAAA").unwrap();
    let ag = agent();
    let f = CardFacts {
        approval: a,
        agent: &ag,
        render_max_chars: 2_500,
        confirm_dialog: false,
        progress: p,
    };
    card(&f, &Buttons::Live(&values))
}

fn text(c: &Value) -> String {
    c.to_string()
}

fn action_ids(c: &Value) -> Vec<String> {
    c.as_array()
        .unwrap()
        .iter()
        .filter(|b| b["type"] == "actions")
        .flat_map(|b| b["elements"].as_array().unwrap())
        .map(|e| e["action_id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn apr_025_progress_shown() {
    // contract: APR-025
    let a = two_person();
    // 0 of 2: the context line says two approvers are needed; every button is there.
    let c = live(&a, None);
    assert!(text(&c).contains("· needs 2 approvers"), "{c}");
    assert_eq!(
        action_ids(&c),
        [
            "arc_approve_once",
            "arc_approve_run",
            "arc_deny",
            "arc_stop_agent"
        ]
    );
    let solo = approval(2, "restart_deployment", &json!({}));
    assert!(
        !text(&live(&solo, None)).contains("approvers"),
        "one person"
    );

    // 1 of 2: who approved, the tally, and what is left; the scope is fixed to once.
    let one = vec![approve(&a, 1, GrantScope::Once, 0)];
    let p = Progress::of(2, &one, named);
    let c = live(&a, Some(&p));
    assert!(
        text(&c).contains("Approved once by Alice at 14:22 UTC · 1 of 2 · needs 1 more approver"),
        "{c}"
    );
    assert_eq!(
        action_ids(&c),
        ["arc_approve_once", "arc_deny", "arc_stop_agent"]
    );

    // The first approve was for the run: only that approve button is left.
    let run = vec![approve(&a, 1, GrantScope::Run, 0)];
    let c = live(&a, Some(&Progress::of(2, &run, named)));
    assert!(text(&c).contains("Approved for this run by Alice"), "{c}");
    assert_eq!(
        action_ids(&c),
        ["arc_approve_run", "arc_deny", "arc_stop_agent"]
    );

    // 2 of 2: the final card names both approvers and has no buttons.
    let two = [one, vec![approve(&a, 2, GrantScope::Once, 60_000)]].concat();
    let p = Progress::of(2, &two, named);
    assert_eq!(p.approvers, ["Alice", "Bob"]);
    assert_eq!(names_text(&p.approvers), "Alice and Bob");
    let s = Status::Approved {
        scope: GrantScope::Once,
        by: names_text(&p.approvers),
        at: NOW,
    };
    assert_eq!(
        status_line(&s, Some(&a)),
        "Approved once by Alice and Bob at 14:22 UTC"
    );
    let three = ["A".to_owned(), "B".to_owned(), "C".to_owned()];
    assert_eq!(names_text(&three), "A, B and C");
}

#[test]
fn apr_025_voided_approve_not_counted() {
    // contract: APR-025
    let a = two_person();
    let mut alice = approve(&a, 1, GrantScope::Once, 0);
    alice.voided = Some((NOW, VoidReason::NoPermission));
    let bob = approve(&a, 2, GrantScope::Once, 60_000);
    let p = Progress::of(2, &[alice, bob], named);
    assert_eq!((p.have, p.approvers.clone()), (1, vec!["Bob".to_owned()]));
    let c = live(&a, Some(&p));
    let t = text(&c);
    assert!(t.contains("Approved once by Bob at"), "{t}");
    assert!(t.contains("1 of 2 · needs 1 more approver"), "{t}");
    assert!(
        t.contains("Alice no longer counts: they can no longer approve here"),
        "{t}"
    );
    assert!(!t.contains("by Alice") && !t.contains("Alice,"), "{t}");
    // Her approve fixed the scope even though it no longer counts.
    assert_eq!(p.scope, Some(GrantScope::Once));
    assert!(!action_ids(&c).contains(&"arc_approve_run".to_owned()));
}

#[test]
fn credential_epoch_void_has_plain_language_reason() {
    // contract: APR-025
    assert_eq!(
        super::void_text(VoidReason::CredentialChanged),
        "their local credentials changed"
    );
}
