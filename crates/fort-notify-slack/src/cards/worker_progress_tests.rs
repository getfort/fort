//! The card worker's two-person progress (design/03 §3.15, APR-025): a below-quorum approve
//! updates the live card, a first post shows what was recorded before it, and a final card keeps
//! who approved and who no longer counts.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;

use fort_core::ActorRef;
use fort_core::Clock as _;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalState, Decision, GrantScope, StepUpVia,
};
use fort_core::identity::PrincipalId;
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use serde_json::Value;
use ulid::Ulid;

use super::{World, add, settle, world};

/// Alice (principal 5/1) and Bob (5/2) approve `a` once each, by Slack, in recording order.
fn approve(w: &World, a: &Approval, who: u128, name: &str) -> ApprovalEvent {
    let p = PrincipalId::from_ulid(Ulid::from_parts(5, who));
    w.store.names.lock().unwrap().insert(p, name.to_owned());
    let rec = ApprovalDecisionRecord {
        local_credential_epoch: None,

        approval_id: a.id,
        decided_by: ActorRef::principal(p),
        principal_id: Some(p),
        via: StepUpVia::Slack,
        step_up_ref: format!("slack:env-{who}"),
        decision: Decision::Approve,
        scope: GrantScope::Once,
        comment: None,
        at: w.clock.now(),
        voided: None,
    };
    let mut shown = a.clone();
    let mut g = w.store.decisions.lock().unwrap();
    let mine = g.entry(a.id).or_default();
    mine.push(rec);
    // The second approve reaches the quorum and ends the approval.
    if mine.len() >= usize::from(a.required_approvals) {
        shown.state = ApprovalState::Approved;
        shown.decided_at = Some(w.clock.now());
        w.store
            .approvals
            .lock()
            .unwrap()
            .insert(a.id, shown.clone());
    }
    ApprovalEvent::Decided {
        approval: Arc::new(shown),
        decided_by: ActorRef::principal(p),
        via: StepUpVia::Slack,
        decision: Decision::Approve,
        scope: GrantScope::Once,
    }
}

fn action_ids(update: &Value) -> Vec<String> {
    let blocks = update["blocks"].as_array().unwrap();
    blocks
        .iter()
        .filter(|b| b["type"] == "actions")
        .flat_map(|b| b["elements"].as_array().unwrap())
        .map(|e| e["action_id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test(start_paused = true)]
async fn apr_025_slack_worker_keeps_buttons_below_quorum() {
    // contract: APR-025
    let w = world(8);
    let mut two = (*add(&w, 1, "pa", false)).clone();
    two.required_approvals = 2;
    w.store
        .approvals
        .lock()
        .unwrap()
        .insert(two.id, two.clone());
    w.notifier
        .notify(ApprovalEvent::Opened(Arc::new(two.clone())));
    settle().await;

    // Alice approves once: the card shows it and keeps the deny button and the once button.
    w.notifier.notify(approve(&w, &two, 1, "Alice"));
    settle().await;
    let calls = w.slack.calls();
    let updates: Vec<_> = calls.iter().filter(|c| c.method == "update").collect();
    assert_eq!(updates.len(), 1, "{calls:?}");
    let text = updates[0].body.to_string();
    assert!(text.contains("Approved once by Alice at"), "{text}");
    assert!(text.contains("1 of 2 · needs 1 more approver"), "{text}");
    assert_eq!(
        action_ids(&updates[0].body),
        ["arc_approve_once", "arc_deny", "arc_stop_agent"],
        "the run button is gone: the first approve fixed the scope"
    );
    assert_eq!(updates[0].body["ts"], "1.1", "the posted card is updated");
    // The buttons are bound to the posted card's nonce: the same press values as the post's.
    let value = |body: &Value, id: &str| {
        let blocks = body["blocks"].as_array().unwrap();
        let buttons = blocks
            .iter()
            .flat_map(|b| b["elements"].as_array().into_iter().flatten());
        let b = buttons.clone().find(|e| e["action_id"] == id).unwrap();
        b["value"].clone()
    };
    let post = calls.iter().find(|c| c.method == "post").unwrap();
    for id in ["arc_approve_once", "arc_deny", "arc_stop_agent"] {
        assert_eq!(value(&updates[0].body, id), value(&post.body, id), "{id}");
    }

    // Bob's approve reaches the quorum: the buttons go and both names show.
    w.notifier.notify(approve(&w, &two, 2, "Bob"));
    settle().await;
    let calls = w.slack.calls();
    let last = calls.last().unwrap();
    assert_eq!(last.method, "update");
    assert!(action_ids(&last.body).is_empty(), "{}", last.body);
    let text = last.body.to_string();
    assert!(text.contains("Approved once by Alice and Bob at"), "{text}");
    w.ctx.shutdown.cancel();
}

#[tokio::test(start_paused = true)]
async fn apr_025_slack_progress_before_post_and_after_deny() {
    // contract: APR-025
    let w = world(8);
    // An approve recorded before the card exists: the post shows it, with the scope fixed.
    let mut two = (*add(&w, 1, "pa", false)).clone();
    two.required_approvals = 2;
    w.store
        .approvals
        .lock()
        .unwrap()
        .insert(two.id, two.clone());
    let early = approve(&w, &two, 1, "Alice");
    w.notifier.notify(early);
    settle().await;
    assert!(
        w.slack.calls().is_empty(),
        "no card yet, so nothing to update"
    );
    w.notifier
        .notify(ApprovalEvent::Opened(Arc::new(two.clone())));
    settle().await;
    let calls = w.slack.calls();
    let post = calls.iter().find(|c| c.method == "post").unwrap();
    let text = post.body.to_string();
    assert!(text.contains("Approved once by Alice at"), "{text}");
    assert_eq!(
        action_ids(&post.body),
        ["arc_approve_once", "arc_deny", "arc_stop_agent"]
    );

    // A deny ends it: the card keeps who approved before it ended.
    let mut denied = two.clone();
    denied.state = ApprovalState::Denied;
    denied.decided_at = Some(w.clock.now());
    w.store
        .approvals
        .lock()
        .unwrap()
        .insert(two.id, denied.clone());
    w.notifier.notify(ApprovalEvent::Decided {
        approval: Arc::new(denied),
        decided_by: ActorRef::principal(PrincipalId::from_ulid(Ulid::from_parts(5, 2))),
        via: StepUpVia::Slack,
        decision: Decision::Deny,
        scope: GrantScope::Once,
    });
    settle().await;
    let calls = w.slack.calls();
    let last = calls.last().unwrap();
    assert!(action_ids(&last.body).is_empty());
    let text = last.body.to_string();
    assert!(text.contains("Denied by"), "{text}");
    assert!(
        text.contains("Approvals recorded before it ended: Alice · 1 of 2"),
        "{text}"
    );

    w.ctx.shutdown.cancel();
}

#[tokio::test(start_paused = true)]
async fn apr_025_slack_final_card_keeps_voided_approver() {
    // contract: APR-025
    let w = world(8);
    // Quorum with an approver voided: the final card keeps saying she no longer counts.
    let mut other = (*add(&w, 2, "pa", false)).clone();
    other.required_approvals = 2;
    w.store
        .approvals
        .lock()
        .unwrap()
        .insert(other.id, other.clone());
    w.notifier
        .notify(ApprovalEvent::Opened(Arc::new(other.clone())));
    settle().await;
    let _ = approve(&w, &other, 1, "Alice");
    {
        let mut g = w.store.decisions.lock().unwrap();
        let alice = g.get_mut(&other.id).unwrap().first_mut().unwrap();
        alice.voided = Some((w.clock.now(), fort_core::approval::VoidReason::NoPermission));
    }
    let bob = approve(&w, &other, 2, "Bob");
    // The first approve no longer counts, so Bob alone is below the quorum: end it by hand.
    let mut ended = other.clone();
    ended.state = ApprovalState::Approved;
    ended.decided_at = Some(w.clock.now());
    w.store
        .approvals
        .lock()
        .unwrap()
        .insert(other.id, ended.clone());
    let ApprovalEvent::Decided { decided_by, .. } = bob else {
        panic!("a decided event")
    };
    w.notifier.notify(ApprovalEvent::Decided {
        approval: Arc::new(ended),
        decided_by,
        via: StepUpVia::Slack,
        decision: Decision::Approve,
        scope: GrantScope::Once,
    });
    settle().await;
    let calls = w.slack.calls();
    let text = calls.last().unwrap().body.to_string();
    assert!(text.contains("Approved once by Bob at"), "{text}");
    assert!(
        text.contains("Alice no longer counts: they can no longer approve here"),
        "{text}"
    );
    assert!(!text.contains("Alice and"), "{text}");
    w.ctx.shutdown.cancel();
}
