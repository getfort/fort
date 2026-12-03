//! An identical call that arrives while a `run` grant's use is being written asks; it never
//! spends a use twice (design/02 §4.5, SPA-399). Fails closed; the smoother design is post-v0
//! (SPA-449).

use std::time::Duration;

use fort_core::approval::{ApprovalState, GrantScope, GrantState};
use fort_core::gate::{GateDecision, ToolCallGate};

use super::grants::granted;
use super::support::{World, post, restart};

// contract: ENF-007 (a use is taken once, atomically)
// contract: APR-004 (a `run` grant is used at most its limit, once per allowed call)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn run_grant_race_identical_call_asks_while_a_use_is_written() {
    let w = World::build(Vec::new(), |c| {
        c.store_timeout = Duration::from_secs(5);
        c.deadline = Duration::from_secs(10);
    })
    .await;
    let run = granted(&w, "api", GrantScope::Run).await;
    let before = w.grant_of(run).await;
    assert_eq!(before.state, GrantState::Active);
    assert!(before.remaining_uses > 2, "a run grant with uses left");
    let left = before.remaining_uses;
    // Call 1 finds the grant; its use is written to the store and the write is held.
    let release = w.repos.stall();
    let gate = w.gate.clone();
    let first = tokio::spawn(async move { gate.evaluate(post(1, &restart("api"))).await });
    w.repos.started.notified().await;
    // Call 2, identical, cannot see the grant while the write is out: it asks.
    let GateDecision::Ask { approval } = w.gate.evaluate(post(1, &restart("api"))).await else {
        panic!("an identical call during the write must ask");
    };
    assert_ne!(approval, run);
    assert_eq!(w.approval(approval).await.state, ApprovalState::Pending);
    assert_eq!(
        w.approvals().await.len(),
        2,
        "the run's approval and the new one"
    );
    // Only call 1's write is in the store: the asking call spent nothing.
    assert_eq!(w.grant_of(run).await.remaining_uses, left - 1);
    // The write finishes: call 1 is allowed, and still exactly one use is spent.
    *w.repos.stalled.lock().unwrap() = None;
    release.notify_one();
    assert!(matches!(
        first.await.unwrap(),
        GateDecision::Allow { stamp: Some(_) }
    ));
    assert_eq!(w.grant_of(run).await.remaining_uses, left - 1);
    // The grant is visible again: the next identical call is allowed and spends one more use.
    let third = w.gate.evaluate(post(1, &restart("api"))).await;
    assert!(matches!(third, GateDecision::Allow { stamp: Some(_) }));
    assert_eq!(w.grant_of(run).await.remaining_uses, left - 2);
    assert_eq!(
        w.approvals().await.len(),
        2,
        "no further approval was opened"
    );
}
