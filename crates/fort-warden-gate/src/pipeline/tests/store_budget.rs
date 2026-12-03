//! The two waits of an approval open, bounded apart (SPA-617): the store request gets
//! `gate.store_timeout` once the agent's open lock is held (`arc_fail_store`); the wait for that
//! lock is bounded by the decision deadline only (`arc_fail_timeout`).

use std::time::Duration;

use fort_core::gate::ToolCallGate;
use fort_core::reason::codes;

use super::super::FINISH_MARGIN;
use super::support::{World, post, restart};

/// The store request's budget and the decision deadline of these tests.
const STORE: Duration = Duration::from_millis(100);
const DEADLINE: Duration = Duration::from_secs(1);

async fn world() -> World {
    World::build(Vec::new(), |c| {
        c.store_timeout = STORE;
        c.deadline = DEADLINE;
    })
    .await
}

// contract: ENF-011 (a store request that outlasts `gate.store_timeout` denies `arc_fail_store`,
// as before: only the lock wait left that budget)
#[tokio::test(start_paused = true)]
async fn enf_011_a_store_request_past_the_timeout_denies_fail_store() {
    let w = world().await;
    // The open's write commits and then answers late: the request outlasts the timeout.
    let release = w.approvals.stall_open();
    let got = w.eval(post(1, &restart("api"))).await;
    assert_eq!(got, codes::FAIL_STORE.as_str());
    *w.approvals.stalled.lock().unwrap() = None;
    release.notify_one();
    w.gate.drain_late().await;
}

/// Two asks of one agent for different calls: the first's open write is held (it holds the
/// agent's open lock until it returns), the second queues on the lock. `held_for` later the write
/// is released. Returns the two answers.
async fn queued_behind_a_held_open(held_for: Duration) -> (String, String) {
    let w = world().await;
    let release = w.approvals.stall_open();
    let (g1, g2) = (w.gate.clone(), w.gate.clone());
    let r1 = post(1, &restart("api"));
    let r2 = post(1, &restart("other"));
    let (q1, q2) = (r1.clone(), r2.clone());
    let first = tokio::spawn(async move { g1.evaluate(q1).await });
    w.approvals.entered.notified().await;
    let second = tokio::spawn(async move { g2.evaluate(q2).await });
    tokio::time::sleep(held_for).await;
    *w.approvals.stalled.lock().unwrap() = None;
    release.notify_one();
    let (first, second) = (first.await.unwrap(), second.await.unwrap());
    w.gate.drain_late().await;
    (w.outcome(&r1, &first), w.outcome(&r2, &second))
}

// contract: ENF-015 (a wait for the agent's open lock longer than `gate.store_timeout` but within
// the decision deadline is not a store failure: the ask opens)
#[tokio::test(start_paused = true)]
async fn enf_015_a_lock_wait_past_the_store_timeout_still_opens() {
    let (_first, second) = queued_behind_a_held_open(STORE * 3 / 2 + STORE).await;
    assert_eq!(
        second, "ask",
        "waiting behind another open is not the store's failure"
    );
}

// contract: ENF-015 (a lock wait that outlasts the decision deadline answers `arc_fail_timeout`,
// not `arc_fail_store`: the store is not at fault)
#[tokio::test(start_paused = true)]
async fn enf_015_a_lock_wait_past_the_deadline_denies_timeout() {
    let (_first, second) = queued_behind_a_held_open(DEADLINE * 2).await;
    assert_eq!(second, codes::FAIL_TIMEOUT.as_str());
}

// contract: ENF-011 (no time left for an open: the call denies `arc_fail_timeout` and nothing is
// sent to the book, so no approval is committed for a call that is denied)
#[tokio::test(start_paused = true)]
async fn enf_011_no_time_left_opens_no_approval() {
    // A deadline of exactly the finish margin: the ask is reached with nothing to spend.
    let w = World::build(Vec::new(), |c| {
        c.store_timeout = STORE;
        c.deadline = FINISH_MARGIN;
    })
    .await;
    let got = w.eval(post(1, &restart("api"))).await;
    assert_eq!(got, codes::FAIL_TIMEOUT.as_str());
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    w.gate.drain_late().await;
    assert!(w.approvals().await.is_empty(), "no approval was committed");
}
