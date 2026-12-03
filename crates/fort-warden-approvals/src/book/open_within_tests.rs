//! `open_or_reuse_within` (SPA-617): the store request has its own budget, counted from the moment
//! the agent's open lock is held. Paused time, so the margins are exact.

use std::sync::Arc;
use std::time::Duration;

use fort_config::approvals::ApprovalsConfig;
use fort_core::OrgId;
use fort_store::types::ApprovalFilter;

use super::super::test_store::{Rig, T0, agent, ask, at};
use crate::book::{BookError, OpenOutcome};

/// The budget of the store request in these tests.
const BUDGET: Duration = Duration::from_millis(50);

fn all() -> ApprovalFilter {
    ApprovalFilter {
        org: OrgId::default(),
        project: None,
        agent: None,
        state: None,
    }
}

fn fast() -> ApprovalsConfig {
    ApprovalsConfig {
        open_rate_per_agent_per_min: 600,
        ..ApprovalsConfig::default()
    }
}

// contract: ENF-011 (design/02 §6.3: a store request past its budget is the caller's failure, and
// the write still lands: APR-014)
#[tokio::test(start_paused = true)]
async fn open_or_reuse_within_bounds_the_store_request_and_the_write_still_lands() {
    let r = Rig::new(fast());
    let release = r.store.stall();
    let got = r
        .book
        .open_or_reuse_within(ask(agent(1), 1, 1), at(T0), BUDGET)
        .await;
    assert!(matches!(got, Err(BookError::Internal)), "{got:?}");
    release.notify_one();
    for _ in 0..100 {
        if !r.book.pending_snapshot(&all()).is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(r.book.pending_snapshot(&all()).len(), 1, "the open landed");
    assert!(matches!(
        r.book
            .open_or_reuse(ask(agent(1), 1, 1), at(T0))
            .await
            .unwrap(),
        OpenOutcome::Reused(_)
    ));
}

// contract: ENF-015 (the wait for the agent's open lock is not the store request's budget: the
// gate bounds it by its decision deadline)
#[tokio::test(start_paused = true)]
async fn the_budget_starts_once_the_agents_open_lock_is_held() {
    let r = Rig::new(fast());
    let release = r.store.stall();
    let book = Arc::clone(&r.book);
    // The first open holds the agent's lock while its write is stalled; the second, another call
    // of the same agent, queues on the lock for four times its budget.
    let first = tokio::spawn(async move { book.open_or_reuse(ask(agent(1), 1, 1), at(T0)).await });
    tokio::task::yield_now().await;
    let book = Arc::clone(&r.book);
    let second = tokio::spawn(async move {
        book.open_or_reuse_within(ask(agent(1), 2, 1), at(T0), BUDGET)
            .await
    });
    tokio::time::sleep(BUDGET * 4).await;
    // The second's own write then takes 20 ms: inside its budget, though the lock wait before it
    // was four times the budget.
    release.notify_one();
    let slow = r.store.stall();
    tokio::time::sleep(Duration::from_millis(20)).await;
    slow.notify_one();
    assert!(matches!(
        first.await.unwrap().unwrap(),
        OpenOutcome::Opened(_)
    ));
    let got = second.await.unwrap();
    assert!(
        matches!(got, Ok(OpenOutcome::Opened(_))),
        "the lock wait was not counted: {got:?}"
    );
}
