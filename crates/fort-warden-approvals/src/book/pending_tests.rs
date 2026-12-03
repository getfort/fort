use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{ApprovalState, StopCode};
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{DecisionVerdict, StreamRef};
use fort_core::notify::ApprovalEvent;
use fort_core::{OrgId, ReasonCode};
use fort_store::StoreError;
use fort_store::types::ApprovalFilter;

use super::super::test_store::{Rig, T0, agent, ask, at, project};
use super::*;
use crate::book::{BookError, OpenOutcome};

fn all() -> ApprovalFilter {
    ApprovalFilter {
        org: OrgId::default(),
        project: None,
        agent: None,
        state: None,
    }
}

fn opened(o: OpenOutcome) -> ApprovalId {
    match o {
        OpenOutcome::Opened(id) => id,
        other => panic!("expected Opened, got {other:?}"),
    }
}

fn fast() -> ApprovalsConfig {
    ApprovalsConfig {
        open_rate_per_agent_per_min: 600,
        ..ApprovalsConfig::default()
    }
}

#[tokio::test]
async fn enf_008_one_pending_per_key_reused() {
    // contract: ENF-008
    let r = Rig::new(fast());
    let a = agent(1);
    let id = opened(r.book.open_or_reuse(ask(a, 1, 1), at(T0)).await.unwrap());
    let again = r
        .book
        .open_or_reuse(ask(a, 1, 1), at(T0 + 1))
        .await
        .unwrap();
    assert_eq!(again, OpenOutcome::Reused(id));
    // Another generation or another call is another key.
    opened(r.book.open_or_reuse(ask(a, 2, 1), at(T0)).await.unwrap());
    opened(r.book.open_or_reuse(ask(a, 1, 2), at(T0)).await.unwrap());
    let mem = r.store.mem();
    assert_eq!(mem.approvals.len(), 3);
    assert_eq!(r.book.pending_snapshot(&all()).len(), 3);
}

#[tokio::test]
async fn open_records_approval_opened_and_notifies() {
    let r = Rig::new(fast());
    let a = agent(1);
    let id = opened(r.book.open_or_reuse(ask(a, 1, 1), at(T0)).await.unwrap());
    let mem = r.store.mem();
    let stored = &mem.approvals[&id];
    assert_eq!(stored.state, ApprovalState::Pending);
    assert_eq!(stored.requested_at, at(T0));
    // default_ttl 15 min (design/03 §5)
    assert_eq!(stored.expires_at, at(T0 + 15 * 60_000));
    assert_eq!(stored.required_approvals, 1);
    let [draft] = mem.outbox.as_slice() else {
        panic!("one outbox row");
    };
    assert_eq!(draft.stream_id(), &StreamRef::Agent(a).id());
    assert!(matches!(draft.body(), EntryBody::ApprovalOpened(o) if o.approval_id == id));
    let d = draft.decision().unwrap();
    assert_eq!(d.verdict, DecisionVerdict::Ask);
    assert_eq!(d.reason_code, Some(ReasonCode::ask(id)));
    let notes = r.notes.0.lock().unwrap();
    assert!(matches!(notes.as_slice(), [ApprovalEvent::Opened(x)] if x.id == id));
}

#[tokio::test]
async fn probe_approvals_are_not_notified() {
    // R84: the notifier never posts the probe project's approvals; subscribers still see them.
    let r = Rig::new(fast());
    r.book.set_probe_project(Some(project()));
    let mut sub = r.book.subscribe();
    opened(
        r.book
            .open_or_reuse(ask(agent(1), 1, 1), at(T0))
            .await
            .unwrap(),
    );
    assert!(r.notes.0.lock().unwrap().is_empty());
    assert!(matches!(sub.try_recv(), Ok(ApprovalEvent::Opened(_))));
}

#[tokio::test]
async fn apr_007_009_010_caps() {
    // contract: APR-007, APR-009, APR-010
    per_agent_cap().await;
    total_cap().await;
    open_rate().await;
}

/// APR-007: the 21st pending approval of one agent is refused.
async fn per_agent_cap() {
    let r = Rig::new(fast());
    let a = agent(1);
    for call in 0..20 {
        opened(r.book.open_or_reuse(ask(a, 1, call), at(T0)).await.unwrap());
    }
    let over = r.book.open_or_reuse(ask(a, 1, 20), at(T0)).await.unwrap();
    assert_eq!(over, OpenOutcome::CapReached);
    // A repeat of a pending call is still reused at the cap.
    assert!(matches!(
        r.book.open_or_reuse(ask(a, 1, 3), at(T0)).await.unwrap(),
        OpenOutcome::Reused(_)
    ));
    assert_eq!(r.store.mem().approvals.len(), 20);
}

/// APR-009: the 501st pending approval overall is refused.
async fn total_cap() {
    let r = Rig::new(fast());
    for n in 0..25 {
        for call in 0..20 {
            let o = r.book.open_or_reuse(ask(agent(n), 1, call), at(T0)).await;
            opened(o.unwrap());
        }
    }
    let over = r
        .book
        .open_or_reuse(ask(agent(99), 1, 0), at(T0))
        .await
        .unwrap();
    assert_eq!(over, OpenOutcome::CapReached);
    assert_eq!(r.store.mem().approvals.len(), 500);
}

/// APR-010: the 11th open in a minute is refused and opens nothing.
async fn open_rate() {
    let r = Rig::new(ApprovalsConfig::default());
    let a = agent(1);
    for call in 0..10 {
        opened(
            r.book
                .open_or_reuse(ask(a, 1, call), at(T0 + i64::from(call)))
                .await
                .unwrap(),
        );
    }
    let fast_one = r
        .book
        .open_or_reuse(ask(a, 1, 10), at(T0 + 10))
        .await
        .unwrap();
    assert_eq!(fast_one, OpenOutcome::RateLimited);
    assert_eq!(r.store.mem().approvals.len(), 10);
    // Another agent has its own bucket.
    opened(
        r.book
            .open_or_reuse(ask(agent(2), 1, 0), at(T0))
            .await
            .unwrap(),
    );
    // One token refills every 6 s at 10 a minute.
    let later = r
        .book
        .open_or_reuse(ask(a, 1, 10), at(T0 + 6_010))
        .await
        .unwrap();
    opened(later);
    let again = r
        .book
        .open_or_reuse(ask(a, 1, 11), at(T0 + 6_010))
        .await
        .unwrap();
    assert_eq!(again, OpenOutcome::RateLimited);
}

#[tokio::test]
async fn token_bucket_ignores_a_clock_that_goes_back() {
    let mut b = TokenBucket::default();
    for _ in 0..10 {
        assert!(b.try_take(at(T0), 10));
    }
    assert!(!b.try_take(at(T0 - 60_000), 10));
    assert!(!b.try_take(at(T0), 10));
    assert!(b.try_take(at(T0 + 6_000), 10));
}

#[tokio::test]
async fn stop_is_checked_first() {
    let r = Rig::new(fast());
    let a = agent(1);
    opened(r.book.open_or_reuse(ask(a, 1, 1), at(T0)).await.unwrap());
    r.stops.agents.lock().unwrap().insert(a);
    let o = r.book.open_or_reuse(ask(a, 1, 1), at(T0)).await.unwrap();
    assert_eq!(o, OpenOutcome::AgentStopped(StopCode::AgentStopped));
    r.stops.all.store(true, Ordering::SeqCst);
    let o = r
        .book
        .open_or_reuse(ask(agent(2), 1, 1), at(T0))
        .await
        .unwrap();
    assert_eq!(o, OpenOutcome::AgentStopped(StopCode::AllStopped));
}

#[tokio::test]
async fn unbound_or_dropped_stop_switch_counts_as_stopped() {
    let r = Rig::new(fast());
    let book = ApprovalBook::new(r.book.deps.clone());
    book.set_ready(true);
    let o = book
        .open_or_reuse(ask(agent(1), 1, 1), at(T0))
        .await
        .unwrap();
    assert_eq!(o, OpenOutcome::AgentStopped(StopCode::AllStopped));
    let Rig { book, stops, .. } = r;
    drop(stops);
    let o = book
        .open_or_reuse(ask(agent(1), 1, 1), at(T0))
        .await
        .unwrap();
    assert_eq!(o, OpenOutcome::AgentStopped(StopCode::AllStopped));
    // Binding twice keeps the first.
    let other: Arc<dyn fort_core::approval::StopSwitch> =
        Arc::new(super::super::test_store::TestStops::default());
    assert!(!book.bind_stops(Arc::downgrade(&other)));
}

#[tokio::test]
async fn apr_014_open_indexes_only_after_commit() {
    // contract: APR-014
    let r = Rig::new(fast());
    let book = Arc::downgrade(&r.book);
    r.store.on_write(move || {
        let book = book.upgrade().unwrap();
        assert!(book.pending_snapshot(&all()).is_empty());
    });
    opened(
        r.book
            .open_or_reuse(ask(agent(1), 1, 1), at(T0))
            .await
            .unwrap(),
    );
    assert_eq!(r.book.pending_snapshot(&all()).len(), 1);
}

#[tokio::test]
async fn store_failure_opens_nothing_and_spends_the_token() {
    let r = Rig::new(ApprovalsConfig::default());
    let a = agent(1);
    for call in 0..9 {
        opened(r.book.open_or_reuse(ask(a, 1, call), at(T0)).await.unwrap());
    }
    r.store.fail_next(StoreError::Busy);
    let e = r.book.open_or_reuse(ask(a, 1, 9), at(T0)).await;
    assert!(matches!(e, Err(BookError::Store(StoreError::Busy))));
    assert_eq!(r.book.pending_snapshot(&all()).len(), 9);
    // The place under the total cap came back; the rate token did not (no hammering a failing
    // store), so the retry waits for the next token.
    assert_eq!(r.book.pending.total.load(Ordering::SeqCst), 9);
    let o = r.book.open_or_reuse(ask(a, 1, 9), at(T0)).await.unwrap();
    assert_eq!(o, OpenOutcome::RateLimited);
    opened(
        r.book
            .open_or_reuse(ask(a, 1, 9), at(T0 + 6_000))
            .await
            .unwrap(),
    );
    assert_eq!(r.book.pending.total.load(Ordering::SeqCst), 10);
}

#[tokio::test]
async fn existing_row_repairs_the_index() {
    let r = Rig::new(fast());
    let a = agent(1);
    let id = opened(r.book.open_or_reuse(ask(a, 1, 1), at(T0)).await.unwrap());
    // A fresh book that missed it (no rebuild).
    let stale = Rig::over(Arc::clone(&r.store), fast());
    stale.book.set_ready(true);
    let o = stale
        .book
        .open_or_reuse(ask(a, 1, 1), at(T0))
        .await
        .unwrap();
    assert_eq!(o, OpenOutcome::Reused(id));
    assert_eq!(stale.book.pending_snapshot(&all()).len(), 1);
    assert_eq!(stale.book.pending.total.load(Ordering::SeqCst), 1);
    assert_eq!(r.store.mem().approvals.len(), 1);
}

#[tokio::test]
async fn rule_ttl_is_clamped() {
    let r = Rig::new(fast());
    let mut short = ask(agent(1), 1, 1);
    short.ttl = Some(Duration::from_secs(1));
    let id = opened(r.book.open_or_reuse(short, at(T0)).await.unwrap());
    let mut long = ask(agent(1), 1, 2);
    long.ttl = Some(Duration::from_hours(48));
    let id2 = opened(r.book.open_or_reuse(long, at(T0)).await.unwrap());
    let mem = r.store.mem();
    assert_eq!(mem.approvals[&id].expires_at, at(T0 + 60_000));
    assert_eq!(mem.approvals[&id2].expires_at, at(T0 + 24 * 3_600_000));
}

#[tokio::test]
async fn settle_removes_only_on_a_terminal_step() {
    let r = Rig::new(fast());
    let id = opened(
        r.book
            .open_or_reuse(ask(agent(1), 1, 1), at(T0))
            .await
            .unwrap(),
    );
    assert_eq!(r.book.pending.get(id).map(|a| a.id), Some(id));
    let below_quorum = ApprovalStep::Approve { quorum_met: false };
    assert!(r.book.settle(id, below_quorum).is_none());
    assert_eq!(r.book.pending_snapshot(&all()).len(), 1);
    assert!(r.book.settle(id, ApprovalStep::Deny).is_some());
    assert!(r.book.settle(id, ApprovalStep::Deny).is_none());
    assert!(r.book.pending_snapshot(&all()).is_empty());
    assert_eq!(r.book.pending.total.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn nothing_opens_before_rebuild() {
    let r = Rig::over(Arc::default(), fast());
    let o = r.book.open_or_reuse(ask(agent(1), 1, 1), at(T0)).await;
    assert!(matches!(o, Err(BookError::Internal)));
    assert!(r.store.mem().approvals.is_empty());
    r.book.rebuild(at(T0)).await.unwrap();
    opened(
        r.book
            .open_or_reuse(ask(agent(1), 1, 1), at(T0))
            .await
            .unwrap(),
    );
}

#[tokio::test]
async fn a_cancelled_caller_still_lands_the_open_in_the_index() {
    // contract: APR-007, APR-014 — a committed open counts and is indexed even when the gate's
    // timeout dropped the caller.
    let r = Rig::new(fast());
    let release = r.store.stall();
    tokio::select! {
        biased;
        _ = r.book.open_or_reuse(ask(agent(1), 1, 1), at(T0)) => panic!("the write stalls"),
        () = std::future::ready(()) => {}
    }
    release.notify_one();
    for _ in 0..100 {
        if !r.book.pending_snapshot(&all()).is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(r.store.mem().approvals.len(), 1);
    assert_eq!(r.book.pending_snapshot(&all()).len(), 1);
    assert_eq!(r.book.pending.total.load(Ordering::SeqCst), 1);
    assert!(matches!(
        r.book
            .open_or_reuse(ask(agent(1), 1, 1), at(T0))
            .await
            .unwrap(),
        OpenOutcome::Reused(_)
    ));
}

#[tokio::test]
async fn the_total_count_never_wraps() {
    let r = Rig::new(fast());
    let id = opened(
        r.book
            .open_or_reuse(ask(agent(1), 1, 1), at(T0))
            .await
            .unwrap(),
    );
    r.book.pending.total.store(0, Ordering::SeqCst);
    assert!(r.book.settle(id, ApprovalStep::Expire).is_some());
    assert_eq!(r.book.pending.total.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_agent_barrier_holds_off_opens() {
    // M05b/M05d hold it around a refusal, so no open of the agent commits in between.
    let r = Rig::new(fast());
    let barrier = r.book.agent_barrier(agent(1)).await;
    let book = Arc::clone(&r.book);
    let open = tokio::spawn(async move { book.open_or_reuse(ask(agent(1), 1, 1), at(T0)).await });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(r.store.mem().approvals.is_empty());
    // Another agent is not held.
    opened(
        r.book
            .open_or_reuse(ask(agent(2), 1, 1), at(T0))
            .await
            .unwrap(),
    );
    drop(barrier);
    opened(open.await.unwrap().unwrap());
}

#[tokio::test]
async fn a_place_taken_before_a_rebuild_does_not_skew_the_new_count() {
    // contract: APR-009 — an open in flight across a rebuild must not leave `total` below the
    // number of indexed approvals.
    let r = Rig::new(fast());
    let release = r.store.stall();
    let book = Arc::clone(&r.book);
    let open = tokio::spawn(async move { book.open_or_reuse(ask(agent(1), 1, 1), at(T0)).await });
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    // The open holds its place; a rebuild resets the count, then the open commits.
    r.book.pending.clear();
    release.notify_one();
    opened(open.await.unwrap().unwrap());
    assert_eq!(r.book.pending_snapshot(&all()).len(), 1);
    assert_eq!(r.book.pending.total.load(Ordering::SeqCst), 1);
}
