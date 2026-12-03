use std::sync::Arc;
use std::time::Duration;

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{Approval, GrantKey, GrantScope, GrantState};
use fort_core::mcp::GrantHash;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{Generation, TimestampMs};
use fort_store::StoreError;

use super::super::test_store::{Rig, T0, agent, ask, at, decision, grant_for, key_of};
use super::*;
use crate::book::OpenOutcome;

/// Opens an approval for `call` and approves it the way M05b's decide does: the store commits
/// the decision and grant, then the book settles the approval and indexes the grant.
async fn granted(r: &Rig, call: u8, scope: GrantScope, uses: u32) -> (Approval, Grant) {
    let OpenOutcome::Opened(id) = r
        .book
        .open_or_reuse(ask(agent(1), 1, call), at(T0))
        .await
        .unwrap()
    else {
        panic!("not opened");
    };
    let a = r.store.mem().approvals[&id].clone();
    let g = grant_for(&a, u128::from(call), scope, uses, Duration::from_mins(10));
    r.store.commit_decision(id, Some(&g), at(T0));
    let step = crate::model::ApprovalStep::Approve { quorum_met: true };
    assert!(r.book.settle(id, step).is_some());
    r.book.grants.insert(&g, &a);
    (a, g)
}

fn rig() -> Rig {
    Rig::new(ApprovalsConfig::default())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn apr_004_once_consumed_once() {
    // contract: APR-004, ENF-007 — 64 concurrent retries of an approved once call: one allowed.
    let r = rig();
    let (a, g) = granted(&r, 1, GrantScope::Once, 1).await;
    let key = key_of(&a);
    let mut tasks = Vec::new();
    for n in 0..64 {
        let book = Arc::clone(&r.book);
        tasks.push(tokio::spawn(async move {
            let now = at(T0 + 1);
            let Some(found) = book.lookup_grant(&key, now) else {
                return false;
            };
            let out = book.consume_all(&[found], decision(n), now).await.unwrap();
            matches!(out, ConsumeOutcome::Consumed(_))
        }));
    }
    let mut allowed = 0;
    for t in tasks {
        allowed += usize::from(t.await.unwrap());
    }
    assert_eq!(allowed, 1);
    assert_eq!(r.store.mem().grants[&g.id].state, GrantState::Exhausted);
    assert_eq!(r.store.mem().consumed_by.len(), 1);
    // The index, not only the store's compare-and-set, let a single retry through to the store.
    assert_eq!(
        r.store
            .consume_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(r.book.lookup_grant(&key, at(T0 + 2)), None);
    assert!(r.book.grants.snapshot().is_empty());
}

#[tokio::test]
async fn apr_004_run_grant_scope() {
    // contract: APR-004, APR-015 — a run grant matches only its own agent, generation and call.
    let r = rig();
    let (a, g) = granted(&r, 1, GrantScope::Run, 3).await;
    let key = key_of(&a);
    let now = at(T0 + 1);
    let found = r.book.lookup_grant(&key, now).unwrap();
    assert_eq!(found.scope, GrantScope::Run);
    assert_eq!(found.id, g.id);
    let next_gen = GrantKey {
        generation: Generation::new(2).unwrap(),
        ..key
    };
    let other_args = GrantKey {
        grant_hash: GrantHash::from_bytes([2; 32]),
        ..key
    };
    let other_agent = GrantKey {
        agent_id: agent(2),
        ..key
    };
    for k in [next_gen, other_args, other_agent] {
        assert_eq!(r.book.lookup_grant(&k, now), None);
    }
    // Bounded by its uses (`run_grant_max_uses`)…
    for n in 0..3 {
        let f = r.book.lookup_grant(&key, now).unwrap();
        let out = r.book.consume_all(&[f], decision(n), now).await.unwrap();
        assert!(matches!(out, ConsumeOutcome::Consumed(_)));
    }
    assert_eq!(r.book.lookup_grant(&key, now), None);
    // …and by its expiry (`run_grant_ttl`).
    let (b, _) = granted(&r, 3, GrantScope::Run, 3).await;
    let end = TimestampMs::from_millis(T0 + 600_000);
    assert!(r.book.lookup_grant(&key_of(&b), at(T0 + 599_999)).is_some());
    assert_eq!(r.book.lookup_grant(&key_of(&b), end), None);
    let stale = GrantRef {
        id: GrantId::from_ulid(ulid::Ulid::from_parts(3, 3)),
        key: key_of(&b),
        scope: GrantScope::Run,
        step_up: StepUpRequirement::Any,
        required_approvals: 1,
    };
    let out = r
        .book
        .consume_all(&[stale], decision(9), end)
        .await
        .unwrap();
    assert_eq!(out, ConsumeOutcome::LostRace);
}

#[tokio::test]
async fn grant_ref_carries_its_approval_step_up() {
    // R83: the gate needs the approval's step_up to refuse an `any` grant under an OIDC ask.
    let r = rig();
    let (a, _) = granted(&r, 1, GrantScope::Once, 1).await;
    let found = r.book.lookup_grant(&key_of(&a), at(T0)).unwrap();
    assert_eq!(found.step_up, StepUpRequirement::Any);
}

#[tokio::test]
async fn consume_is_all_or_none() {
    // contract: ENF-017 (book side) — a batch with one spent grant consumes none.
    let r = rig();
    let (a, _) = granted(&r, 1, GrantScope::Run, 5).await;
    let (b, _) = granted(&r, 2, GrantScope::Once, 1).await;
    let now = at(T0 + 1);
    let ga = r.book.lookup_grant(&key_of(&a), now).unwrap();
    let gb = r.book.lookup_grant(&key_of(&b), now).unwrap();
    let out = r.book.consume_all(&[gb], decision(1), now).await.unwrap();
    assert!(matches!(out, ConsumeOutcome::Consumed(_)));
    let out = r
        .book
        .consume_all(&[ga, gb], decision(2), now)
        .await
        .unwrap();
    assert_eq!(out, ConsumeOutcome::LostRace);
    let left = r.book.lookup_grant(&key_of(&a), now).unwrap();
    assert_eq!(left.id, ga.id);
    let snap = r.book.grants.snapshot();
    assert_eq!(
        snap.iter()
            .map(|(_, e)| e.remaining_uses)
            .collect::<Vec<_>>(),
        [5]
    );
    assert_eq!(r.store.mem().grants[&ga.id].remaining_uses, 5);
}

#[tokio::test]
async fn the_same_run_grant_twice_in_one_batch_takes_two_uses() {
    let rig = rig();
    let (run, grant) = granted(&rig, 1, GrantScope::Run, 2).await;
    let now = at(T0 + 1);
    let found = rig.book.lookup_grant(&key_of(&run), now).unwrap();
    let out = rig
        .book
        .consume_all(&[found, found], decision(1), now)
        .await;
    assert_eq!(
        out.unwrap(),
        ConsumeOutcome::Consumed(vec![grant.id, grant.id])
    );
    assert_eq!(
        rig.store.mem().grants[&grant.id].state,
        GrantState::Exhausted
    );
    let (once, _) = granted(&rig, 2, GrantScope::Once, 1).await;
    let found = rig.book.lookup_grant(&key_of(&once), now).unwrap();
    let out = rig
        .book
        .consume_all(&[found, found], decision(2), now)
        .await
        .unwrap();
    assert_eq!(out, ConsumeOutcome::LostRace);
}

#[tokio::test]
async fn store_error_restores_the_grant() {
    // contract: ENF-011 (book side) — a failed write consumes nothing.
    let r = rig();
    let (a, g) = granted(&r, 1, GrantScope::Once, 1).await;
    let now = at(T0 + 1);
    let f = r.book.lookup_grant(&key_of(&a), now).unwrap();
    r.store.fail_next(StoreError::Busy);
    let out = r.book.consume_all(&[f], decision(2), now).await;
    assert!(matches!(out, Err(BookError::Store(StoreError::Busy))));
    assert_eq!(r.book.lookup_grant(&key_of(&a), now), Some(f));
    assert_eq!(r.store.mem().grants[&g.id].remaining_uses, 1);
    assert!(matches!(
        r.book.consume_all(&[], decision(3), now).await,
        Err(BookError::Internal)
    ));
}

#[tokio::test]
async fn a_store_conflict_forgets_the_stale_grant() {
    // The index disagreed with the store: the stale grant must not hide a newer one.
    let r = rig();
    let (a, _) = granted(&r, 1, GrantScope::Run, 5).await;
    let now = at(T0 + 1);
    let f = r.book.lookup_grant(&key_of(&a), now).unwrap();
    r.store.conflict_next_consume();
    let out = r.book.consume_all(&[f], decision(1), now).await.unwrap();
    assert_eq!(out, ConsumeOutcome::LostRace);
    assert_eq!(r.book.lookup_grant(&key_of(&a), now), None);
    let newer = grant_for(&a, 50, GrantScope::Once, 1, Duration::from_mins(10));
    r.store.edit(|m| {
        m.grants.insert(newer.id, newer.clone());
    });
    r.book.grants.insert(&newer, &a);
    let found = r.book.lookup_grant(&key_of(&a), now).unwrap();
    assert_eq!(found.id, newer.id);
    let out = r
        .book
        .consume_all(&[found], decision(2), now)
        .await
        .unwrap();
    assert!(matches!(out, ConsumeOutcome::Consumed(_)));
}

#[tokio::test]
async fn a_cancelled_caller_still_lands_the_write_in_the_index() {
    // The gate drops `consume_all` when `store_timeout` fires mid-write; the store commits
    // later and the index must follow it, not restore the use (the grant is spent).
    let r = rig();
    let (a, g) = granted(&r, 1, GrantScope::Once, 1).await;
    let now = at(T0 + 1);
    let f = r.book.lookup_grant(&key_of(&a), now).unwrap();
    let release = r.store.stall();
    let batch = [f];
    tokio::select! {
        biased;
        _ = r.book.consume_all(&batch, decision(1), now) => panic!("the write stalls"),
        () = std::future::ready(()) => {}
    }
    // While the write is in flight the grant is hidden (fail closed).
    assert_eq!(r.book.lookup_grant(&key_of(&a), now), None);
    release.notify_one();
    for _ in 0..100 {
        if !r.store.mem().consumed_by.is_empty() && r.book.grants.snapshot().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(r.store.mem().grants[&g.id].state, GrantState::Exhausted);
    assert_eq!(r.book.lookup_grant(&key_of(&a), now), None);
    assert!(r.book.grants.snapshot().is_empty());
}

// contract: APR-018
// contract: ENF-011
#[tokio::test]
async fn consume_revoked_while_writing() {
    let r = rig();
    let (a, g) = granted(&r, 1, GrantScope::Run, 5).await;
    let now = at(T0 + 1);
    let f = r.book.lookup_grant(&key_of(&a), now).unwrap();
    let release = r.store.stall();
    let book = Arc::clone(&r.book);
    let consume = tokio::spawn(async move { book.consume_all(&[f], decision(1), now).await });
    while r.book.lookup_grant(&key_of(&a), now).is_some() {
        tokio::task::yield_now().await;
    }
    // A clock-regression sweep or a rebase revokes it, memory first, mid-write; the store's
    // row is still active, so its consume commits.
    r.book.grants.remove(&[g.id]);
    release.notify_one();
    // The use is spent and reported as such, never as a race that consumed nothing.
    let out = consume.await.unwrap().unwrap();
    assert_eq!(out, ConsumeOutcome::Revoked(vec![g.id]));
    assert_eq!(r.book.lookup_grant(&key_of(&a), now), None);
    assert!(!r.store.mem().consumed_by.is_empty());
}

#[tokio::test]
async fn nothing_is_consumed_before_rebuild() {
    let r = rig();
    let (a, _) = granted(&r, 1, GrantScope::Once, 1).await;
    let f = r.book.lookup_grant(&key_of(&a), at(T0)).unwrap();
    r.book.set_ready(false);
    let out = r.book.consume_all(&[f], decision(1), at(T0)).await;
    assert!(matches!(out, Err(BookError::Internal)));
    assert!(r.store.mem().consumed_by.is_empty());
}

#[tokio::test]
async fn apr_014_consume_is_invisible_until_commit() {
    // contract: APR-014 — while the store writes, the provisional use hides the grant.
    let r = rig();
    let (a, _) = granted(&r, 1, GrantScope::Run, 5).await;
    let key = key_of(&a);
    let book = Arc::downgrade(&r.book);
    r.store.on_write(move || {
        let book = book.upgrade().unwrap();
        assert_eq!(book.lookup_grant(&key, at(T0 + 1)), None);
        let snap = book.grants.snapshot();
        assert!(snap.iter().all(|(_, e)| e.pending_write));
    });
    let f = r.book.lookup_grant(&key, at(T0 + 1)).unwrap();
    let out = r
        .book
        .consume_all(&[f], decision(1), at(T0 + 1))
        .await
        .unwrap();
    assert!(matches!(out, ConsumeOutcome::Consumed(_)));
    let after = r.book.grants.snapshot();
    assert_eq!(
        after
            .iter()
            .map(|(_, e)| e.remaining_uses)
            .collect::<Vec<_>>(),
        [4]
    );
}

#[tokio::test]
async fn remove_and_remove_agent() {
    let r = rig();
    let (a, g) = granted(&r, 1, GrantScope::Once, 1).await;
    let (b, _) = granted(&r, 2, GrantScope::Once, 1).await;
    r.book.grants.remove(&[g.id]);
    assert_eq!(r.book.lookup_grant(&key_of(&a), at(T0)), None);
    r.book
        .grants
        .remove_agent(b.agent_id, Some(Generation::FIRST));
    assert!(r.book.lookup_grant(&key_of(&b), at(T0)).is_some());
    r.book
        .grants
        .remove_agent(b.agent_id, Generation::FIRST.next());
    assert_eq!(r.book.lookup_grant(&key_of(&b), at(T0)), None);
}

#[tokio::test]
async fn only_active_grants_with_uses_are_indexed() {
    let r = rig();
    let a = r.store.mem();
    assert!(a.grants.is_empty());
    let (ap, g) = granted(&r, 1, GrantScope::Once, 1).await;
    r.book.grants.remove(&[g.id]);
    let spent = Grant {
        state: GrantState::Exhausted,
        remaining_uses: 0,
        ..g.clone()
    };
    r.book.grants.insert(&spent, &ap);
    let revoked = Grant {
        state: GrantState::Revoked,
        ..g.clone()
    };
    r.book.grants.insert(&revoked, &ap);
    let other = Approval {
        id: fort_core::ApprovalId::from_ulid(ulid::Ulid::from_parts(9, 9)),
        ..ap.clone()
    };
    r.book.grants.insert(&g, &other);
    assert_eq!(r.book.lookup_grant(&key_of(&ap), at(T0)), None);
    r.book.grants.insert(&g, &ap);
    r.book.grants.insert(&g, &ap);
    assert_eq!(r.book.grants.snapshot().len(), 1);
}

#[tokio::test]
async fn a_commit_keeps_a_sibling_another_consume_reserved() {
    // Two once grants for one call: one reserved by a write still in flight, the other
    // consumed and committed. The reserved one must survive the commit so a failed write can
    // restore it.
    let r = rig();
    let (a, first) = granted(&r, 1, GrantScope::Once, 1).await;
    let second = grant_for(&a, 77, GrantScope::Once, 1, Duration::from_mins(10));
    r.book.grants.insert(&second, &a);
    let now = at(T0 + 1);
    let found = r.book.lookup_grant(&key_of(&a), now).unwrap();
    assert_eq!(found.id, first.id);
    let in_flight = r.book.grants.reserve(&[found], now).unwrap();
    let other = r.book.lookup_grant(&key_of(&a), now).unwrap();
    assert_eq!(other.id, second.id);
    let done = r.book.grants.reserve(&[other], now).unwrap();
    r.book.grants.commit(&done);
    r.book.grants.restore(&in_flight);
    assert_eq!(
        r.book.lookup_grant(&key_of(&a), now).map(|g| g.id),
        Some(first.id)
    );
}

#[tokio::test]
async fn lookup_excluding_skips_uses_taken() {
    // contract: ENF-012 — a batch's identical calls each find a use the others did not take.
    let r = rig();
    let (a, g1) = granted(&r, 1, GrantScope::Once, 1).await;
    // A second approval of the same call, approved with its own grant id.
    let OpenOutcome::Opened(id) = r
        .book
        .open_or_reuse(ask(agent(1), 1, 1), at(T0))
        .await
        .unwrap()
    else {
        panic!("not opened");
    };
    let a2 = r.store.mem().approvals[&id].clone();
    let g2 = grant_for(&a2, 101, GrantScope::Once, 1, Duration::from_mins(10));
    r.store.commit_decision(id, Some(&g2), at(T0));
    let step = crate::model::ApprovalStep::Approve { quorum_met: true };
    assert!(r.book.settle(id, step).is_some());
    r.book.grants.insert(&g2, &a2);
    let key = key_of(&a);
    let now = at(T0 + 1);
    let all = |_: &GrantRef| true;
    let first = r.book.lookup_grant_excluding(&key, now, &[], all).unwrap();
    let second = r
        .book
        .lookup_grant_excluding(&key, now, &[first.id], all)
        .unwrap();
    assert_eq!([first.id, second.id], [g1.id, g2.id]);
    assert_eq!(
        r.book
            .lookup_grant_excluding(&key, now, &[g1.id, g2.id], all),
        None
    );
    assert_eq!(r.book.lookup_grant(&key, now), Some(first));
    // A grant `keep` refuses does not hide the next one (R72, R83).
    let not_g1 = |g: &GrantRef| g.id != g1.id;
    let found = r.book.lookup_grant_excluding(&key, now, &[], not_g1);
    assert_eq!(found.map(|g| g.id), Some(g2.id));
    let none = r.book.lookup_grant_excluding(&key, now, &[g2.id], not_g1);
    assert_eq!(none, None);
    // A run grant with uses left serves several identical calls, until its uses run out.
    let (b, run) = granted(&r, 2, GrantScope::Run, 2).await;
    let k = key_of(&b);
    let found = r.book.lookup_grant_excluding(&k, now, &[run.id], all);
    assert_eq!(found.map(|g| g.id), Some(run.id));
    assert_eq!(
        r.book
            .lookup_grant_excluding(&k, now, &[run.id, run.id], all),
        None
    );
}
