use std::time::Duration;

use fort_core::Clock;
use fort_core::approval::{
    ApprovalState, ChallengeState, Decision, GrantKey, GrantScope, GrantState, StepUpFailure,
};
use fort_core::ledger::payload::{ClockDirection, EntryBody, EntryKind};
use fort_core::policy_ir::StepUpRequirement;
use fort_store::repos::{GrantRepo, LedgerOutboxRepo, StepUpRepo};

use fort_core::notify::ApprovalEvent;

use super::*;
use crate::book::DecideOutcome;
use crate::test_proofs::binding;
use crate::test_world::World;

fn anomalies(w: &World) -> Vec<ClockAnomaly> {
    w.ledger
        .records()
        .into_iter()
        .filter_map(|r| match r.body() {
            EntryBody::ClockAnomaly(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

// contract: APR-005
#[tokio::test]
async fn apr_005_expiry_clock() {
    let w = World::new().await;
    let p = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    // Default TTL 15 min: still pending at 14 min.
    w.clock.advance(Duration::from_mins(14));
    let report = w.book.sweep(w.clock.now()).await.unwrap();
    assert_eq!(report, SweepReport::default());
    // A decision at the expiry is refused even before the sweeper ran (expiry = deny).
    w.clock.advance(Duration::from_mins(1));
    let mut input = w.slack(&a, p, Decision::Approve, GrantScope::Once);
    input.now = w.clock.now();
    assert!(matches!(
        w.book.decide(input.clone()).await,
        Err(BookError::Expired)
    ));
    let report = w.book.sweep(w.clock.now()).await.unwrap();
    assert_eq!(report.expired, [a.id]);
    assert!(w.book.pending.get(a.id).is_none());
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Expired);
    let kinds: Vec<_> = w
        .store
        .pending(100)
        .await
        .unwrap()
        .iter()
        .map(|i| i.draft.kind())
        .collect();
    assert!(kinds.contains(&EntryKind::ApprovalExpired));
    assert!(
        w.notes
            .0
            .lock()
            .unwrap()
            .contains(&ApprovalEvent::Expired(a.id))
    );
    assert!(matches!(
        w.book.decide(input).await,
        Err(BookError::NotPending(ApprovalState::Expired))
    ));
}

// contract: APR-005
#[tokio::test]
async fn sweep_expires_grants() {
    let w = World::new().await;
    let p = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let input = w.slack(&a, p, Decision::Approve, GrantScope::Once);
    let Ok(DecideOutcome::Approved { grant }) = w.book.decide(input).await else {
        panic!("not approved");
    };
    w.clock.advance(w.book.deps.config.grant_ttl_once.get());
    let report = w.book.sweep(w.clock.now()).await.unwrap();
    assert_eq!(report.grants_expired, [grant]);
    let g = w.store.for_approval(a.id).await.unwrap().unwrap();
    assert_eq!(g.state, GrantState::Expired);
}

// contract: APR-018
#[tokio::test]
async fn apr_018_clock_regression() {
    let w = World::new().await;
    let p = w.user(1, Some(w.in_project())).await;
    let pending = w.open(1, true, StepUpRequirement::Any).await;
    let granted = w.open(2, true, StepUpRequirement::Any).await;
    let input = w.slack(&granted, p, Decision::Approve, GrantScope::Run);
    let Ok(DecideOutcome::Approved { grant }) = w.book.decide(input).await else {
        panic!("not approved");
    };
    w.book.sweep(w.clock.now()).await.unwrap();
    // 1 s passes on the monotonic clock while the wall clock steps back 10 s.
    w.clock.advance(Duration::from_secs(1));
    let back = w.clock.now().saturating_sub(Duration::from_secs(11));
    w.clock.set_wall(back);
    w.book.sweep(w.clock.now()).await.unwrap();
    assert!(w.book.pending.get(pending.id).is_none());
    let key = GrantKey {
        agent_id: granted.agent_id,
        generation: granted.generation,
        grant_hash: granted.grant_hash,
    };
    assert!(w.book.lookup_grant(&key, w.clock.now()).is_none());
    let (row, _) = w.stored(pending.id).await;
    assert_eq!(row.state, ApprovalState::Refused);
    assert_eq!(row.refusal_reason, Some(RefusalReason::ClockRegression));
    let g = w.store.for_approval(granted.id).await.unwrap().unwrap();
    assert_eq!((g.id, g.state), (grant, GrantState::Revoked));
    let [c] = anomalies(&w).try_into().unwrap();
    assert_eq!(c.direction, ClockDirection::Backwards);
    assert_eq!(c.drift_ms.get(), -11_000);
    assert_eq!((c.refused_approvals, c.revoked_grants), (1, 1));
}

// contract: APR-018
#[tokio::test]
async fn forward_jumps_are_recorded_and_small_drift_ignored() {
    let w = World::new().await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    w.book.sweep(w.clock.now()).await.unwrap();
    // 4 s of drift: nothing.
    w.clock
        .set_wall(w.clock.now().saturating_add(Duration::from_secs(4)));
    w.book.sweep(w.clock.now()).await.unwrap();
    assert!(anomalies(&w).is_empty());
    // A forward jump only expires early; it is recorded, nothing is refused.
    w.clock
        .set_wall(w.clock.now().saturating_add(Duration::from_mins(1)));
    w.book.sweep(w.clock.now()).await.unwrap();
    let [c] = anomalies(&w).try_into().unwrap();
    assert_eq!(c.direction, ClockDirection::Forwards);
    assert_eq!((c.refused_approvals, c.revoked_grants), (0, 0));
    assert!(w.book.pending.get(a.id).is_some());
}

// contract: APR-018
#[tokio::test]
async fn an_unrecorded_anomaly_is_retried_next_tick() {
    let w = World::new().await;
    w.book.sweep(w.clock.now()).await.unwrap();
    w.ledger.fail_next_append(1);
    w.clock
        .set_wall(w.clock.now().saturating_sub(Duration::from_secs(30)));
    w.book.sweep(w.clock.now()).await.unwrap();
    assert!(anomalies(&w).is_empty());
    w.book.sweep(w.clock.now()).await.unwrap();
    assert_eq!(anomalies(&w).len(), 1);
}

#[tokio::test]
async fn sweep_waits_for_the_rebuild() {
    let w = World::new().await;
    w.book.set_ready(false);
    assert!(matches!(
        w.book.sweep(w.clock.now()).await,
        Err(BookError::Internal)
    ));
}

// contract: APR-018
#[tokio::test]
async fn a_regression_slewed_in_small_steps_still_adds_up() {
    let w = World::new().await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    w.book.sweep(w.clock.now()).await.unwrap();
    // −4 s against the monotonic clock on each of three ticks: none alone crosses 5 s.
    for _ in 0..3 {
        w.clock.advance(Duration::from_secs(5));
        w.clock
            .set_wall(w.clock.now().saturating_sub(Duration::from_secs(4)));
        w.book.sweep(w.clock.now()).await.unwrap();
    }
    let [c] = anomalies(&w).try_into().unwrap();
    assert_eq!(c.direction, ClockDirection::Backwards);
    assert!(w.book.pending.get(a.id).is_none());
}

// contract: APR-018
#[tokio::test]
async fn a_regression_while_down_is_caught_at_the_first_tick() {
    let w = World::new().await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    // The first tick runs with a wall clock 30 s behind the approval's opening.
    w.clock
        .set_wall(w.clock.now().saturating_sub(Duration::from_secs(30)));
    w.book.sweep(w.clock.now()).await.unwrap();
    assert!(w.book.pending.get(a.id).is_none());
    assert_eq!(
        w.stored(a.id).await.0.refusal_reason,
        Some(RefusalReason::ClockRegression)
    );
    assert_eq!(anomalies(&w).len(), 1);
}

// contract: APR-018
#[tokio::test]
async fn a_grant_from_an_older_lifetime_config_is_not_a_clock_regression() {
    // An 8 h run grant made before a restart whose config now says 1 h: its stored creation
    // time is in the past, so the first tick must not see a clock that went back.
    let cfg = fort_config::approvals::ApprovalsConfig {
        run_grant_ttl: fort_config::ConfigDuration::from_hours(1),
        ..fort_config::approvals::ApprovalsConfig::default()
    };
    let w = World::with(cfg).await;
    let a = w.open(1, true, StepUpRequirement::Any).await;
    let mut g = crate::model::new_grant(
        &a,
        GrantScope::Run,
        fort_core::GrantId::from_ulid(crate::test_world::fresh_ulid()),
        w.clock.now(),
        &w.book.deps.config,
    )
    .unwrap();
    g.expires_at = g.created_at.saturating_add(Duration::from_hours(8));
    w.book.grants.insert(&g, &a);
    w.clock.advance(Duration::from_hours(1));
    w.book.sweep(w.clock.now()).await.unwrap();
    assert!(anomalies(&w).is_empty());
    let key = GrantKey {
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
    };
    assert!(w.book.lookup_grant(&key, w.clock.now()).is_some());
}

// contract: APR-018
#[tokio::test]
async fn a_backward_jump_after_a_tolerated_forward_drift_is_caught() {
    let w = World::new().await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    w.book.sweep(w.clock.now()).await.unwrap();
    // +4 s (tolerated, the anchor stays), then −6 s: only −2 s against the anchor.
    w.clock
        .set_wall(w.clock.now().saturating_add(Duration::from_secs(4)));
    w.book.sweep(w.clock.now()).await.unwrap();
    assert!(anomalies(&w).is_empty());
    w.clock
        .set_wall(w.clock.now().saturating_sub(Duration::from_secs(6)));
    w.book.sweep(w.clock.now()).await.unwrap();
    let [c] = anomalies(&w).try_into().unwrap();
    assert_eq!(c.direction, ClockDirection::Backwards);
    assert!(w.book.pending.get(a.id).is_none());
}

// contract: APR-018
#[tokio::test]
async fn a_regression_whose_sweep_is_cancelled_at_the_barriers_is_refused_next_tick() {
    let w = std::sync::Arc::new(World::new().await);
    let p = w.user(1, Some(w.in_project())).await;
    let stale = w.open(1, false, StepUpRequirement::Any).await;
    let a = w.open(2, false, StepUpRequirement::Any).await;
    w.book.sweep(w.clock.now()).await.unwrap();
    let held = w.stall.arm();
    let input = w.slack(&a, p, Decision::Approve, GrantScope::Once);
    let decision = {
        let w = std::sync::Arc::clone(&w);
        tokio::spawn(async move { w.book.decide(input).await })
    };
    held.entered.notified().await;
    // The wall clock steps back 11 s; the sweep sees it, then waits for the decision's barrier.
    w.clock
        .set_wall(w.clock.now().saturating_sub(Duration::from_secs(11)));
    let sweep = {
        let w = std::sync::Arc::clone(&w);
        tokio::spawn(async move { w.book.sweep(w.clock.now()).await })
    };
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    sweep.abort();
    assert!(sweep.await.unwrap_err().is_cancelled());
    held.release.notify_one();
    assert!(decision.await.unwrap().is_ok());
    assert!(w.book.pending.get(stale.id).is_some());
    // The next tick sees no new drift, but still refuses what the regression covered.
    w.book.sweep(w.clock.now()).await.unwrap();
    assert!(w.book.pending.get(stale.id).is_none());
    let (row, _) = w.stored(stale.id).await;
    assert_eq!(row.refusal_reason, Some(RefusalReason::ClockRegression));
    let [c] = anomalies(&w).try_into().unwrap();
    assert_eq!(c.direction, ClockDirection::Backwards);
}

// contract: APR-018
#[tokio::test]
async fn an_anomaly_whose_write_is_cancelled_is_recorded_next_tick() {
    let w = std::sync::Arc::new(World::new().await);
    w.book.sweep(w.clock.now()).await.unwrap();
    let held = w.stall.arm_ledger();
    w.clock
        .set_wall(w.clock.now().saturating_sub(Duration::from_secs(30)));
    let sweep = {
        let w = std::sync::Arc::clone(&w);
        tokio::spawn(async move { w.book.sweep(w.clock.now()).await })
    };
    // The sweep is cancelled while the ledger holds its `clock_anomaly` write.
    held.entered.notified().await;
    sweep.abort();
    assert!(sweep.await.unwrap_err().is_cancelled());
    assert!(anomalies(&w).is_empty());
    w.book.sweep(w.clock.now()).await.unwrap();
    let [c] = anomalies(&w).try_into().unwrap();
    assert_eq!(c.direction, ClockDirection::Backwards);
}

/// Approval 1 (pending 15 min) with a challenge of alice's that expires after 10 min.
async fn challenged(
    w: &World,
) -> (
    fort_core::approval::Approval,
    fort_core::PrincipalId,
    fort_core::ChallengeId,
) {
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Oidc).await;
    let digest = binding(
        a.id,
        a.grant_hash,
        Decision::Approve,
        GrantScope::Once,
        alice,
    );
    let c = w
        .challenge(&a, alice, Decision::Approve, GrantScope::Once, digest)
        .await;
    (a, alice, c)
}

// contract: APR-005
#[tokio::test]
async fn sweep_expires_waiting_step_ups() {
    let w = World::new().await;
    let (a, alice, due) = challenged(&w).await;
    w.clock.advance(Duration::from_mins(11));
    let digest = binding(
        a.id,
        a.grant_hash,
        Decision::Approve,
        GrantScope::Once,
        alice,
    );
    let fresh = w
        .challenge(&a, alice, Decision::Approve, GrantScope::Once, digest)
        .await;
    let report = w.book.sweep(w.now()).await.unwrap();
    assert_eq!(report.step_ups_expired, [due]);
    let got = StepUpRepo::get(&*w.store, due).await.unwrap().unwrap();
    assert_eq!(
        (got.state, got.failure),
        (ChallengeState::Failed, Some(StepUpFailure::Expired))
    );
    let kept = StepUpRepo::get(&*w.store, fresh).await.unwrap().unwrap();
    assert_eq!(kept.state, ChallengeState::Waiting);
    // A second sweep finds nothing more.
    let again = w.book.sweep(w.now()).await.unwrap();
    assert!(again.step_ups_expired.is_empty());
}

// contract: APR-019
#[tokio::test]
async fn expired_challenge_cannot_complete() {
    let w = World::new().await;
    let (a, alice, due) = challenged(&w).await;
    let digest = binding(
        a.id,
        a.grant_hash,
        Decision::Approve,
        GrantScope::Once,
        alice,
    );
    let mut input = w.oidc_with(
        &a,
        alice,
        (Decision::Approve, GrantScope::Once),
        due,
        digest,
    );
    w.clock.advance(Duration::from_mins(11));
    w.book.sweep(w.now()).await.unwrap();
    input.now = w.now();
    // The store finds the challenge no longer waiting (`ChallengeMismatch`), which the book
    // reports as `BindingMismatch`; the swept state below is what only the sweep sets.
    assert!(matches!(
        w.book.decide(input).await,
        Err(BookError::BindingMismatch)
    ));
    let got = StepUpRepo::get(&*w.store, due).await.unwrap().unwrap();
    assert_eq!(
        (got.state, got.failure),
        (ChallengeState::Failed, Some(StepUpFailure::Expired))
    );
    assert!(
        w.store.for_approval(a.id).await.unwrap().is_none(),
        "no grant"
    );
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Pending);
}
