//! `GrantRepo` (consumption, expiry), `StepUpRepo`, and the sweeps of `ApprovalRepo`.

use fort_core::approval::{
    ApprovalState, ChallengeState, GrantScope, GrantState, RefusalReason, StepUpFailure,
};
use fort_core::{DecisionId, Generation};
use fort_store::StoreError;
use fort_store::repos::{ApprovalRepo, GrantRepo, StepUpRepo};
use fort_store::types::{ConsumeRow, DecideRow};

use super::support::fixtures::{
    EXPIRY, T0, approval, at, challenge, human_unit, sandbox, ulid, user, world,
};
use super::support::{Harness, dump, outbox_kinds};

// contract: ENF-007 (store backstop: a grant is consumed at most its uses, design/02)
#[tokio::test]
async fn grant_consume_records_use_and_exhausts() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let a = approval(&w, 1, 4);
    let _ = h.open(&a, &[]).await.unwrap();
    let mut u = human_unit(&a, &w, w.principal, None, 10);
    u.scope = GrantScope::Run;
    let g = u.grant.as_mut().unwrap();
    (g.scope, g.max_uses, g.remaining_uses) = (GrantScope::Run, 2, 2);
    let grant = g.id;
    assert_eq!(
        h.decide_and_grant(&u).await,
        Ok(DecideRow::Approved { grant })
    );
    let by = DecisionId::from_ulid(ulid(50));
    let items = [(grant, 2)];
    assert_eq!(
        h.consume_many(&items, by, at(T0 + 20)).await,
        Ok(ConsumeRow::Ok)
    );
    // A stale expected count is a lost race and changes nothing.
    assert_eq!(
        h.consume_many(&items, by, at(T0 + 21)).await,
        Ok(ConsumeRow::Conflict)
    );
    let g = h.for_approval(a.id).await.unwrap().unwrap();
    assert_eq!(
        (g.remaining_uses, g.state, g.last_used_at),
        (1, GrantState::Active, Some(at(T0 + 20)))
    );
    let last: Option<String> =
        sqlx::query_scalar("SELECT last_decision_id FROM grants WHERE id = ?")
            .bind(grant.to_string())
            .fetch_one(&h.raw)
            .await
            .unwrap();
    assert_eq!(last, Some(by.to_string()));
    let by2 = DecisionId::from_ulid(ulid(51));
    assert_eq!(
        h.consume_many(&[(grant, 1)], by2, at(T0 + 22)).await,
        Ok(ConsumeRow::Ok)
    );
    let g = h.for_approval(a.id).await.unwrap().unwrap();
    assert_eq!((g.remaining_uses, g.state), (0, GrantState::Exhausted));
    assert_eq!(h.load_active(at(T0 + 23)).await, Ok(vec![]));
}

#[tokio::test]
async fn sweeps_expire_with_their_outbox_rows() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let (granted, waiting) = (approval(&w, 1, 4), approval(&w, 2, 5));
    for a in [&granted, &waiting] {
        let _ = h.open(a, &[]).await.unwrap();
    }
    let u = human_unit(&granted, &w, w.principal, None, 10);
    let grant = u.grant.as_ref().unwrap().id;
    assert_eq!(
        h.decide_and_grant(&u).await,
        Ok(DecideRow::Approved { grant })
    );
    let kinds = outbox_kinds(&h).await.len();
    assert_eq!(
        ApprovalRepo::expire_due(&h, at(EXPIRY - 1), 10).await,
        Ok(vec![])
    );
    assert_eq!(
        GrantRepo::expire_due(&h, at(EXPIRY - 1), 10).await,
        Ok(vec![])
    );
    assert_eq!(
        ApprovalRepo::expire_due(&h, at(EXPIRY), 10).await,
        Ok(vec![waiting.id])
    );
    assert_eq!(GrantRepo::expire_due(&h, at(EXPIRY), 0).await, Ok(vec![]));
    assert_eq!(
        GrantRepo::expire_due(&h, at(EXPIRY), 10).await,
        Ok(vec![grant])
    );
    assert_eq!(
        &outbox_kinds(&h).await[kinds..],
        ["approval_expired", "grant_expired"]
    );
    let row = ApprovalRepo::get(&h, waiting.id).await.unwrap().unwrap().0;
    assert_eq!(row.state, ApprovalState::Expired);
    let g = h.for_approval(granted.id).await.unwrap().unwrap();
    assert_eq!(g.state, GrantState::Expired);
    let before = dump(&h).await;
    assert_eq!(
        ApprovalRepo::expire_due(&h, at(EXPIRY + 1), 10).await,
        Ok(vec![])
    );
    assert_eq!(dump(&h).await, before);
}

// contract: APR-020 (refusals are conditional), ENF-001 (a new generation keeps no old grant)
#[tokio::test]
async fn refuse_for_agent_by_generation() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let (old_pending, old_granted) = (approval(&w, 1, 4), approval(&w, 2, 5));
    for a in [&old_pending, &old_granted] {
        let _ = h.open(a, &[]).await.unwrap();
    }
    let c = challenge(&old_pending, w.principal, 20, 1);
    h.create(&c, 3).await.unwrap();
    let u = human_unit(&old_granted, &w, w.principal, None, 10);
    let grant = u.grant.as_ref().unwrap().id;
    assert_eq!(
        h.decide_and_grant(&u).await,
        Ok(DecideRow::Approved { grant })
    );
    let second = sandbox_next(&h, &w).await;
    let mut new = approval(&w, 3, 4);
    new.generation = second;
    let _ = h.open(&new, &[]).await.unwrap();

    let r = RefusalReason::Superseded;
    let refused = h
        .refuse_for_agent(w.agent.id, Some(second), r, at(T0 + 30))
        .await;
    assert_eq!(refused, Ok(vec![old_pending.id]));
    let g = h.for_approval(old_granted.id).await.unwrap().unwrap();
    assert_eq!((g.state, g.revoked_reason), (GrantState::Revoked, Some(r)));
    let c = StepUpRepo::get(&h, c.id).await.unwrap().unwrap();
    assert_eq!(
        (c.state, c.failure),
        (ChallengeState::Failed, Some(StepUpFailure::NotPending))
    );
    let row = ApprovalRepo::get(&h, new.id).await.unwrap().unwrap().0;
    assert_eq!(
        row.state,
        ApprovalState::Pending,
        "the current generation's ask stays"
    );
    let all = h
        .refuse_for_agent(w.agent.id, None, RefusalReason::AgentRemoved, at(T0 + 31))
        .await;
    assert_eq!(all, Ok(vec![new.id]));
}

/// The agent's second generation (its first sandbox ended).
async fn sandbox_next(h: &Harness, w: &super::support::fixtures::World) -> Generation {
    sqlx::query("UPDATE sandboxes SET ended_at = ?")
        .bind(T0)
        .execute(&h.raw)
        .await
        .unwrap();
    sandbox(h, &w.agent, 2).await.0
}

#[tokio::test]
async fn stepup_cap_fail_and_abandon() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let a = approval(&w, 1, 4);
    let _ = h.open(&a, &[]).await.unwrap();
    let (c1, c2, c3) = (
        challenge(&a, w.principal, 21, 1),
        challenge(&a, w.principal, 22, 1),
        challenge(&a, w.principal, 23, 1),
    );
    h.create(&c1, 2).await.unwrap();
    assert_eq!(StepUpRepo::get(&h, c1.id).await, Ok(Some(c1.clone())));
    let pkey = Err(StoreError::Constraint("step_up_challenges_pkey"));
    assert_eq!(h.create(&c1, 2).await, pkey);
    h.create(&c2, 2).await.unwrap();
    assert_eq!(
        h.create(&c3, 2).await,
        Err(StoreError::Constraint("step_up_open"))
    );
    let mut late = challenge(&a, w.principal, 24, 1);
    late.expires_at = late.created_at;
    let expiry = Err(StoreError::Constraint("step_up_challenges_expiry"));
    assert_eq!(h.create(&late, 5).await, expiry);
    let bob = fort_core::PrincipalId::from_ulid(ulid(901));
    let stranger = challenge(&a, bob, 25, 1);
    let principal = Err(StoreError::Constraint("step_up_challenges_principal"));
    assert_eq!(h.create(&stranger, 5).await, principal);
    let _ = user(&h, 901, "bob").await;
    h.create(&stranger, 5).await.unwrap();

    let f = StepUpFailure::NonceMismatch;
    h.fail(c1.id, f, at(T0 + 5)).await.unwrap();
    assert_eq!(
        h.fail(c1.id, f, at(T0 + 6)).await,
        Err(StoreError::Conflict)
    );
    let unknown = fort_core::ChallengeId::from_ulid(ulid(99));
    assert_eq!(
        h.fail(unknown, f, at(T0 + 6)).await,
        Err(StoreError::NotFound)
    );
    let c1 = StepUpRepo::get(&h, c1.id).await.unwrap().unwrap();
    assert_eq!((c1.state, c1.failure), (ChallengeState::Failed, Some(f)));
    assert_eq!(h.abandon_waiting(at(T0 + 7)).await, Ok(2));
    let c2 = StepUpRepo::get(&h, c2.id).await.unwrap().unwrap();
    assert_eq!(c2.state, ChallengeState::Abandoned);
    assert_eq!(h.abandon_waiting(at(T0 + 8)).await, Ok(0));
}
