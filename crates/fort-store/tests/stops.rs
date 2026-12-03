//! M05c: the SQLite `StopRepo` (design/03 §2.3): one active stop per target, and engaging one
//! refuses, revokes and fails the covered rows in the same transaction.
#![allow(
    clippy::disallowed_methods,
    reason = "tests seed other cards' tables and inject faults with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "h, w, a, u, g and c name the harness, world, approval, unit, grant and challenge as in the conformance suite"
)]

#[path = "approvals/support/mod.rs"]
mod support;

use fort_core::approval::{
    ApprovalState, ChallengeState, GrantState, RefusalReason, StepUpFailure, StopReason, StopScope,
};
use fort_core::{ActorRef, StopId};
use fort_store::StoreError;
use fort_store::repos::{ApprovalRepo, GrantRepo, StepUpRepo, StopRepo};
use fort_store::types::{DecideRow, EngageRow, ReleaseUnit, StopUnit};

use support::fixtures::{
    T0, agent_in, approval, at, challenge, draft, human_unit, stop_unit, ulid, world,
};
use support::{Harness, arm_crash, dump, install_crash, outbox_kinds};

// contract: conformance (engineering-standards §2), STP-002 (`stp_one_active_stop`), STP-003
#[tokio::test]
async fn conformance_stop_sqlite() {
    let outcome = fort_store::conformance::stops::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

fn release(n: u128, at_ms: i64) -> ReleaseUnit {
    ReleaseUnit {
        stop_id: StopId::from_ulid(ulid(n)),
        released_by: ActorRef::system(),
        released_at: at(at_ms),
        outbox: vec![draft()],
    }
}

async fn stopped(h: &Harness) -> Vec<i64> {
    sqlx::query_scalar("SELECT stopped FROM agents ORDER BY id")
        .fetch_all(&h.raw)
        .await
        .unwrap()
}

// contract: STP-002 (index half)
#[tokio::test]
async fn stp_one_active_stop() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let (other, _) = agent_in(&h, false, "other", 101).await;
    let one = StopScope::Agent(w.agent.id);
    h.engage(&stop_unit(10, one)).await.unwrap();
    let active = Err(StoreError::Constraint("stops_one_active"));
    assert_eq!(h.engage(&stop_unit(11, one)).await, active);
    h.engage(&stop_unit(12, StopScope::Agent(other.id)))
        .await
        .unwrap();
    h.engage(&stop_unit(13, StopScope::All)).await.unwrap();
    assert_eq!(h.engage(&stop_unit(14, StopScope::All)).await, active);
    let pkey = Err(StoreError::Constraint("stops_pkey"));
    h.release(&release(10, T0 + 2)).await.unwrap();
    assert_eq!(h.engage(&stop_unit(10, one)).await, pkey);
    let mut released = stop_unit(15, one);
    released.stop.released_at = Some(at(T0));
    let flag = Err(StoreError::Constraint("stops_released"));
    assert_eq!(h.engage(&released).await, flag);
    assert_eq!(StopRepo::load_active(&h).await.unwrap().len(), 2);
    // The index itself, not only the repository's check, refuses a second active stop.
    let raw = sqlx::query(
        "INSERT INTO stops (id, scope, target, via, stopped_at, stopped_by) \
         VALUES (?, 'all', '*', 'cli', 0, 'system')",
    )
    .bind(StopId::from_ulid(ulid(16)).to_string())
    .execute(&h.raw)
    .await;
    assert!(
        raw.is_err(),
        "stops_one_active did not refuse a second global stop"
    );
}

/// Fails `engage(unit)` at each of its `writes` row writes in turn: every attempt is refused and
/// leaves the database as it was; then it commits `want` with exactly `writes` writes.
async fn crash_each_write(h: &Harness, unit: &StopUnit, writes: i64, want: EngageRow) {
    let before = dump(h).await;
    for n in 1..=writes {
        arm_crash(h, n).await;
        let got = h.engage(unit).await;
        arm_crash(h, 0).await;
        assert!(got.is_err(), "crash at write {n}: got {got:?}");
        assert_eq!(
            dump(h).await,
            before,
            "crash at write {n} left a partial stop"
        );
    }
    arm_crash(h, writes + 1).await;
    assert_eq!(h.engage(unit).await, Ok(want));
    let left: i64 = sqlx::query_scalar("SELECT n FROM crash_at")
        .fetch_one(&h.raw)
        .await
        .unwrap();
    assert_eq!(left, 1, "engage wrote a different number of rows");
    arm_crash(h, 0).await;
}

// contract: STP-005, STP-003, APR-006
#[tokio::test]
async fn stp_005_stop_revokes_grants_same_tx() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let (granted, pending) = (approval(&w, 1, 4), approval(&w, 2, 5));
    for a in [&granted, &pending] {
        let _ = h.open(a, &[]).await.unwrap();
    }
    let u = human_unit(&granted, &w, w.principal, None, 10);
    let grant = u.grant.as_ref().unwrap().id;
    assert_eq!(
        h.decide_and_grant(&u).await,
        Ok(DecideRow::Approved { grant })
    );
    let c = challenge(&pending, w.principal, 20, 1);
    h.create(&c, 3).await.unwrap();
    // Started on the approval Slack then approved: still waiting, and failed by the stop too.
    let late = challenge(&granted, w.principal, 21, 1);
    h.create(&late, 3).await.unwrap();
    let kinds = outbox_kinds(&h).await.len();

    // stop, its outbox row, agents.stopped, the approval, its challenge and its step_up_failed
    // row, the approval's outbox row, the grant, its outbox row, and the late challenge and its
    // step_up_failed row: a failure at any of them leaves nothing behind.
    install_crash(&h).await;
    let unit = stop_unit(30, StopScope::Agent(w.agent.id));
    let want = EngageRow {
        refused: vec![pending.id],
        revoked: vec![grant],
    };
    crash_each_write(&h, &unit, 11, want).await;
    let g = h.for_approval(granted.id).await.unwrap().unwrap();
    assert_eq!(
        (g.state, g.revoked_reason),
        (GrantState::Revoked, Some(RefusalReason::AgentStopped))
    );
    let row = ApprovalRepo::get(&h, pending.id).await.unwrap().unwrap().0;
    assert_eq!(row.state, ApprovalState::Refused);
    let c = StepUpRepo::get(&h, c.id).await.unwrap().unwrap();
    assert_eq!(
        (c.state, c.failure),
        (ChallengeState::Failed, Some(StepUpFailure::AgentStopped))
    );
    let late = StepUpRepo::get(&h, late.id).await.unwrap().unwrap();
    assert_eq!(late.state, ChallengeState::Failed);
    assert_eq!(stopped(&h).await, [1]);
    let added = &outbox_kinds(&h).await[kinds..];
    assert_eq!(
        added,
        [
            "global_policy_cleared",
            "step_up_failed",
            "approval_refused",
            "grant_revoked",
            "step_up_failed"
        ]
    );
    assert_eq!(GrantRepo::load_active(&h, at(T0 + 20)).await, Ok(vec![]));
}

// contract: STP-008 (store side: release revives nothing), STP-002
#[tokio::test]
async fn release_clears_only_uncovered_agents() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let (other, _) = agent_in(&h, false, "other", 101).await;
    let pending = approval(&w, 1, 4);
    let _ = h.open(&pending, &[]).await.unwrap();
    h.engage(&stop_unit(10, StopScope::Agent(w.agent.id)))
        .await
        .unwrap();
    let all = h.engage(&stop_unit(11, StopScope::All)).await.unwrap();
    assert_eq!(
        all,
        EngageRow::default(),
        "the agent stop already refused it"
    );
    assert_eq!(stopped(&h).await, [1, 1]);
    let kinds = outbox_kinds(&h).await.len();
    h.release(&release(10, T0 + 2)).await.unwrap();
    assert_eq!(
        stopped(&h).await,
        [1, 1],
        "the global stop still covers both"
    );
    h.release(&release(11, T0 + 3)).await.unwrap();
    assert_eq!(stopped(&h).await, [0, 0]);
    assert_eq!(outbox_kinds(&h).await.len(), kinds + 2);
    assert_eq!(
        h.release(&release(11, T0 + 4)).await,
        Err(StoreError::Conflict)
    );
    assert_eq!(
        h.release(&release(99, T0 + 4)).await,
        Err(StoreError::NotFound)
    );
    let row = ApprovalRepo::get(&h, pending.id).await.unwrap().unwrap().0;
    assert_eq!(
        row.state,
        ApprovalState::Refused,
        "release never revives an approval"
    );
    let _ = other;
}

// contract: STP-007 (store side)
#[tokio::test]
async fn stp_007_persist_failure_surfaces_typed_error() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let unit = stop_unit(10, StopScope::Agent(w.agent.id));
    install_crash(&h).await;
    let before = dump(&h).await;
    arm_crash(&h, 1).await;
    // An injected write failure surfaces under the insert's fallback name (M05d must not treat
    // it as permanent).
    let failed = Err(StoreError::Constraint("stops"));
    assert_eq!(h.engage(&unit).await, failed);
    arm_crash(&h, 0).await;
    assert_eq!(dump(&h).await, before);
    // The database is gone (closed): a typed error, never a panic, and nothing persisted.
    h.state.close().await;
    assert_eq!(h.engage(&unit).await, Err(StoreError::Io));
    assert_eq!(StopRepo::load_active(&h).await, Err(StoreError::Io));
    assert_eq!(dump(&h).await, before);
}

// contract: STP-009 (a stop is never lost to its reason, R52)
#[tokio::test]
async fn stored_reasons_load_sanitized() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let mut unit = stop_unit(10, StopScope::Agent(w.agent.id));
    unit.stop.reason = StopReason::sanitized("disk full");
    h.engage(&unit).await.unwrap();
    for (n, reason) in [(11, "\u{202e}evil"), (12, "")] {
        sqlx::query(
            "INSERT INTO stops (id, scope, target, via, reason, stopped_at, stopped_by) \
             VALUES (?, 'agent', ?, 'cli', ?, 0, 'system')",
        )
        .bind(StopId::from_ulid(ulid(n)).to_string())
        .bind(fort_core::AgentId::from_ulid(ulid(n)).to_string())
        .bind(reason)
        .execute(&h.raw)
        .await
        .unwrap();
    }
    let reasons: Vec<_> = StopRepo::load_active(&h)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.reason.map(String::from))
        .collect();
    assert_eq!(
        reasons,
        [Some("disk full".to_owned()), Some("evil".to_owned()), None]
    );
}
