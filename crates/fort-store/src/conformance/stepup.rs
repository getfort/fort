//! `StepUpRepo` evidence (design/03 §6.2, LED-017): each state change of a challenge writes
//! exactly one entry in its own transaction, a refused write writes nothing, and `cancel` ends a
//! waiting challenge once.

use fort_core::ChallengeId;
use fort_core::approval::{Approval, ChallengeState, StepUpChallenge, StepUpFailure};
use fort_core::ledger::LedgerDraft;
use fort_core::ledger::payload::StepUpCause;

use super::approvals::ApprovalStore;
use super::fixtures::{T0, World, approval, at, challenge, human_unit, ulid, world};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::StepUpRepo;
use crate::types::{Challenger, OutboxItem, step_up_cause, step_up_failed, step_up_started};

/// Runs every case, each on a fresh store.
pub async fn run<S: ApprovalStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    started_and_failed(&fresh).await?;
    ended(&fresh).await
}

/// Creating a challenge and failing it.
async fn started_and_failed<S: ApprovalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    step_up_started_written_with_create(&fresh().await).await?;
    capped_create_writes_nothing(&fresh().await).await?;
    fail_writes_one_cause(&fresh().await).await?;
    fail_after_final_writes_nothing(&fresh().await).await
}

/// The other ends: cancel, abandon, completion, and the sweeper's `expire_due`.
async fn ended<S: ApprovalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    cancel_once_then_unchanged(&fresh().await).await?;
    abandon_writes_one_per_challenge(&fresh().await).await?;
    completion_writes_no_step_up_failed(&fresh().await).await?;
    expire_due_fails_only_past_expiry(&fresh().await).await?;
    expire_due_respects_limit(&fresh().await).await
}

async fn outbox<S: ApprovalStore>(s: &S, case: &'static str) -> Result<Vec<OutboxItem>, Failure> {
    s.pending(500).await.ctx(case)
}

/// The drafts written since `before`.
async fn written<S: ApprovalStore>(
    s: &S,
    before: &[OutboxItem],
    case: &'static str,
) -> Result<Vec<LedgerDraft>, Failure> {
    let now = outbox(s, case).await?;
    Ok(now
        .into_iter()
        .filter(|i| before.iter().all(|b| b.id != i.id))
        .map(|i| i.draft)
        .collect())
}

/// A world with a pending approval and one waiting challenge `n` on it (not yet created).
async fn setup<S: ApprovalStore>(
    store: &S,
    n: u128,
    case: &'static str,
) -> Result<(World, Approval, StepUpChallenge), Failure> {
    let w = world(store, false, case).await?;
    let a = approval(&w, 1, 4, case)?;
    let _ = store.open(&a, &[]).await.ctx(case)?;
    let c = challenge(&a, w.principal, n, 9, T0 + 30_000, case)?;
    Ok((w, a, c))
}

fn failed(
    c: &StepUpChallenge,
    a: &Approval,
    why: StepUpCause,
    now: i64,
    case: &'static str,
) -> Result<LedgerDraft, Failure> {
    step_up_failed(c.id, a.id, a.agent_id, Challenger::of(c), why, at(now)).ctx(case)
}

async fn step_up_started_written_with_create<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "step_up_started_written_with_create";
    let (_, a, c) = setup(s, 40, CASE).await?;
    let before = outbox(s, CASE).await?;
    s.create(&c, 3).await.ctx(CASE)?;
    let want = vec![step_up_started(&c, a.agent_id).ctx(CASE)?];
    check_eq(CASE, "entries", &written(s, &before, CASE).await?, &want)
}

async fn capped_create_writes_nothing<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "capped_create_writes_nothing";
    let (w, a, c) = setup(s, 40, CASE).await?;
    s.create(&c, 1).await.ctx(CASE)?;
    let before = outbox(s, CASE).await?;
    let second = challenge(&a, w.principal, 41, 9, T0 + 30_000, CASE)?;
    let full: Result<(), StoreError> = Err(StoreError::Constraint("step_up_open"));
    check_eq(CASE, "capped create", &s.create(&second, 1).await, &full)?;
    check_eq(CASE, "entries", &written(s, &before, CASE).await?, &vec![])
}

async fn fail_writes_one_cause<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "fail_writes_one_cause";
    let (_, a, c) = setup(s, 40, CASE).await?;
    s.create(&c, 3).await.ctx(CASE)?;
    let before = outbox(s, CASE).await?;
    let f = StepUpFailure::NonceMismatch;
    s.fail(c.id, f, at(T0 + 5)).await.ctx(CASE)?;
    let want = vec![failed(&c, &a, step_up_cause(f), T0 + 5, CASE)?];
    check_eq(CASE, "entries", &written(s, &before, CASE).await?, &want)?;
    let got = StepUpRepo::get(s, c.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(
        CASE,
        "state",
        &(got.state, got.failure),
        &(ChallengeState::Failed, Some(f)),
    )
}

async fn fail_after_final_writes_nothing<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "fail_after_final_writes_nothing";
    let (_, _, c) = setup(s, 40, CASE).await?;
    s.create(&c, 3).await.ctx(CASE)?;
    s.fail(c.id, StepUpFailure::Expired, at(T0 + 5))
        .await
        .ctx(CASE)?;
    let before = outbox(s, CASE).await?;
    let again = s.fail(c.id, StepUpFailure::AccessDenied, at(T0 + 6)).await;
    check_eq(CASE, "second fail", &again, &Err(StoreError::Conflict))?;
    let cancelled = s.cancel(c.id, at(T0 + 7)).await;
    check_eq(
        CASE,
        "cancel after fail",
        &cancelled,
        &Ok(ChallengeState::Failed),
    )?;
    check_eq(CASE, "entries", &written(s, &before, CASE).await?, &vec![])
}

async fn cancel_once_then_unchanged<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "cancel_once_then_unchanged";
    let (w, a, c) = setup(s, 40, CASE).await?;
    s.create(&c, 3).await.ctx(CASE)?;
    let before = outbox(s, CASE).await?;
    check_eq(
        CASE,
        "cancel",
        &s.cancel(c.id, at(T0 + 5)).await,
        &Ok(ChallengeState::Cancelled),
    )?;
    check_eq(
        CASE,
        "again",
        &s.cancel(c.id, at(T0 + 6)).await,
        &Ok(ChallengeState::Cancelled),
    )?;
    let want = vec![failed(&c, &a, StepUpCause::Cancelled, T0 + 5, CASE)?];
    check_eq(CASE, "entries", &written(s, &before, CASE).await?, &want)?;
    let unknown = ChallengeId::from_ulid(ulid(77));
    check_eq(
        CASE,
        "unknown",
        &s.cancel(unknown, at(T0 + 7)).await,
        &Err(StoreError::NotFound),
    )?;
    // A completed challenge stays completed.
    let done = challenge(&a, w.principal, 41, 9, T0 + 30_000, CASE)?;
    s.create(&done, 3).await.ctx(CASE)?;
    let unit = human_unit(&a, &w, w.principal, Some((done.id, Some(9))), 10, CASE)?;
    let _ = s.decide_and_grant(&unit).await.ctx(CASE)?;
    let before = outbox(s, CASE).await?;
    check_eq(
        CASE,
        "completed",
        &s.cancel(done.id, at(T0 + 20)).await,
        &Ok(ChallengeState::Completed),
    )?;
    check_eq(
        CASE,
        "entries after completed",
        &written(s, &before, CASE).await?,
        &vec![],
    )
}

async fn abandon_writes_one_per_challenge<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "abandon_writes_one_per_challenge";
    let (w, a, c) = setup(s, 40, CASE).await?;
    let other = challenge(&a, w.principal, 41, 9, T0 + 30_000, CASE)?;
    let gone = challenge(&a, w.principal, 42, 9, T0 + 30_000, CASE)?;
    for x in [&c, &other, &gone] {
        s.create(x, 3).await.ctx(CASE)?;
    }
    s.fail(gone.id, StepUpFailure::Expired, at(T0 + 5))
        .await
        .ctx(CASE)?;
    let before = outbox(s, CASE).await?;
    check_eq(
        CASE,
        "abandoned",
        &s.abandon_waiting(at(T0 + 9)).await,
        &Ok(2),
    )?;
    let mut got = written(s, &before, CASE).await?;
    let mut want = vec![
        failed(&c, &a, StepUpCause::Abandoned, T0 + 9, CASE)?,
        failed(&other, &a, StepUpCause::Abandoned, T0 + 9, CASE)?,
    ];
    let key = |x: &LedgerDraft| format!("{:?}", x.body());
    got.sort_by_key(key);
    want.sort_by_key(key);
    check_eq(CASE, "entries", &got, &want)
}

/// Expiry by the sweeper (design/03 §3.10, APR-019): only waiting challenges at or past
/// `expires_at` end, each `failed(expired)` with one `step_up_failed`, and a second sweep finds
/// nothing.
async fn expire_due_fails_only_past_expiry<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "expire_due_fails_only_past_expiry";
    let (w, a, due) = setup(s, 40, CASE).await?;
    let make = |n, expires| challenge(&a, w.principal, n, 9, expires, CASE);
    let due = StepUpChallenge {
        local_credential_epoch: None,
        expires_at: at(T0 + 1_000),
        ..due
    };
    let (also, later) = (make(41, T0 + 2_000)?, make(42, T0 + 30_000)?);
    let (failed_one, cancelled) = (make(43, T0 + 1_000)?, make(44, T0 + 1_000)?);
    for x in [&due, &also, &later, &failed_one, &cancelled] {
        s.create(x, 10).await.ctx(CASE)?;
    }
    s.fail(failed_one.id, StepUpFailure::NonceMismatch, at(T0 + 5))
        .await
        .ctx(CASE)?;
    s.cancel(cancelled.id, at(T0 + 6)).await.ctx(CASE)?;
    let before = outbox(s, CASE).await?;
    let now = T0 + 2_000;
    let ended = StepUpRepo::expire_due(s, at(now), 10).await.ctx(CASE)?;
    check_eq(CASE, "expired", &ended, &vec![due.id, also.id])?;
    let want = vec![
        failed(&due, &a, StepUpCause::Expired, now, CASE)?,
        failed(&also, &a, StepUpCause::Expired, now, CASE)?,
    ];
    check_eq(CASE, "entries", &written(s, &before, CASE).await?, &want)?;
    let expired = (ChallengeState::Failed, Some(StepUpFailure::Expired));
    for (c, state) in [
        (&due, expired),
        (&also, expired),
        (&later, (ChallengeState::Waiting, None)),
        (
            &failed_one,
            (ChallengeState::Failed, Some(StepUpFailure::NonceMismatch)),
        ),
        (&cancelled, (ChallengeState::Cancelled, None)),
    ] {
        let got = StepUpRepo::get(s, c.id).await.ctx(CASE)?.ctx(CASE)?;
        check_eq(CASE, "state", &(got.state, got.failure), &state)?;
    }
    let before = outbox(s, CASE).await?;
    check_eq(
        CASE,
        "again",
        &StepUpRepo::expire_due(s, at(now), 10).await,
        &Ok(vec![]),
    )?;
    check_eq(
        CASE,
        "entries again",
        &written(s, &before, CASE).await?,
        &vec![],
    )
}

/// `limit` bounds one call; the next call takes the rest.
async fn expire_due_respects_limit<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "expire_due_respects_limit";
    let (w, a, first) = setup(s, 40, CASE).await?;
    let first = StepUpChallenge {
        local_credential_epoch: None,
        expires_at: at(T0 + 1_000),
        ..first
    };
    let second = challenge(&a, w.principal, 41, 9, T0 + 1_000, CASE)?;
    for x in [&first, &second] {
        s.create(x, 10).await.ctx(CASE)?;
    }
    let now = at(T0 + 2_000);
    check_eq(
        CASE,
        "first",
        &StepUpRepo::expire_due(s, now, 1).await,
        &Ok(vec![first.id]),
    )?;
    check_eq(
        CASE,
        "second",
        &StepUpRepo::expire_due(s, now, 1).await,
        &Ok(vec![second.id]),
    )?;
    check_eq(
        CASE,
        "none",
        &StepUpRepo::expire_due(s, now, 1).await,
        &Ok(vec![]),
    )
}

async fn completion_writes_no_step_up_failed<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "completion_writes_no_step_up_failed";
    let (w, a, c) = setup(s, 40, CASE).await?;
    s.create(&c, 3).await.ctx(CASE)?;
    let before = outbox(s, CASE).await?;
    let unit = human_unit(&a, &w, w.principal, Some((c.id, Some(9))), 10, CASE)?;
    let _ = s.decide_and_grant(&unit).await.ctx(CASE)?;
    check_eq(
        CASE,
        "entries",
        &written(s, &before, CASE).await?,
        &unit.outbox,
    )
}

/// A stop fails the agent's waiting challenges, each with its `step_up_failed{agent_stopped}`
/// in the engage transaction (run by `stops::run`).
pub(super) async fn stop_fails_challenges_with_evidence<S>(
    s: &S,
    engage: impl AsyncFnOnce(&S, &World) -> Outcome,
) -> Outcome
where
    S: ApprovalStore,
{
    const CASE: &str = "stop_fails_challenges_with_evidence";
    let (w, a, c) = setup(s, 40, CASE).await?;
    s.create(&c, 3).await.ctx(CASE)?;
    let before = outbox(s, CASE).await?;
    engage(s, &w).await?;
    let want = failed(&c, &a, StepUpCause::AgentStopped, T0 + 1, CASE)?;
    let got = written(s, &before, CASE).await?;
    let count = got.iter().filter(|d| **d == want).count();
    check_eq(CASE, "step_up_failed entries", &count, &1)?;
    let row = StepUpRepo::get(s, c.id).await.ctx(CASE)?.ctx(CASE)?;
    let want_state = (ChallengeState::Failed, Some(StepUpFailure::AgentStopped));
    check_eq(CASE, "state", &(row.state, row.failure), &want_state)
}
