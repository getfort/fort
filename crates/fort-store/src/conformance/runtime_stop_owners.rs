//! Stop rows owned by neither the restriction actor nor a worker: non-worker purposes and
//! agentless (unnamed) targets. Run by `runtime_stop::run` against every implementation.
use fort_core::AgentId;

use super::fixtures::{T0, at, op, ulid};
use super::runtime_stop::{CASE, fixture};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::StoreError;
use crate::repos::RuntimeOpRepo;
use crate::types::{
    NewRuntimeOp, NonWorkerStopPurpose, OpOutcome, OpState, RestrictionStopCause, StopContextV2,
    StopOwner, StopSettlementBasis, StopSettlementV1, UnnamedStopTarget,
};

/// The owner cases, each on a fresh store.
pub(super) async fn run<S: RuntimeOpRepo>(fresh: &impl AsyncFn() -> S) -> Outcome {
    non_worker_owner(&fresh().await).await?;
    unnamed_lifecycle(&fresh().await).await
}

/// A Stop owned by neither the restriction actor nor a worker keeps its purpose and run exactly.
pub(super) async fn non_worker_owner(s: &impl RuntimeOpRepo) -> Outcome {
    // contract: RTM-011
    let run = fort_core::runtime::ApplyId::from_ulid(ulid(5));
    let purposes = [
        NonWorkerStopPurpose::OrphanQuarantine,
        NonWorkerStopPurpose::ProbeAbsentRun { run },
    ];
    for (n, purpose) in (10..).zip(purposes) {
        let (row, mut context) = fixture(n)?;
        context.owner = StopOwner::NonWorker {
            purpose,
            predecessor: Some(op(n + 100, CASE)?),
        };
        s.issue_stop(row.clone(), context.clone()).await.ctx(CASE)?;
        let got = s.stop_journal(row.id).await.ctx(CASE)?.ok_or(Failure {
            case: CASE,
            detail: "missing non-worker row".to_owned(),
        })?;
        check_eq(CASE, "exact non-worker owner", &got.context, &Some(context))?;
    }
    Ok(())
}

/// The row and the context of a Stop for a managed sandbox whose labels name no agent.
fn unnamed_fixture(n: u64) -> Result<(NewRuntimeOp, StopContextV2), Failure> {
    let (mut row, context) = fixture(n)?;
    row.generation = None;
    let ctx = StopContextV2 {
        lifetime: op(900, CASE)?,
        target: UnnamedStopTarget {
            sandbox: context.target.sandbox,
            labels_digest: [7; 32],
            probe: None,
        },
        owner: StopOwner::NonWorker {
            purpose: NonWorkerStopPurpose::OrphanQuarantine,
            predecessor: None,
        },
    };
    Ok((row, ctx))
}

async fn unnamed_refusals(
    s: &impl RuntimeOpRepo,
    row: &NewRuntimeOp,
    ctx: &StopContextV2,
) -> Outcome {
    let mut wrong = ctx.clone();
    wrong.owner = StopOwner::Restriction {
        episode: 1,
        observation: 1,
        cause: RestrictionStopCause::GlobalPolicy,
    };
    let refused = s.issue_unnamed_stop(row.clone(), wrong).await;
    check_eq(
        CASE,
        "a v2 context with another owner is refused",
        &matches!(refused, Err(StoreError::Constraint(_))),
        &true,
    )?;
    let mut with_agent = row.clone();
    with_agent.agent_id = Some(AgentId::from_ulid(ulid(1)));
    let refused = s.issue_unnamed_stop(with_agent, ctx.clone()).await;
    check_eq(
        CASE,
        "a v2 row names no agent",
        &matches!(refused, Err(StoreError::Constraint(_))),
        &true,
    )?;
    Ok(())
}

/// A version-two row reads back exactly, is refused unless it is an unnamed quarantine, and
/// settles through the same lifecycle as a version-one row (the compare-and-swap holds on the
/// stored text, whichever version it is).
#[allow(
    clippy::too_many_lines,
    reason = "one linear lifecycle, read top to bottom"
)]
pub(super) async fn unnamed_lifecycle(s: &impl RuntimeOpRepo) -> Outcome {
    // contract: RTM-011
    let (row, ctx) = unnamed_fixture(20)?;
    unnamed_refusals(s, &row, &ctx).await?;
    s.issue_unnamed_stop(row.clone(), ctx.clone())
        .await
        .ctx(CASE)?;
    let got = s.stop_journal(row.id).await.ctx(CASE)?.ok_or(Failure {
        case: CASE,
        detail: "missing unnamed row".to_owned(),
    })?;
    check_eq(CASE, "exact v2 context", &got.unnamed, &Some(ctx.clone()))?;
    check_eq(CASE, "no v1 context beside it", &got.context, &None)?;
    s.attempt(row.id).await.ctx(CASE)?;
    let lost = StopSettlementV1 {
        outcome: OpOutcome::Failed("answer_lost".to_owned()),
        basis: StopSettlementBasis::CallInterrupted,
        returned: None,
        return_pending: false,
    };
    s.finish_stop(row.id, None, lost.clone(), at(T0 + 1))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "an idempotent repeat keeps its time",
        &s.finish_stop(row.id, None, lost.clone(), at(T0 + 9))
            .await
            .ctx(CASE)?
            .op
            .updated_at,
        &at(T0 + 1),
    )?;
    let gone = StopSettlementV1 {
        outcome: OpOutcome::Succeeded,
        basis: StopSettlementBasis::ObservedAbsent { at: at(T0 + 3) },
        returned: None,
        return_pending: false,
    };
    let stale = s
        .finish_stop(
            row.id,
            Some(StopSettlementV1 {
                outcome: OpOutcome::Succeeded,
                basis: StopSettlementBasis::RpcReturned,
                returned: None,
                return_pending: false,
            }),
            gone.clone(),
            at(T0 + 2),
        )
        .await;
    check_eq(
        CASE,
        "a stale expectation conflicts",
        &matches!(stale, Err(StoreError::Conflict)),
        &true,
    )?;
    let done = s
        .finish_stop(row.id, Some(lost), gone.clone(), at(T0 + 3))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "recovered by exact observation",
        &(done.op.state, done.settlement, done.unnamed),
        &(OpState::Succeeded, Some(gone), Some(ctx)),
    )
}
