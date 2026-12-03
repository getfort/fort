//! `StopRepo`: one active stop per target (STP-002), and engaging one refuses the covered
//! pending approvals in the same transaction (STP-003).

use fort_core::approval::{ApprovalState, RefusalReason, StopRecord, StopScope, StopVia};
use fort_core::{ActorRef, OrgId, StopId};

use super::approvals::{ApprovalStore, refused};
use super::fixtures::{T0, World, approval, at, draft, human_unit, ulid, world};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{ApprovalRepo, StopRepo};
use crate::types::{DecideRow, EngageRow, ReleaseUnit, StopUnit};

/// Runs every `StopRepo` case on a fresh store.
pub async fn run<S: ApprovalStore + StopRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    one_active_stop(&fresh().await).await?;
    let engage = async |s: &S, w: &World| -> Outcome {
        let scope = StopScope::Agent(w.agent.id);
        let _ = s
            .engage(&unit(10, scope, "stop_fails_challenges_with_evidence")?)
            .await
            .ctx("stop_fails_challenges_with_evidence")?;
        Ok(())
    };
    super::stepup::stop_fails_challenges_with_evidence(&fresh().await, engage).await
}

/// An approval opened while the agent is stopped cannot be decided.
async fn decide_under_a_stop<S: ApprovalStore>(s: &S, w: &World, case: &'static str) -> Outcome {
    let later = approval(w, 2, 5, case)?;
    let _ = s.open(&later, &[]).await.ctx(case)?;
    let u = human_unit(&later, w, w.principal, None, 20, case)?;
    refused(
        s,
        &u,
        &Ok(DecideRow::Stopped),
        "decision under a stop",
        case,
    )
    .await
}

fn unit(n: u128, scope: StopScope, case: &'static str) -> Result<StopUnit, Failure> {
    Ok(StopUnit {
        stop: StopRecord {
            id: StopId::from_ulid(ulid(n)),
            scope,
            stopped_by: ActorRef::system(),
            via: StopVia::Cli,
            reason: None,
            stopped_at: at(T0 + 1),
            released_by: None,
            released_at: None,
        },
        org_id: OrgId::default(),
        outbox: vec![draft(case)?],
    })
}

async fn one_active_stop<S: ApprovalStore + StopRepo>(s: &S) -> Outcome {
    const CASE: &str = "stp_one_active_stop";
    let w = world(s, false, CASE).await?;
    let pending = approval(&w, 1, 4, CASE)?;
    let _ = s.open(&pending, &[]).await.ctx(CASE)?;
    let scope = StopScope::Agent(w.agent.id);

    let engaged = s.engage(&unit(10, scope, CASE)?).await.ctx(CASE)?;
    let want = EngageRow {
        refused: vec![pending.id],
        revoked: vec![],
    };
    check_eq(CASE, "first engage", &engaged, &want)?;
    let row = ApprovalRepo::get(s, pending.id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?
        .0;
    check_eq(
        CASE,
        "covered approval",
        &(row.state, row.refusal_reason),
        &(ApprovalState::Refused, Some(RefusalReason::AgentStopped)),
    )?;

    decide_under_a_stop(s, &w, CASE).await?;

    let twice = s.engage(&unit(11, scope, CASE)?).await;
    check_eq(
        CASE,
        "second engage",
        &twice,
        &Err(StoreError::Constraint("stops_one_active")),
    )?;
    check_eq(
        CASE,
        "active stops",
        &StopRepo::load_active(s).await.ctx(CASE)?.len(),
        &1,
    )?;
    let release = ReleaseUnit {
        stop_id: StopId::from_ulid(ulid(10)),
        released_by: ActorRef::system(),
        released_at: at(T0 + 2),
        outbox: vec![draft(CASE)?],
    };
    s.release(&release).await.ctx(CASE)?;
    check_eq(
        CASE,
        "active after release",
        &StopRepo::load_active(s).await.ctx(CASE)?.len(),
        &0,
    )?;
    s.engage(&unit(12, scope, CASE)?).await.ctx(CASE)?;
    check_eq(
        CASE,
        "active after re-engage",
        &StopRepo::load_active(s).await.ctx(CASE)?.len(),
        &1,
    )?;
    stop_rows_exist(s, CASE).await
}

/// After `one_active_stop`: a stop row, active or released, tells a retry the stop was written
/// (`StopRepo::exists`, M08h2).
async fn stop_rows_exist<S: StopRepo>(s: &S, case: &'static str) -> Outcome {
    // contract: API-007
    let exists = async |n: u128| {
        StopRepo::exists(s, StopId::from_ulid(ulid(n)))
            .await
            .ctx(case)
    };
    check_eq(case, "released stop exists", &exists(10).await?, &true)?;
    check_eq(case, "active stop exists", &exists(12).await?, &true)?;
    check_eq(case, "never written", &exists(99).await?, &false)
}
