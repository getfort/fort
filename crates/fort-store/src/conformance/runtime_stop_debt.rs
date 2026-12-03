//! Owned Stop settlement debt: `unsettled_writes` lists every owned Stop recovery must still
//! finish, and nothing it has finished. SQLite and the fake run the same cases.
use fort_core::runtime::OpId;

use super::fixtures::{T0, at};
use super::runtime_stop::fixture;
use super::{Ctx, Outcome, check_eq};
use crate::repos::RuntimeOpRepo;
use crate::types::{OpOutcome, StopNotIssued, StopSettlementBasis, StopSettlementV1};

const CASE: &str = "rtm_011_owned_stop_debt";

/// Issues fixture `n` at `T0 + at_offset` and returns its id.
async fn issued(s: &impl RuntimeOpRepo, n: u64, at_offset: i64) -> Result<OpId, super::Failure> {
    let (mut row, context) = fixture(n)?;
    row.now = at(T0 + at_offset);
    s.issue_stop(row.clone(), context).await.ctx(CASE)?;
    Ok(row.id)
}

/// contract: RTM-011
pub(super) async fn run(s: &impl RuntimeOpRepo) -> Outcome {
    // contract: RTM-011
    // Issued and never attempted: the call may still go out, so recovery owns it.
    let unsent = issued(s, 20, 10).await?;
    // Observed stopped while the local answer is still pending: owed until it returns.
    let pending = issued(s, 21, 10).await?;
    s.attempt(pending).await.ctx(CASE)?;
    let observed = StopSettlementV1 {
        outcome: OpOutcome::Succeeded,
        basis: StopSettlementBasis::ObservedStopped { at: at(T0 + 11) },
        returned: None,
        return_pending: true,
    };
    s.finish_stop(pending, None, observed, at(T0 + 11))
        .await
        .ctx(CASE)?;
    // Proved never sent: terminal, nothing left to recover.
    let not_issued = issued(s, 22, 10).await?;
    let never = StopSettlementV1 {
        outcome: OpOutcome::Abandoned,
        basis: StopSettlementBasis::NotIssued {
            reason: StopNotIssued::ObsoletePurpose,
        },
        returned: None,
        return_pending: false,
    };
    s.finish_stop(not_issued, None, never, at(T0 + 11))
        .await
        .ctx(CASE)?;
    // A returned determinate answer: terminal too.
    let answered = issued(s, 23, 10).await?;
    s.attempt(answered).await.ctx(CASE)?;
    let returned = StopSettlementV1 {
        outcome: OpOutcome::Succeeded,
        basis: StopSettlementBasis::RpcReturned,
        returned: Some(OpOutcome::Succeeded),
        return_pending: false,
    };
    s.finish_stop(answered, None, returned, at(T0 + 11))
        .await
        .ctx(CASE)?;
    let ids = |rows: Vec<crate::types::RuntimeOp>| rows.into_iter().map(|o| o.id).collect();
    check_eq(
        CASE,
        "owed Stops listed in (updated_at, id) order; terminal ones excluded",
        &ids(s.unsettled_writes(at(T0 + 10)).await.ctx(CASE)?),
        &vec![unsent, pending],
    )?;
    check_eq(
        CASE,
        "the since bound is inclusive and excludes older rows",
        &ids(s.unsettled_writes(at(T0 + 11)).await.ctx(CASE)?),
        &vec![pending],
    )
}
