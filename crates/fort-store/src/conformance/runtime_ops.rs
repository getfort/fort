//! `RuntimeOpRepo`: the op journal (RTM-002, RTM-006): an id is issued once, only an `issued`
//! op attempts or finishes, and only final ops are purged.

use fort_core::runtime::OpId;

use super::fixtures::{T0, at, op};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::RuntimeOpRepo;
use crate::types::{NewRuntimeOp, OpKind, OpOutcome, OpState};

/// Runs every `RuntimeOpRepo` case on a fresh store.
pub async fn run<S: RuntimeOpRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    op_journal(&fresh().await).await?;
    unsettled_writes(&fresh().await).await
}

async fn op_journal(s: &impl RuntimeOpRepo) -> Outcome {
    const CASE: &str = "runtime_op_journal";
    let id = op(1, CASE)?;
    let new = NewRuntimeOp {
        id,
        kind: OpKind::EnsureProject,
        agent_id: None,
        project_id: None,
        generation: None,
        target: "proj".to_owned(),
        payload_digest: [1; 32],
        now: at(T0),
    };
    let issued = s.issue(new.clone()).await.ctx(CASE)?;
    check_eq(
        CASE,
        "issued",
        &(issued.state, issued.attempts),
        &(OpState::Issued, 0),
    )?;
    if !matches!(s.issue(new).await, Err(StoreError::Constraint(_))) {
        return Err(Failure {
            case: CASE,
            detail: "issuing an existing op id did not fail with Constraint".to_owned(),
        });
    }
    let got = s.get(id).await.ctx(CASE)?.map(|o| (o.id, o.state));
    check_eq(
        CASE,
        "get of an issued op",
        &got,
        &Some((id, OpState::Issued)),
    )?;
    let unknown = s.get(op(9, CASE)?).await.ctx(CASE)?;
    check_eq(CASE, "get of an unknown op", &unknown.map(|o| o.id), &None)?;
    let open: Vec<_> = s.open_ops().await.ctx(CASE)?.iter().map(|o| o.id).collect();
    check_eq(CASE, "open ops", &open, &vec![id])?;
    check_eq(
        CASE,
        "attempts",
        &s.attempt(id).await.ctx(CASE)?.attempts,
        &1,
    )?;
    let unknown = s.attempt(op(9, CASE)?).await.map(|o| o.id);
    check_eq(
        CASE,
        "attempt of an unknown op",
        &unknown,
        &Err(StoreError::NotFound),
    )?;

    finish_and_purge(s, id).await
}

/// Only an `issued` op finishes; only a final op is purged.
async fn finish_and_purge(s: &impl RuntimeOpRepo, id: OpId) -> Outcome {
    const CASE: &str = "runtime_op_journal";
    let failed = OpOutcome::Failed("runtime_unavailable".to_owned());
    s.finish(id, failed.clone(), at(T0 + 1)).await.ctx(CASE)?;
    check_eq(
        CASE,
        "open after finish",
        &s.open_ops().await.ctx(CASE)?.len(),
        &0,
    )?;
    let got = s.get(id).await.ctx(CASE)?.map(|o| o.state);
    check_eq(CASE, "get of a final op", &got, &Some(OpState::Failed))?;
    let twice = s.finish(id, failed, at(T0 + 2)).await;
    check_eq(
        CASE,
        "finish of a final op",
        &twice,
        &Err(StoreError::Conflict),
    )?;
    check_eq(
        CASE,
        "purged",
        &s.purge_final_before(at(T0 + 2), 10).await.ctx(CASE)?,
        &1,
    )?;
    check_eq(
        CASE,
        "purged again",
        &s.purge_final_before(at(T0 + 2), 10).await.ctx(CASE)?,
        &0,
    )
}

/// contract: RTM-011 — final does not imply a sent uncertain write is harmless.
async fn unsettled_writes(s: &impl RuntimeOpRepo) -> Outcome {
    const CASE: &str = "rtm_011_unsettled_writes";
    let specs = [
        (1, true, OpOutcome::Abandoned, true),
        (2, true, OpOutcome::Failed("timeout".to_owned()), true),
        (3, true, OpOutcome::Failed("unavailable".to_owned()), true),
        (4, true, OpOutcome::Failed("answer_lost".to_owned()), true),
        (5, false, OpOutcome::Abandoned, false),
        (6, true, OpOutcome::Succeeded, false),
        (7, true, OpOutcome::Failed("invalid".to_owned()), false),
    ];
    let mut wanted = Vec::new();
    for (n, sent, outcome, include) in specs {
        let id = op(n, CASE)?;
        s.issue(NewRuntimeOp {
            id,
            kind: OpKind::CreateSandbox,
            agent_id: None,
            project_id: None,
            generation: None,
            target: format!("late-{n}"),
            payload_digest: [1; 32],
            now: at(T0),
        })
        .await
        .ctx(CASE)?;
        if sent {
            s.attempt(id).await.ctx(CASE)?;
        }
        s.finish(id, outcome, at(T0 + 10)).await.ctx(CASE)?;
        if include {
            wanted.push(id);
        }
    }
    wanted.sort();
    let rows = s.unsettled_writes(at(T0 + 10)).await.ctx(CASE)?;
    check_eq(
        CASE,
        "inclusive boundary and stable id order",
        &rows.iter().map(|r| r.id).collect::<Vec<_>>(),
        &wanted,
    )?;
    check_eq(
        CASE,
        "later boundary excludes older final writes",
        &s.unsettled_writes(at(T0 + 11)).await.ctx(CASE)?.len(),
        &0,
    )
}
