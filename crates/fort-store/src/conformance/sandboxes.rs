//! `SandboxMapRepo`: at most one live sandbox per agent (RTM-008, `sandboxes_one_live`).

use fort_core::runtime::{SandboxName, WorkspaceRef};
use fort_core::{AgentRef, SandboxId};

use super::agents::{begin, moved};
use super::fixtures::{T0, added, apply, at, bundle, hashes, live_sandbox, op};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{AgentRepo, BundleRepo, RuntimeOpRepo, SandboxMapRepo};
use crate::types::{AgentStatus, BeginGeneration, LinkSandbox, NewRuntimeOp, OpKind};

/// Runs every `SandboxMapRepo` case on a fresh store.
pub async fn run<S: BundleRepo + AgentRepo + SandboxMapRepo + RuntimeOpRepo>(
    fresh: impl AsyncFn() -> S,
) -> Outcome {
    one_live_sandbox_per_agent(&fresh().await).await?;
    link_refuses_stale_or_foreign(&fresh().await).await?;
    link_expecting_refuses_a_moved_status(&fresh().await).await
}

/// `link_expecting` (M08e2): a status changed since it was read is `Conflict`, writing nothing
/// and leaving the op `issued`; with the current status the link goes through.
async fn link_expecting_refuses_a_moved_status<S>(s: &S) -> Outcome
where
    S: BundleRepo + AgentRepo + SandboxMapRepo + RuntimeOpRepo,
{
    const CASE: &str = "link_expecting_refuses_a_moved_status";
    let a = added(("proj", "worker"), hashes(1), CASE)?;
    let ids = apply(s, 1, bundle(1, CASE)?, None, vec![a], CASE).await?;
    let a = ids.into_values().next().ctx(CASE)?;
    let l = next(s, &a, 1, CASE).await?;
    let read = AgentRepo::get(s, a.id).await.ctx(CASE)?.ctx(CASE)?;
    s.transition(moved(&read, AgentStatus::Failed, T0 + 1))
        .await
        .ctx(CASE)?;
    let got = s.link_expecting(l.clone(), read.status).await;
    let got = got.map(|r| r.sandbox_id);
    check_eq(CASE, "a moved status", &got, &Err(StoreError::Conflict))?;
    check_eq(CASE, "no sandbox", &s.live_all().await.ctx(CASE)?.len(), &0)?;
    let now = AgentRepo::get(s, a.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "status kept", &now.status, &AgentStatus::Failed)?;
    let got = s.link_expecting(l, AgentStatus::Failed).await;
    let got = got.map(|r| r.sandbox_id.to_string());
    check_eq(CASE, "the current status", &got, &Ok("sbx-1".to_owned()))
}

/// Agent `a`'s next generation, begun with op `n`, and the link of its sandbox `sbx-<n>`.
async fn next<S: AgentRepo>(
    s: &S,
    a: &AgentRef,
    n: u64,
    case: &'static str,
) -> Result<LinkSandbox, Failure> {
    let b = begin(
        &AgentRepo::get(s, a.id).await.ctx(case)?.ctx(case)?,
        n,
        case,
    )?;
    let (rec, _) = s.begin_generation(b.clone()).await.ctx(case)?;
    Ok(LinkSandbox {
        sandbox_id: SandboxId::new(format!("sbx-{n}")).ctx(case)?,
        agent_id: a.id,
        generation: rec.generation.ctx(case)?,
        name: b.target,
        workspace: WorkspaceRef::new(a.project_name.as_str()).ctx(case)?,
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op: b.op,
        adopted: false,
        agent_status: AgentStatus::Running,
        now: at(T0),
    })
}

/// A link is `Conflict`, writes nothing and leaves its op `issued` when the agent moved on or
/// was removed, or its op is not that generation's `create_sandbox` (code review).
async fn link_refuses_stale_or_foreign<S>(s: &S) -> Outcome
where
    S: BundleRepo + AgentRepo + SandboxMapRepo + RuntimeOpRepo,
{
    const CASE: &str = "link_refuses_stale_or_foreign";
    let a = added(("proj", "worker"), hashes(1), CASE)?;
    let ids = apply(s, 1, bundle(1, CASE)?, None, vec![a], CASE).await?;
    let a = ids.into_values().next().ctx(CASE)?;
    let late = next(s, &a, 1, CASE).await?;
    let current = next(s, &a, 2, CASE).await?;
    let stop = NewRuntimeOp {
        id: op(4, CASE)?,
        kind: OpKind::StopSandbox,
        agent_id: Some(a.id),
        project_id: Some(a.project_id),
        generation: Some(current.generation),
        target: current.name.as_str().to_owned(),
        payload_digest: [0; 32],
        now: at(T0),
    };
    s.issue(stop).await.ctx(CASE)?;
    let (mut old_op, mut stop_op) = (current.clone(), current.clone());
    (old_op.op, stop_op.op) = (late.op, op(4, CASE)?);
    let refusals = [
        ("late generation", late),
        ("op of another generation", old_op),
        ("op of another kind", stop_op),
    ];
    for (what, l) in refusals {
        let got = s.link(l).await.map(|r| r.sandbox_id);
        check_eq(CASE, what, &got, &Err(StoreError::Conflict))?;
    }
    let rec = AgentRepo::get(s, a.id).await.ctx(CASE)?.ctx(CASE)?;
    s.transition(moved(&rec, AgentStatus::Deleted, T0 + 1))
        .await
        .ctx(CASE)?;
    let got = s.link(current).await.map(|r| r.sandbox_id);
    check_eq(CASE, "removed agent", &got, &Err(StoreError::Conflict))?;
    check_eq(CASE, "no sandbox", &s.live_all().await.ctx(CASE)?.len(), &0)?;
    check_eq(
        CASE,
        "ops still issued",
        &s.open_ops().await.ctx(CASE)?.len(),
        &3,
    )
}

async fn one_live_sandbox_per_agent<S: BundleRepo + AgentRepo + SandboxMapRepo>(s: &S) -> Outcome {
    const CASE: &str = "rtm_008_one_live_sandbox";
    let a = added(("proj", "worker"), hashes(1), CASE)?;
    let ids = apply(s, 1, bundle(1, CASE)?, None, vec![a], CASE).await?;
    let agent = ids.into_values().next().ctx(CASE)?;
    let (_, first) = live_sandbox(s, &agent, 1, CASE).await?;

    // The next generation's sandbox cannot be linked while the first is live.
    let rec = AgentRepo::get(s, agent.id).await.ctx(CASE)?.ctx(CASE)?;
    let name = SandboxName::new(format!("a{:018}", 2)).ctx(CASE)?;
    let begin = BeginGeneration {
        id: agent.id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        op: op(2, CASE)?,
        target: name.clone(),
        payload_digest: [0; 32],
        now: at(T0),
    };
    let (rec, _) = s.begin_generation(begin).await.ctx(CASE)?;
    let second = SandboxId::new("sbx-2").ctx(CASE)?;
    let link = LinkSandbox {
        sandbox_id: second.clone(),
        agent_id: agent.id,
        generation: rec.generation.ctx(CASE)?,
        name,
        workspace: WorkspaceRef::new(agent.project_name.as_str()).ctx(CASE)?,
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op: op(2, CASE)?,
        adopted: false,
        agent_status: AgentStatus::Running,
        now: at(T0),
    };
    let refused = s.link(link.clone()).await.map(|r| r.sandbox_id);
    check_eq(
        CASE,
        "second live sandbox",
        &refused,
        &Err(StoreError::Constraint("sandboxes_one_live")),
    )?;

    s.end(&first, at(T0 + 1)).await.ctx(CASE)?;
    s.link(link).await.ctx(CASE)?;
    let live = s
        .live_for_agent(agent.id)
        .await
        .ctx(CASE)?
        .map(|r| r.sandbox_id);
    check_eq(CASE, "live sandbox", &live, &Some(second))?;
    let ended = s
        .by_sandbox_id(&first)
        .await
        .ctx(CASE)?
        .and_then(|r| r.ended_at);
    check_eq(CASE, "first sandbox ended", &ended, &Some(at(T0 + 1)))
}
