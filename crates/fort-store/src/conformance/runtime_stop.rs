//! Accepted Stop storage protocol; SQLite and fake run the same public-trait cases.
use fort_core::runtime::{OpId, SandboxName, SandboxRef, WorkspaceRef};
use fort_core::{AgentId, AgentRef, Generation, SandboxId};
use sha2::{Digest, Sha256};

use super::fixtures::{T0, at, op, ulid};
use super::runtime_stop_owners as owners;
use super::{Ctx, Failure, Outcome, check_eq};
use crate::StoreError;
use crate::repos::RuntimeOpRepo;
use crate::types::{
    LegacyStopObservationV1, NewRuntimeOp, OpKind, OpOutcome, OpState, RestrictionStopCause,
    SandboxRecord, StopContextV1, StopOrigin, StopOwner, StopSettlementBasis, StopSettlementV1,
    StopTargetIdentity,
};

pub(super) const CASE: &str = "rtm_011_owned_stop_journal";

/// A rowless owned Stop and its context. The digest comes from the store's helper; the
/// legacy cases below recompute it independently, so a wrong helper still fails the suite.
pub(super) fn fixture(n: u64) -> Result<(NewRuntimeOp, StopContextV1), Failure> {
    let workspace = WorkspaceRef::new("proj").ctx(CASE)?;
    let name = SandboxName::new("aaaaaaaaaaaaaaaaaaa").ctx(CASE)?;
    let context = StopContextV1 {
        lifetime: op(900, CASE)?,
        target: StopTargetIdentity {
            agent: AgentId::from_ulid(ulid(1)),
            generation: Generation::FIRST,
            sandbox: SandboxRef {
                workspace,
                name,
                id: Some(SandboxId::new("original").ctx(CASE)?),
            },
            origin: StopOrigin::Discovered,
            probe: None,
            agent_row: false,
        },
        owner: StopOwner::Restriction {
            episode: 1,
            observation: 1,
            cause: RestrictionStopCause::GlobalPolicy,
        },
        evidence: None,
    };
    let row = NewRuntimeOp {
        id: op(n, CASE)?,
        kind: OpKind::StopSandbox,
        agent_id: None,
        project_id: None,
        generation: Some(Generation::FIRST),
        target: context.target.sandbox.name.as_str().to_owned(),
        payload_digest: context.target.stop_payload_digest(),
        now: at(T0),
    };
    Ok((row, context))
}

/// contract: RTM-011; the complete suite is run against every implementation.
pub async fn run<S>(fresh: impl AsyncFn() -> S) -> Outcome
where
    S: RuntimeOpRepo
        + crate::repos::BundleRepo
        + crate::repos::AgentRepo
        + crate::repos::SandboxMapRepo,
{
    atomic_issue(&fresh().await).await?;
    other_workspace(&fresh().await).await?;
    super::runtime_stop_debt::run(&fresh().await).await?;
    owners::run(&fresh).await?;
    refinement_and_retention(&fresh().await).await?;
    legacy(&fresh().await).await?;
    legacy_observed(&fresh().await).await
}

async fn atomic_issue(s: &impl RuntimeOpRepo) -> Outcome {
    // contract: ARC-009
    // contract: ARC-010
    // contract: RTM-011
    let (mut bad, context) = fixture(1)?;
    "another-name".clone_into(&mut bad.target);
    if !matches!(
        s.issue_stop(bad.clone(), context.clone()).await,
        Err(StoreError::Constraint(_))
    ) {
        return Err(Failure {
            case: CASE,
            detail: "mismatched context accepted".to_owned(),
        });
    }
    check_eq(
        CASE,
        "no partially inserted op",
        &s.get(bad.id).await.ctx(CASE)?,
        &None,
    )?;
    let (row, context) = fixture(2)?;
    s.issue_stop(row.clone(), context.clone()).await.ctx(CASE)?;
    let got = s.stop_journal(row.id).await.ctx(CASE)?.ok_or(Failure {
        case: CASE,
        detail: "missing owned row".to_owned(),
    })?;
    check_eq(
        CASE,
        "exact rowless context",
        &got.context,
        &Some(context.clone()),
    )?;
    check_eq(
        CASE,
        "no FK invention",
        &(got.op.agent_id, got.op.project_id),
        &(None, None),
    )?;
    if !matches!(
        s.issue_stop(row.clone(), context).await,
        Err(StoreError::Constraint(_))
    ) {
        return Err(Failure {
            case: CASE,
            detail: "duplicate id accepted".to_owned(),
        });
    }
    check_eq(
        CASE,
        "generic finish cannot steal ownership",
        &s.finish(row.id, OpOutcome::Succeeded, at(T0 + 1)).await,
        &Err(StoreError::Constraint("owned_stop_finish")),
    )
}

/// A context naming another workspace's sandbox of the same name disagrees with the row's
/// request digest, so it is refused and nothing is inserted: one target's observation can
/// never settle another's Stop.
async fn other_workspace(s: &impl RuntimeOpRepo) -> Outcome {
    // contract: RTM-011
    // contract: ENF-011
    let (row, mut context) = fixture(8)?;
    context.target.sandbox.workspace = WorkspaceRef::new("other").ctx(CASE)?;
    check_eq(
        CASE,
        "context of another workspace refused",
        &s.issue_stop(row.clone(), context).await,
        &Err(StoreError::Constraint("stop_context")),
    )?;
    check_eq(
        CASE,
        "refused context inserts nothing",
        &s.get(row.id).await.ctx(CASE)?,
        &None,
    )
}

async fn refinement_and_retention(s: &impl RuntimeOpRepo) -> Outcome {
    // contract: RTM-011
    let (row, context) = fixture(3)?;
    s.issue_stop(row.clone(), context).await.ctx(CASE)?;
    s.attempt(row.id).await.ctx(CASE)?;
    let interrupted = StopSettlementV1 {
        outcome: OpOutcome::Failed("answer_lost".to_owned()),
        basis: StopSettlementBasis::CallInterrupted,
        returned: None,
        return_pending: false,
    };
    // Discard the first successful acknowledgement, then retry the exact update.
    s.finish_stop(row.id, None, interrupted.clone(), at(T0 + 1))
        .await
        .ctx(CASE)?;
    let ack = s
        .finish_stop(row.id, None, interrupted.clone(), at(T0 + 9))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "unknown-commit retry keeps original time",
        &ack.op.updated_at,
        &at(T0 + 1),
    )?;
    check_eq(
        CASE,
        "uncertain result cannot purge",
        &s.purge_final_before(at(T0 + 99), 1).await.ctx(CASE)?,
        &0,
    )?;
    let observed = StopSettlementV1 {
        outcome: OpOutcome::Succeeded,
        basis: StopSettlementBasis::ObservedStopped { at: at(T0 + 2) },
        returned: None,
        return_pending: true,
    };
    let got = s
        .finish_stop(row.id, Some(interrupted), observed.clone(), at(T0 + 2))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "original operation recovered",
        &(got.op.id, got.op.state),
        &(row.id, OpState::Succeeded),
    )?;
    check_eq(
        CASE,
        "pending local answer cannot purge",
        &s.purge_final_before(at(T0 + 99), 1).await.ctx(CASE)?,
        &0,
    )?;
    late_answer_retention(s, row.id, observed).await
}

async fn late_answer_retention(
    s: &impl RuntimeOpRepo,
    id: OpId,
    observed: StopSettlementV1,
) -> Outcome {
    let mut late = observed.clone();
    late.returned = Some(OpOutcome::Failed("timeout".to_owned()));
    late.return_pending = false;
    let got = s
        .finish_stop(id, Some(observed), late.clone(), at(T0 + 3))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "observation and real error both retained",
        &got.settlement,
        &Some(late.clone()),
    )?;
    let mut contradictory = late.clone();
    contradictory.returned = Some(OpOutcome::Succeeded);
    check_eq(
        CASE,
        "contradictory answer cannot overwrite",
        &s.finish_stop(id, Some(late.clone()), contradictory, at(T0 + 4))
            .await,
        &Err(StoreError::Conflict),
    )?;
    let got = s.finish_stop(id, None, late, at(T0 + 99)).await.ctx(CASE)?;
    check_eq(
        CASE,
        "identical retry is idempotent after refinement",
        &got.op.updated_at,
        &at(T0 + 3),
    )?;
    check_eq(
        CASE,
        "terminal owned row purges",
        &s.purge_final_before(at(T0 + 99), 1).await.ctx(CASE)?,
        &1,
    )
}

async fn legacy(s: &impl RuntimeOpRepo) -> Outcome {
    // contract: RTM-011
    let (row, _) = fixture(4)?;
    let original = s.issue(row.clone()).await.ctx(CASE)?;
    let done = s
        .abandon_unsent_stop(original.clone(), at(T0 + 1))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "proved never-issued legacy abandoned",
        &(done.state, done.attempts),
        &(OpState::Abandoned, 0),
    )?;
    let again = s
        .abandon_unsent_stop(original, at(T0 + 2))
        .await
        .ctx(CASE)?;
    check_eq(CASE, "legacy unknown-commit acknowledgement", &again, &done)?;
    let (row, _) = fixture(5)?;
    s.issue(row.clone()).await.ctx(CASE)?;
    let attempted = s.attempt(row.id).await.ctx(CASE)?;
    check_eq(
        CASE,
        "attempted legacy is not inferred unsent",
        &s.abandon_unsent_stop(attempted, at(T0 + 1)).await,
        &Err(StoreError::Conflict),
    )?;
    for (n, code) in [(6, "runtime_failed"), (7, "unknown_failure")] {
        let (row, _) = fixture(n)?;
        s.issue(row.clone()).await.ctx(CASE)?;
        s.attempt(row.id).await.ctx(CASE)?;
        s.finish(row.id, OpOutcome::Failed(code.into()), at(T0 + 1))
            .await
            .ctx(CASE)?;
        if !s
            .unsettled_writes(at(T0))
            .await
            .ctx(CASE)?
            .iter()
            .any(|o| o.id == row.id)
        {
            return Err(Failure {
                case: CASE,
                detail: "unknown legacy Stop debt hidden from recovery".into(),
            });
        }
    }
    check_eq(
        CASE,
        "attempted unresolved legacy cannot purge",
        &s.purge_final_before(at(T0 + 99), 10).await.ctx(CASE)?,
        &1,
    )
}

async fn legacy_observed<S>(s: &S) -> Outcome
where
    S: RuntimeOpRepo
        + crate::repos::BundleRepo
        + crate::repos::AgentRepo
        + crate::repos::SandboxMapRepo,
{
    // contract: ARC-009
    // contract: ARC-010
    // contract: RTM-011
    use super::fixtures::{added, apply, bundle, hashes, live_sandbox};
    let ids = apply(
        s,
        600,
        bundle(1, CASE)?,
        None,
        vec![added(("proj", "worker"), hashes(1), CASE)?],
        CASE,
    )
    .await?;
    let agent = ids.into_values().next().ctx(CASE)?;
    let (_, id) = live_sandbox(s, &agent, 601, CASE).await?;
    let mapped = s.by_sandbox_id(&id).await.ctx(CASE)?.ctx(CASE)?;
    let mut digest = Sha256::new();
    for value in [
        "fort/runtime-op/v1",
        "stop_sandbox",
        mapped.workspace.as_str(),
        mapped.name.as_str(),
    ] {
        digest.update(u64::try_from(value.len()).ctx(CASE)?.to_be_bytes());
        digest.update(value.as_bytes());
    }
    let digest: [u8; 32] = digest.finalize().into();
    for (n, outcome) in [
        None,
        Some(OpOutcome::Abandoned),
        Some(OpOutcome::Failed("timeout".into())),
        Some(OpOutcome::Failed("unavailable".into())),
        Some(OpOutcome::Failed("answer_lost".into())),
        Some(OpOutcome::Failed("runtime_failed".into())),
    ]
    .into_iter()
    .enumerate()
    {
        legacy_observed_case(s, &agent, &mapped, digest, n, outcome).await?;
    }
    Ok(())
}

async fn legacy_observed_case(
    s: &impl RuntimeOpRepo,
    agent: &AgentRef,
    mapped: &SandboxRecord,
    digest: [u8; 32],
    n: usize,
    outcome: Option<OpOutcome>,
) -> Outcome {
    use crate::types::{LegacyStopPostcondition, StopEvidenceIdentity};
    let id = op(700 + u64::try_from(n).ctx(CASE)?, CASE)?;
    s.issue(NewRuntimeOp {
        id,
        kind: OpKind::StopSandbox,
        agent_id: Some(agent.id),
        project_id: Some(agent.project_id),
        generation: Some(mapped.generation),
        target: mapped.name.as_str().into(),
        payload_digest: digest,
        now: at(T0 + 1),
    })
    .await
    .ctx(CASE)?;
    s.attempt(id).await.ctx(CASE)?;
    if let Some(outcome) = outcome {
        s.finish(id, outcome, at(T0 + 2)).await.ctx(CASE)?;
    }
    let original = RuntimeOpRepo::get(s, id).await.ctx(CASE)?.ctx(CASE)?;
    let observation = LegacyStopObservationV1 {
        original,
        target: StopTargetIdentity {
            agent: agent.id,
            generation: mapped.generation,
            sandbox: SandboxRef {
                workspace: mapped.workspace.clone(),
                name: mapped.name.clone(),
                id: Some(mapped.sandbox_id.clone()),
            },
            origin: StopOrigin::Mapped,
            probe: None,
            agent_row: true,
        },
        mapping_created_at: mapped.created_at,
        evidence: StopEvidenceIdentity {
            bundle_hash: mapped.bundle_hash,
            intent_hash: fort_core::ledger::Hash32::from_bytes(mapped.hashes.intent_hash),
        },
        postcondition: LegacyStopPostcondition::ObservedStopped { at: at(T0 + 3) },
    };
    reject_legacy_bindings(s, &observation).await?;
    legacy_observation_result(s, observation).await
}

async fn reject_legacy_bindings(
    s: &impl RuntimeOpRepo,
    observation: &LegacyStopObservationV1,
) -> Outcome {
    let mut foreign = observation.clone();
    foreign.target.sandbox.id = Some(SandboxId::new("replacement").ctx(CASE)?);
    let mut probe = observation.clone();
    probe.target.probe = Some(fort_core::runtime::ApplyId::from_ulid(ulid(999)));
    for invalid in [foreign, probe] {
        if s.observe_legacy_stop(observation.original.clone(), invalid, at(T0 + 4))
            .await
            .is_ok()
        {
            return Err(Failure {
                case: CASE,
                detail: "foreign/probe legacy binding accepted".into(),
            });
        }
    }
    Ok(())
}

async fn legacy_observation_result(
    s: &impl RuntimeOpRepo,
    observation: LegacyStopObservationV1,
) -> Outcome {
    use crate::types::LegacyStopPostcondition;
    let original = observation.original.clone();
    let id = original.id;
    s.observe_legacy_stop(original.clone(), observation.clone(), at(T0 + 4))
        .await
        .ctx(CASE)?;
    let result = s
        .observe_legacy_stop(original.clone(), observation.clone(), at(T0 + 99))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "legacy acknowledgement preserves first time",
        &result.op.updated_at,
        &at(T0 + 4),
    )?;
    check_eq(
        CASE,
        "full old failure provenance retained",
        &result.legacy_observation,
        &Some(observation.clone()),
    )?;
    check_eq(
        CASE,
        "no invented authority or returned answer",
        &(result.context, result.settlement),
        &(None, None),
    )?;
    let mut changed = observation;
    changed.postcondition = LegacyStopPostcondition::ObservedAbsent { at: at(T0 + 3) };
    check_eq(
        CASE,
        "contradictory observation conflicts",
        &s.observe_legacy_stop(original, changed, at(T0 + 5)).await,
        &Err(StoreError::Conflict),
    )?;
    legacy_observation_purge(s, id).await
}

async fn legacy_observation_purge(s: &impl RuntimeOpRepo, id: OpId) -> Outcome {
    check_eq(
        CASE,
        "legacy proof cannot use generic finish",
        &s.finish(id, OpOutcome::Succeeded, at(T0 + 5)).await,
        &Err(StoreError::Constraint("legacy_stop_finish")),
    )?;
    s.purge_final_before(at(T0 + 100), 100).await.ctx(CASE)?;
    check_eq(
        CASE,
        "recovered old row is purgeable",
        &RuntimeOpRepo::get(s, id).await.ctx(CASE)?,
        &None,
    )?;
    Ok(())
}
