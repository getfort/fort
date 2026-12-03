//! Conservative old-row recovery: restrictive progress is not permission to Start.
use super::{Enforcer, READ_BUDGET, identity::Identity};
use crate::control::lock;
use crate::exec::{evidence, ledger_events, ops};
use fort_core::{OrgId, ProjectId, runtime::SandboxRef};
use fort_store::types::{
    LegacyStopObservationV1, LegacyStopPostcondition, OpKind, OpState, RuntimeOp, SandboxRecord,
    StopEvidenceIdentity,
};
use fort_store::{
    StoreError,
    repos::ProjectRepo,
    types::{Page, Project, ProjectQuery},
};
use std::sync::Arc;

pub(super) fn held(e: &Enforcer, target: &SandboxRef) -> bool {
    lock(&e.legacy).values().any(|(name, workspace)| {
        name == target.name.as_str() && workspace.as_ref().is_none_or(|w| w == &target.workspace)
    })
}
pub(super) async fn recover(e: &Arc<Enforcer>, op: RuntimeOp) {
    if lock(&e.jobs).contains(&op.id) {
        return;
    }
    if op.state == OpState::Succeeded
        || (op.state == OpState::Failed && matches!(op.last_error.as_str(), "denied" | "not_found"))
        || never_issued(&op)
    {
        lock(&e.legacy).remove(&op.id);
        return;
    }
    lock(&e.legacy).insert(op.id, (op.target.clone(), None));
    if op.state == OpState::Issued && op.attempts == 0 {
        abandon_unsent(e, &op).await;
        return;
    }
    let Some(agent) = op.agent_id else {
        return;
    };
    let Some(mapped) = original_mapping(e, &op, agent).await else {
        return;
    };
    lock(&e.legacy).insert(op.id, (op.target.clone(), Some(mapped.workspace.clone())));
    let identity = Identity::mapped(&mapped);
    let Some(postcondition) = observe_postcondition(e, &op, &mapped, &identity, agent).await else {
        return;
    };
    let Some(common) = identity.common else {
        return;
    };
    let target = fort_store::types::StopTargetIdentity {
        agent: identity.agent,
        generation: identity.generation,
        sandbox: identity.sandbox,
        origin: fort_store::types::StopOrigin::Mapped,
        probe: None,
        agent_row: true,
    };
    let observation = LegacyStopObservationV1 {
        original: op.clone(),
        target,
        mapping_created_at: mapped.created_at,
        evidence: StopEvidenceIdentity {
            bundle_hash: common.bundle_hash,
            intent_hash: common.intent_hash,
        },
        postcondition,
    };
    // This is an observed legacy outcome, never a fabricated retained RPC answer.
    if e.deps
        .ops
        .observe_legacy_stop(op.clone(), observation, e.deps.clock.now())
        .await
        .is_ok()
    {
        lock(&e.legacy).remove(&op.id);
        e.follow_up(agent);
    }
}

/// An already committed `abandon_unsent_stop`: the original call was never sent.
fn never_issued(op: &RuntimeOp) -> bool {
    op.state == OpState::Abandoned && op.attempts == 0 && op.last_error == "legacy_never_issued"
}

async fn abandon_unsent(e: &Enforcer, op: &RuntimeOp) {
    // All new call routes require context; no legacy row can acquire a grant.
    if e.deps
        .ops
        .abandon_unsent_stop(op.clone(), e.deps.clock.now())
        .await
        .is_ok()
    {
        lock(&e.legacy).remove(&op.id);
    }
}

async fn original_mapping(
    e: &Enforcer,
    op: &RuntimeOp,
    agent: fort_core::AgentId,
) -> Option<SandboxRecord> {
    // Resolve the retained row by the ORIGINAL request's project/workspace/name.
    // A later live generation must not hide its ended predecessor.
    let project = match op.project_id {
        Some(id) => id,
        None => match e.deps.agents.get(agent).await {
            Ok(Some(row)) => row.agent.project_id,
            _ => return None,
        },
    };
    let Ok(Some(project)) =
        historical_project(&*e.deps.projects, &op.org_id, project, Page::first(500)).await
    else {
        return None;
    };
    let Ok(name) = fort_core::runtime::SandboxName::new(&op.target) else {
        return None;
    };
    let Ok(Some(mapped)) = e.deps.sandboxes.by_name(&project.workspace, &name).await else {
        return None;
    };
    if mapped.agent_id != agent || mapped.org_id != op.org_id {
        return None;
    }
    let digest = ops::PayloadDigest::new(
        OpKind::StopSandbox,
        mapped.workspace.as_str(),
        mapped.name.as_str(),
    )
    .finish();
    // A later same-name mapping is not original identity. Reserved probes have
    // no durable original run in legacy rows, so they cannot use this shortcut.
    if Some(mapped.generation) != op.generation
        || mapped.name.as_str() != op.target
        || digest != op.payload_digest
        || mapped.created_at > op.created_at
        || mapped.workspace.as_str() == "fort-probe"
    {
        return None;
    }
    Some(mapped)
}

async fn observe_postcondition(
    e: &Enforcer,
    op: &RuntimeOp,
    mapped: &SandboxRecord,
    identity: &Identity,
    agent: fort_core::AgentId,
) -> Option<LegacyStopPostcondition> {
    let Ok(Ok(answer)) = tokio::time::timeout(
        READ_BUDGET,
        crate::beat::within(e.deps.runtime.get_agent(&identity.sandbox)),
    )
    .await
    else {
        return None;
    };
    let at = e.deps.clock.now();
    let postcondition = match answer {
        None => LegacyStopPostcondition::ObservedAbsent { at },
        Some(observed)
            if identity.proves(&observed)
                && !observed.labels.contains_key("fort.io/probe")
                && observed.phase == fort_core::runtime::SandboxPhase::Stopped =>
        {
            if e.deps.stops.is_stopped(agent).is_some() {
                let common = identity.common?;
                if evidence::durable(
                    &e.deps,
                    fort_core::ledger::StreamRef::Agent(agent),
                    ledger_events::agent_stopped(common, op.id, mapped.sandbox_id.clone()),
                )
                .await
                .is_err()
                {
                    return None;
                }
            }
            LegacyStopPostcondition::ObservedStopped { at }
        }
        _ => return None,
    };
    Some(postcondition)
}

pub(super) async fn historical_project(
    repo: &dyn ProjectRepo,
    org: &OrgId,
    id: ProjectId,
    mut page: Page,
) -> Result<Option<Project>, StoreError> {
    loop {
        let listed = repo
            .list(ProjectQuery {
                org: org.clone(),
                include_deleted: true,
                page: page.clone(),
            })
            .await?;
        if let Some(found) = listed.items.into_iter().find(|p| p.id == id) {
            return Ok(Some(found));
        }
        let Some(next) = listed.next else {
            return Ok(None);
        };
        if page.after.as_ref() == Some(&next) {
            return Err(StoreError::Corrupt);
        }
        page.after = Some(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fort_core::{TimestampMs, runtime::ProjectState};
    #[tokio::test]
    async fn rtm_011_original_deleted_project_is_found_after_an_unrelated_page() {
        // contract: RTM-011
        let store = fort_testkit::FakeStore::new();
        let fixture = fort_testkit::rbac_matrix().unwrap();
        store.seed(&fixture).unwrap();
        let id = fixture.support().unwrap();
        let org = fort_core::OrgId::default();
        store
            .set_state(id, ProjectState::Deleted, "", TimestampMs::from_millis(1))
            .await
            .unwrap();
        assert!(
            store
                .resolve(&org, &id.to_string())
                .await
                .unwrap()
                .is_none()
        );
        let found = historical_project(&store, &org, id, Page::first(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, id);
        assert!(found.deleted_at.is_some());
    }
}
