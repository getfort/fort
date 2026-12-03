//! Independent inventory sources and bounded, episode-bound identity verification.
//! Each successful result is published before any unrelated source/lookup completes.
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use fort_core::runtime::{OpId, RuntimeError, SandboxName, SandboxRef, WorkspaceRef};
use fort_core::{AgentId, TimestampMs};
use fort_store::types::{OpKind, RuntimeOp, StopContextV1};

use super::identity::{Identity, Origin};
use super::registry::{Candidate, Owner};
use super::{Enforcer, READ_BUDGET};
use crate::control::lock;

const RETRY: Duration = Duration::from_secs(1);
#[derive(Clone, Copy)]
enum Source {
    Mappings,
    Open,
    Unsettled,
    Probes,
    Discovery,
}
impl Source {
    fn bit(self) -> u8 {
        match self {
            Self::Mappings => 1,
            Self::Open => 2,
            Self::Unsettled => 4,
            Self::Probes => 8,
            Self::Discovery => 16,
        }
    }
}

pub(super) fn start(e: &Arc<Enforcer>) {
    for source in [
        Source::Mappings,
        Source::Open,
        Source::Unsettled,
        Source::Probes,
        Source::Discovery,
    ] {
        let actor = e.clone();
        e.deps.tasks.spawn(async move {
            loop {
                actor.source_done(source.bit(), false);
                let success = tokio::select! {
                    () = actor.control.cancel.cancelled() => return,
                    success = read(&actor, source) => success,
                };
                actor.source_done(source.bit(), success);
                tokio::select! {
                    () = actor.control.cancel.cancelled() => return,
                    () = tokio::time::sleep(RETRY) => {}
                }
            }
        });
    }
}

async fn read(e: &Arc<Enforcer>, source: Source) -> bool {
    match source {
        Source::Mappings => {
            let Ok(rows) = e.deps.sandboxes.live_all().await else {
                return false;
            };
            for row in rows {
                e.register_link(&row);
            }
            true
        }
        Source::Open => match e.deps.ops.open_ops().await {
            Ok(rows) => resolve_all(e, rows).await,
            Err(_) => false,
        },
        Source::Unsettled => match e
            .deps
            .ops
            .unsettled_writes(TimestampMs::from_millis(0))
            .await
        {
            Ok(rows) => resolve_all(e, rows).await,
            Err(_) => false,
        },
        Source::Probes => {
            let Ok(runs) = e.deps.probes.leftovers().await else {
                return false;
            };
            let mut registry = lock(&e.registry);
            for run in runs {
                for agent in run.agents.values() {
                    registry.probe(agent.id, run.probe_id.to_string());
                }
            }
            drop(registry);
            e.control.signal();
            true
        }
        Source::Discovery => {
            let Ok(listed) = crate::beat::within(e.deps.runtime.adopt()).await else {
                return false;
            };
            for sandbox in listed {
                e.publish_discovery(sandbox);
            }
            true
        }
    }
}

/// Every Stop journal publication and attempted-create resolution is its own tracked,
/// cancellable job, all started before any is joined: a held older Stop read never delays a
/// later create's registration. The source stays incomplete (inventory held) until all end.
async fn resolve_all(e: &Arc<Enforcer>, rows: Vec<RuntimeOp>) -> bool {
    let mut jobs = Vec::new();
    for op in rows {
        let stop = op.kind == OpKind::StopSandbox;
        if !stop && (op.kind != OpKind::CreateSandbox || op.attempts == 0) {
            continue;
        }
        let actor = e.clone();
        jobs.push(e.deps.tasks.spawn(async move {
            tokio::select! {
                () = actor.control.cancel.cancelled() => false,
                complete = publish_one(&actor, op, stop) => complete,
            }
        }));
    }
    // Publication happens inside each job, not when this batch barrier completes.
    let mut complete = true;
    for job in jobs {
        complete &= job.await.unwrap_or(false);
    }
    complete
}

async fn publish_one(e: &Arc<Enforcer>, op: RuntimeOp, stop: bool) -> bool {
    if stop {
        super::journal::publish(e, op.id).await
    } else {
        resolve_create(e, op).await
    }
}

async fn resolve_create(e: &Arc<Enforcer>, op: RuntimeOp) -> bool {
    let (Some(agent), Some(generation)) = (op.agent_id, op.generation) else {
        return false;
    };
    let project = match op.project_id {
        Some(project) => Some(project),
        None => match tokio::time::timeout(READ_BUDGET, e.deps.agents.get(agent)).await {
            Ok(Ok(Some(row))) => Some(row.agent.project_id),
            _ => None,
        },
    };
    let Some(project) = project else {
        return false;
    };
    // The ORIGINAL project, deleted ones included: a retained attempted create may
    // outlive its project, and `resolve` would hide it and hold inventory forever.
    let resolved = tokio::time::timeout(
        READ_BUDGET,
        super::legacy::historical_project(
            &*e.deps.projects,
            &op.org_id,
            project,
            fort_store::types::Page::first(500),
        ),
    )
    .await;
    let Ok(Ok(Some(project))) = resolved else {
        return false;
    };
    let Ok(name) = SandboxName::new(&op.target) else {
        return false;
    };
    let identity = Identity {
        agent,
        generation,
        sandbox: SandboxRef {
            workspace: project.workspace,
            name,
            id: None,
        },
        origin: Origin::Creating(op.id),
        probe: None,
        common: None,
        project: Some(project.id),
        agent_row: true,
    };
    lock(&e.registry).register(identity);
    e.control.signal();
    true
}

pub(super) fn observe(e: &Arc<Enforcer>, key: String, identity: Identity, owner: Owner) {
    let actor = e.clone();
    e.deps.tasks.spawn(async move {
        let answer = tokio::select! {
            () = actor.control.cancel.cancelled() => return,
            result = tokio::time::timeout(READ_BUDGET, crate::beat::within(actor.deps.runtime.get_agent(&identity.sandbox))) => result,
        };
        let absent = matches!(answer, Ok(Ok(None)));
        let mut follow: Option<AgentId> = None;
        let mut retire = None;
        {
            let mut registry = lock(&actor.registry);
            let Some(target) = registry.targets.get_mut(&key) else { return; };
            // Only this exact immutable identity/episode/read owner can complete.
            if !target.complete_read(&owner, answer.unwrap_or(Err(RuntimeError::Timeout))) { return; }
            if target.covered { follow = Some(target.identity.agent); }
            if absent { retire = target.candidate(&key); }
        }
        if let Some(agent) = follow { actor.follow_up(agent); }
        actor.control.signal();
        // The proof is published first: a held map lookup never stalls a Stop.
        if let Some(candidate) = retire {
            tokio::select! {
                () = actor.control.cancel.cancelled() => {},
                () = retire_ended(&actor, &candidate) => {},
            }
        }
    });
}

/// After an exact absent read, a bounded map lookup outside every lock; then the
/// exact unchanged target retires only while no cause, debt, legacy or job holds it.
async fn retire_ended(e: &Enforcer, c: &Candidate) {
    let looked = tokio::time::timeout(READ_BUDGET, e.deps.sandboxes.by_sandbox_id(&c.id)).await;
    let Ok(Ok(row)) = looked else {
        return;
    };
    if !c.ended(row.as_ref()) {
        return;
    }
    let mut registry = lock(&e.registry);
    if e.cause(c.agent).is_some() {
        return;
    }
    // One synchronous section, registry -> jobs -> recovering -> legacy -> debt:
    // no obligation can be published between any scope check and the removal.
    let jobs = lock(&e.jobs);
    let recovering = lock(&e.recovering);
    let legacy = lock(&e.legacy);
    let debt = lock(&e.debt);
    if unheld(&c.sandbox, &jobs, &recovering, &legacy, &debt) {
        registry.retire(c);
    }
}

/// No legacy op (name, and workspace when known) or debt (exact workspace and
/// name) holds this physical target, and every job or recovery is in one of the
/// two maps: an op of unknown scope retains every target.
fn unheld(
    sandbox: &SandboxRef,
    jobs: &HashSet<OpId>,
    recovering: &HashSet<OpId>,
    legacy: &HashMap<OpId, (String, Option<WorkspaceRef>)>,
    debt: &HashMap<OpId, StopContextV1>,
) -> bool {
    let legacy_held = legacy.values().any(|(name, workspace)| {
        name == sandbox.name.as_str() && workspace.as_ref().is_none_or(|w| w == &sandbox.workspace)
    });
    let debt_held = debt.values().any(|context| {
        context.target.sandbox.workspace == sandbox.workspace
            && context.target.sandbox.name == sandbox.name
    });
    !legacy_held
        && !debt_held
        && jobs
            .iter()
            .chain(recovering)
            .all(|op| debt.contains_key(op) || legacy.contains_key(op))
}
