//! Restriction fixtures and intent assertions. Rowless fixtures attach no workers.
use super::exec::{ExecWorld, FIVE_S};
use fort_core::runtime::{AgentDeployment, ApplyId, OpId, Runtime, SandboxRef, WorkspaceRef};
use fort_core::{ActorRef, AgentRef, BundleHash, Generation};

pub fn deployment(agent: &AgentRef) -> AgentDeployment {
    AgentDeployment {
        agent: agent.clone(),
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        intent: super::intent(agent.project_name.as_str(), agent.name.as_str()),
        hashes: super::hashes(1, 1),
        applied_by: ActorRef::system(),
        apply_id: ApplyId::from_ulid(ulid::Ulid::from_parts(9, 1)),
    }
}

pub async fn rowless() -> (ExecWorld, SandboxRef) {
    rowless_with_lifetime(None).await
}

pub async fn rowless_with_lifetime(
    cancel: Option<tokio_util::sync::CancellationToken>,
) -> (ExecWorld, SandboxRef) {
    let mut x = ExecWorld::flaky();
    if let Some(cancel) = cancel {
        x.w.deps.control = fort_reconciler::control::RestrictionControl::new(cancel);
        x.w.deps.runtime = x.w.deps.control.wrap_runtime(x.runtime.clone());
        x.w.deps.status =
            fort_reconciler::RuntimeStatus::new(x.w.deps.clock.clone(), x.w.deps.control.clone());
    }
    let a = x.agent().await;
    let sandbox = x
        .runtime
        .create_agent(
            &deployment(&a),
            &WorkspaceRef::new("proj").unwrap(),
            OpId::from_random([41; 16]),
        )
        .await
        .unwrap()
        .sandbox;
    x.runtime.inner.tick();
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    (x, sandbox)
}

pub async fn assert_prefetch_intent(
    x: &ExecWorld,
    agent: fort_core::AgentId,
    mapped: &fort_store::types::SandboxRecord,
) {
    let intent = x
        .bodies(fort_core::ledger::StreamRef::Agent(agent))
        .into_iter()
        .find_map(|body| match body {
            fort_core::ledger::payload::EntryBody::AgentStopRequested(intent) => Some(intent),
            _ => None,
        })
        .unwrap();
    assert_eq!(intent.generation, mapped.generation);
    assert_eq!(intent.bundle_hash, mapped.bundle_hash);
    assert_eq!(
        intent.intent_hash,
        fort_core::ledger::Hash32::from_bytes(mapped.hashes.intent_hash)
    );
    assert_eq!(intent.sandbox_id, mapped.sandbox_id);
    super::exec::within(FIVE_S, "bound Stop reached the raw runtime", async || {
        super::faults::ids(x, fort_testkit::RuntimeMethod::Stop) == [intent.op_id]
    })
    .await;
    let journal =
        x.w.deps
            .ops
            .stop_journal(intent.op_id)
            .await
            .unwrap()
            .unwrap();
    let context = journal.context.unwrap();
    assert_eq!(context.target.sandbox, super::faults::sref(mapped));
    assert_eq!(context.target.agent, agent);
    assert_eq!(context.target.generation, intent.generation);
    let evidence = context.evidence.unwrap();
    assert_eq!(evidence.bundle_hash, intent.bundle_hash);
    assert_eq!(evidence.intent_hash, intent.intent_hash);
}
