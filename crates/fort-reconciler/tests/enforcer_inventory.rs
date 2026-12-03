//! Each inventory source and each uncertain create publishes independently.
#[path = "enforcer_inventory/bootstrap_journal.rs"]
mod bootstrap_journal;
mod support;
use fort_core::approval::StopScope;
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::{OpId, Runtime, WorkspaceRef};
use fort_store::repos::RuntimeOpRepo;
use fort_testkit::RuntimeMethod as M;
use std::sync::Arc;
use support::exec::{ExecWorld, FIVE_S, within};
use support::reads::Read;

#[tokio::test]
async fn rtm_003_seeded_leftover_probe_is_supervised_before_worker_attachment() {
    // contract: RTM-003
    use fort_core::gate::AgentIds;
    use fort_core::policy_ir::AgentKey;
    use fort_core::runtime::{ApplyId, SandboxPhase};
    use fort_core::toolhost::ToolServerId;
    use fort_store::types::ProbeIds;
    let mut x = ExecWorld::flaky();
    let agent = support::agent_ref(121, "fort-probe");
    let run = ApplyId::from_ulid(ulid::Ulid::from_parts(121, 1));
    let mut agents = AgentIds::default();
    agents.insert(
        AgentKey {
            project: agent.project_name.clone(),
            agent: agent.name.clone(),
        },
        agent.clone(),
    );
    let run = ProbeIds {
        probe_id: run,
        project: agent.project_id,
        tool_server: ToolServerId::from_ulid(ulid::Ulid::from_parts(121, 2)),
        agents,
    };
    x.w.deps.probes = Arc::new(support::probes::Probes::seeded(
        x.flaky.as_ref().unwrap().clone(),
        vec![run.clone()],
    ));
    let mut obs = support::runtime(SandboxPhase::Ready);
    obs.sandbox.workspace = WorkspaceRef::new("fort-probe").unwrap();
    obs.labels.extend([
        ("fort.io/managed-by".to_owned(), "fortd".to_owned()),
        ("fort.io/agent".to_owned(), agent.id.to_string()),
        ("fort.io/generation".to_owned(), "1".to_owned()),
        ("fort.io/probe".to_owned(), run.probe_id.to_string()),
    ]);
    let key = format!(
        "{}/{}",
        obs.sandbox.workspace.as_str(),
        obs.sandbox.name.as_str()
    );
    x.runtime.inner.oob_add(obs);
    x.stop(StopScope::Agent(agent.id), 121);
    // The same bootstrap the daemon uses is active before worker attachment.
    x.w.deps.control.bootstrap(&x.w.deps).unwrap();
    within(FIVE_S, "seeded probe independently stopped", async || {
        x.runtime.entered(M::Stop).contains(&key)
    })
    .await;
    assert!(x.faults().reads.count(Read::Probes) > 0);
    let _h = x.spawn();
    assert!(x.bodies(StreamRef::System).iter().any(|body| matches!(body,
        EntryBody::RuntimeWriteRequested(r) if r.target == "a1")));
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait())
        .await
        .unwrap();
}
