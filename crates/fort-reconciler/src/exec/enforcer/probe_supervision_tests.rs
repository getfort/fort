//! The enforcer supervises a probe run from its registration to its removal (M08e2c, STP-006).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::StopScope;
use fort_core::gate::AgentIds;
use fort_core::policy_ir::AgentKey;
use fort_core::runtime::{
    AgentDeployment, ApplyId, OpId, SandboxName, SandboxObservation, SandboxPhase, SandboxRef,
    WorkspaceRef,
};
use fort_core::toolhost::ToolServerId;
use fort_core::{ActorRef, AgentRef, BundleHash, Generation, SandboxId};
use fort_store::StoreError;
use fort_store::repos::ProbeRepo;
use fort_store::types::{OpKind, ProbeIds, ProbeRows, StoredBundle, TimestampMs};
use fort_testkit::RuntimeMethod as M;

use crate::control::lock;
use crate::exec::ops::{OpSpec, issue_as, sandbox_name};
use crate::support::exec::{ExecWorld, FIVE_S, within};

/// One probe agent, its run and the sandbox the runtime holds for it.
struct Probe {
    x: ExecWorld,
    agent: AgentRef,
    run: ProbeIds,
    dep: AgentDeployment,
    ws: WorkspaceRef,
    name: SandboxName,
    op: OpId,
    key: String,
}

async fn probe() -> Probe {
    let x = ExecWorld::new();
    // A real agent row (an op needs one); its sandbox lives in the probe workspace.
    let agent = x.agent().await;
    let mut agents = AgentIds::default();
    agents.insert(
        AgentKey {
            project: agent.project_name.clone(),
            agent: agent.name.clone(),
        },
        agent.clone(),
    );
    let run = ProbeIds {
        probe_id: ApplyId::from_ulid(ulid::Ulid::from_parts(31, 1)),
        project: agent.project_id,
        tool_server: ToolServerId::from_ulid(ulid::Ulid::from_parts(31, 2)),
        agents,
    };
    let dep = AgentDeployment {
        agent: agent.clone(),
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        intent: crate::support::intent(agent.project_name.as_str(), agent.name.as_str()),
        hashes: crate::support::hashes(1, 1),
        applied_by: ActorRef::system(),
        apply_id: run.probe_id,
    };
    let ws = WorkspaceRef::new("fort-probe").unwrap();
    let name = sandbox_name(agent.id, Generation::FIRST).unwrap();
    let key = format!("{}/{}", ws.as_str(), name.as_str());
    let p = Probe {
        x,
        agent,
        run,
        dep,
        ws,
        name,
        op: OpId::from_random([31; 16]),
        key,
    };
    p.x.w.deps.control.bootstrap(&p.x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, p.x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    p
}

impl Probe {
    /// The probe sandbox as the real adapter makes it: `fort.io/probe` carries the run.
    fn observation(&self, phase: SandboxPhase) -> SandboxObservation {
        let mut o = crate::support::runtime(phase);
        o.sandbox = SandboxRef {
            workspace: self.ws.clone(),
            name: self.name.clone(),
            id: Some(SandboxId::new("sbx-probe-1").unwrap()),
        };
        o.labels.extend([
            ("fort.io/managed-by".to_owned(), "fortd".to_owned()),
            ("fort.io/agent".to_owned(), self.agent.id.to_string()),
            ("fort.io/generation".to_owned(), "1".to_owned()),
            ("fort.io/probe".to_owned(), self.run.probe_id.to_string()),
        ]);
        o.annotations
            .insert("fort.io/op-id".to_owned(), self.op.to_string());
        o
    }

    fn sandbox(&self) -> SandboxRef {
        SandboxRef {
            workspace: self.ws.clone(),
            name: self.name.clone(),
            id: None,
        }
    }

    fn enforcer(&self) -> Arc<super::Enforcer> {
        self.x.w.deps.control.enforcer().unwrap()
    }

    /// What `deploy_probe` does around the create call: register the run, the attempted
    /// create, then what the call returned.
    async fn deploy(&self, register_run: bool) {
        let e = self.enforcer();
        let spec = OpSpec {
            kind: OpKind::CreateSandbox,
            agent: Some(self.agent.id),
            project: Some(self.agent.project_id),
            generation: Some(Generation::FIRST),
            target: self.name.as_str().to_owned(),
            digest: [0; 32],
        };
        issue_as(&self.x.w.deps, &spec, self.op).await.unwrap();
        if register_run {
            e.register_probe(self.agent.id, &self.run);
        }
        e.register_create(&self.dep, &self.ws, self.op, self.name.clone());
        // The create call returns: the sandbox is in the runtime from here on.
        self.x
            .runtime
            .inner
            .oob_add(self.observation(SandboxPhase::Ready));
        e.register_created(
            &self.dep,
            &self.ws,
            self.op,
            &self.observation(SandboxPhase::Ready),
        );
    }

    fn has_target(&self) -> bool {
        lock(&self.enforcer().registry)
            .targets
            .contains_key(&self.key)
    }

    /// The run the sandbox's target carries.
    fn target_run(&self) -> Option<String> {
        let e = self.enforcer();
        let registry = lock(&e.registry);
        registry
            .targets
            .get(&self.key)
            .and_then(|t| t.identity.probe.clone())
    }

    fn reads(&self) -> usize {
        self.x
            .runtime
            .entered(M::GetAgent)
            .iter()
            .filter(|k| **k == self.key)
            .count()
    }
}

#[tokio::test]
async fn probe_enforcer_registered_run_supervised() {
    let p = probe().await;
    p.deploy(true).await;
    assert_eq!(
        p.target_run(),
        Some(p.run.probe_id.to_string()),
        "the target carries its run from the create call on"
    );
    within(FIVE_S, "the probe sandbox is read", async || p.reads() > 0).await;
    // Without the registration the create call's target has no run (a listing would add it
    // a second later): supervision would start late.
    let q = probe().await;
    q.deploy(false).await;
    assert!(q.has_target());
    assert_eq!(q.target_run(), None);
}

#[tokio::test]
async fn probe_enforcer_registered_run_stopped() {
    // contract: STP-006
    let p = probe().await;
    // No listing finds the sandbox: only the registration made at the create call supervises it.
    p.x.runtime.block(M::Adopt, None);
    p.deploy(true).await;
    p.x.stop(StopScope::Agent(p.agent.id), 1);
    within(FIVE_S, "the probe sandbox is stopped", async || {
        p.x.runtime.entered(M::Stop).contains(&p.key)
    })
    .await;
}

/// Leftover runs, as `ProbeRepo::leftovers` lists them at start-up.
struct Seeded(Vec<ProbeIds>);

#[async_trait]
impl ProbeRepo for Seeded {
    async fn put_bundle(&self, _: &StoredBundle) -> Result<(), StoreError> {
        Ok(())
    }
    async fn create_rows(&self, _: &ProbeRows, _: TimestampMs) -> Result<ProbeIds, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn remove_rows(&self, _: &ProbeIds, _: TimestampMs) -> Result<(), StoreError> {
        Ok(())
    }
    async fn leftovers(&self) -> Result<Vec<ProbeIds>, StoreError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn probe_enforcer_startup_cleanup_supervised() {
    // contract: STP-006
    let mut x = ExecWorld::new();
    let seed = probe().await;
    // A new world whose store lists the run as a leftover, with its sandbox up before
    // anything is spawned.
    x.w.deps.probes = Arc::new(Seeded(vec![seed.run.clone()]));
    let p = Probe { x, ..seed };
    p.x.runtime
        .inner
        .oob_add(p.observation(SandboxPhase::Ready));
    p.x.w.deps.control.bootstrap(&p.x.w.deps).unwrap();
    tokio::time::timeout(FIVE_S, p.x.w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    let e = p.enforcer();
    assert_eq!(
        lock(&e.registry).probes.get(&p.agent.id),
        Some(&p.run.probe_id.to_string()),
        "bootstrap registers every leftover run"
    );
    // The cleanup then registers it again; that changes nothing.
    let episode = lock(&e.registry).targets.get(&p.key).map(|t| t.episode);
    e.register_probe(p.agent.id, &p.run);
    assert_eq!(
        lock(&e.registry).targets.get(&p.key).map(|t| t.episode),
        episode
    );
}

#[tokio::test]
async fn probe_enforcer_target_rebuild() {
    let p = probe().await;
    p.enforcer().register_probe(p.agent.id, &p.run);
    // A target rebuilt from the sandbox map (a reconnect, a restart) is a probe target too.
    let rec = crate::support::record(
        fort_store::types::AgentStatus::Creating,
        1,
        crate::support::hashes(1, 1),
    );
    let mut row = crate::support::sandbox_row(&rec, crate::support::hashes(1, 1));
    row.agent_id = p.agent.id;
    row.workspace = p.ws.clone();
    row.name = p.name.clone();
    row.sandbox_id = SandboxId::new("sbx-probe-1").unwrap();
    p.enforcer().register_link(&row);
    assert_eq!(p.target_run(), Some(p.run.probe_id.to_string()));
    assert!(
        lock(&p.enforcer().registry)
            .targets
            .get(&p.key)
            .is_some_and(|t| !t.verified()),
        "a rebuilt probe target is proved by its labelled sandbox, not by the map"
    );
}

#[tokio::test]
async fn probe_enforcer_removed_run_unregistered() {
    let p = probe().await;
    p.deploy(true).await;
    within(FIVE_S, "the probe sandbox is read", async || p.reads() > 0).await;
    // An evaluation is in flight when the run is removed.
    p.x.runtime.block(M::GetAgent, None);
    within(FIVE_S, "a read is in flight", async || {
        p.x.runtime.waiting(M::GetAgent) > 0
    })
    .await;
    // Every sandbox of the run is gone, then the run is forgotten.
    p.x.runtime.inner.oob_delete(&p.sandbox()).unwrap();
    let e = p.enforcer();
    e.unregister_probe(&p.run);
    p.x.runtime.release(M::GetAgent, None);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!p.has_target(), "the run's target is gone");
    assert!(lock(&e.registry).probes.is_empty());
    assert_eq!(e.target_agent(&p.sandbox()), None);
    // The finished in-flight read, a late registration of the run and a late create cannot
    // bring it back, and nothing polls the runtime for it again.
    e.register_probe(p.agent.id, &p.run);
    e.register_create(&p.dep, &p.ws, p.op, p.name.clone());
    let before = p.reads();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(!p.has_target());
    assert!(lock(&e.registry).probes.is_empty());
    assert_eq!(p.reads(), before);
}

#[tokio::test]
async fn probe_enforcer_removed_run_present_sandbox_stays_supervised() {
    // A run forgotten too early does not free a sandbox that is still there: its listing
    // registers it as a target again, so a stop or a hold still reaches it.
    let p = probe().await;
    p.deploy(true).await;
    let e = p.enforcer();
    e.unregister_probe(&p.run);
    within(FIVE_S, "the listing registers it again", async || {
        p.has_target()
    })
    .await;
}

#[tokio::test]
async fn probe_enforcer_late_sandbox_of_removed_run_is_stopped() {
    // contract: STP-006
    // A stalled create completes after its run was removed: the sandbox that appears is
    // supervised, so a stop in force still reaches it.
    let p = probe().await;
    p.deploy(true).await;
    p.x.runtime.inner.oob_delete(&p.sandbox()).unwrap();
    p.enforcer().unregister_probe(&p.run);
    within(FIVE_S, "the run's target is gone", async || !p.has_target()).await;
    p.x.runtime
        .inner
        .oob_add(p.observation(SandboxPhase::Ready));
    p.x.stop(StopScope::Agent(p.agent.id), 2);
    within(FIVE_S, "the late sandbox is stopped", async || {
        p.x.runtime.entered(M::Stop).contains(&p.key)
    })
    .await;
}

// contract: STP-006
#[tokio::test]
async fn stp_006_probe_registered_before_create_call() {
    // The real `probe_run::create` (not a copy of what it does): while the runtime's create
    // call is held, the enforcer already holds the run for the agent. Deleting the
    // `register_probe` call, or moving it after `send_create`, leaves the entry missing here.
    let p = probe().await;
    let (deps, e, bound) = (&p.x.w.deps, p.enforcer(), crate::exec::Bound::default());
    let x = crate::probe::probe_exec(deps, &bound, &e);
    let step = crate::exec::ProbeStep::Create(Generation::FIRST);
    let agent = crate::exec::ProbeAgent::load(deps, p.agent.id, &step, None, None)
        .await
        .unwrap()
        .unwrap();
    p.x.runtime.block(M::CreateAgent, None);
    let held = async {
        p.x.held(M::CreateAgent, 1).await;
        let registered = lock(&e.registry).probes.get(&p.agent.id).cloned();
        p.x.runtime.release(M::CreateAgent, None);
        registered
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let create = crate::exec::create_probe(&x, &agent, &p.dep, &e, &p.run, deadline);
    let (_created, registered) = tokio::join!(create, held);
    assert_eq!(
        registered,
        Some(p.run.probe_id.to_string()),
        "the run is registered while the create call is held"
    );
}
