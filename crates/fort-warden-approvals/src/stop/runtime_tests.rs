//! STP-008 against `FakeRuntime`, the switch's half: nothing from before a stop matches after
//! its release, at whichever generation the agent restarts with, and the switch makes no
//! runtime call. The reconciler (M08e) picks that generation: in place when the sandbox still
//! exists (design/06 §3.5 row 21, R65), generation + 1 when it was deleted (row 22). These
//! tests only model that choice from the runtime's state; SPA-315 tests it in the reconciler.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fort_core::approval::{ApprovalState, GrantKey, GrantState, StopSwitch, StopTarget, StopVia};
use fort_core::mcp::GrantHash;
use fort_core::policy_ir::{
    AgentKey, AgentName, AgentResources, ProjectName, RestartPolicy, RuntimeIntent,
};
use fort_core::runtime::{
    AgentDeployment, ApplyId, IntentHashes, OpId, ProjectRuntimeSpec, Runtime, SandboxRef,
};
use fort_core::{ActorRef, AgentId, AgentRef, ApprovalId, BundleHash, Generation, GrantId};
use fort_testkit::{FakeRuntime, TestClock};
use ulid::Ulid;

use super::test_store::{Rig, approve, now, open, person, why};
use crate::book::OpenOutcome;
use crate::book::test_store::{agent, ask, project};

fn op(n: u8) -> OpId {
    OpId::from_random([n; 16])
}

fn deployment(a: AgentId) -> AgentDeployment {
    let (project_name, name) = (
        ProjectName::new("proj").unwrap(),
        AgentName::new("worker").unwrap(),
    );
    let image = format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32));
    AgentDeployment {
        agent: AgentRef {
            id: a,
            project_id: project(),
            project_name: project_name.clone(),
            name: name.clone(),
        },
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([7; 32]),
        intent: RuntimeIntent {
            agent: AgentKey {
                project: project_name,
                agent: name,
            },
            image: image.parse().unwrap(),
            argv: vec!["/app/run".to_owned()],
            env: BTreeMap::new(),
            resources: AgentResources {
                cpus_milli: 1000,
                memory_mb: 512,
            },
            restart: RestartPolicy::OnFailure,
            binaries: vec![],
            providers: BTreeSet::new(),
            egress: vec![],
            tool_endpoints: vec![],
        },
        hashes: IntentHashes {
            static_hash: [2; 32],
            network_hash: [3; 32],
            intent_hash: [4; 32],
        },
        applied_by: ActorRef::system(),
        apply_id: ApplyId::from_ulid(Ulid::from_parts(1, 3)),
    }
}

/// Agent `a`'s generation-1 sandbox, running on `rt`.
async fn deployed(rt: &FakeRuntime, a: AgentId) -> SandboxRef {
    let spec = ProjectRuntimeSpec {
        id: project(),
        name: ProjectName::new("proj").unwrap(),
    };
    let w = rt.ensure_project(&spec, op(1)).await.unwrap();
    rt.create_agent(&deployment(a), &w, op(2))
        .await
        .unwrap()
        .sandbox
}

/// Models the reconciler's choice for a released agent (rows 21–22), which this crate does
/// not make: its own generation when its sandbox still exists, the next one when it was
/// deleted. Not under test here (SPA-315).
async fn modelled_generation(rt: &FakeRuntime, sandbox: &SandboxRef) -> Generation {
    match rt.get_agent(sandbox).await.unwrap() {
        Some(_) => Generation::FIRST,
        None => Generation::new(2).unwrap(),
    }
}

/// Asserts nothing from before agent `a`'s stop matches after its release at `restart`: the
/// refused approval and revoked grant stay so, no grant key of calls 1–2 is indexed at the old
/// or the restarted generation, and the refused call asks again as a fresh approval.
async fn nothing_from_before(
    rig: &Rig,
    a: AgentId,
    restart: Generation,
    refused: ApprovalId,
    grant: GrantId,
) {
    let mem = rig.store.mem();
    assert_eq!(mem.approvals[&refused].state, ApprovalState::Refused);
    assert_eq!(mem.grants[&grant].state, GrantState::Revoked);
    rig.book.rebuild(now()).await.unwrap();
    let keys = [Generation::FIRST, restart]
        .into_iter()
        .flat_map(|generation| {
            [1u8, 2].map(|call| GrantKey {
                agent_id: a,
                generation,
                grant_hash: GrantHash::from_bytes([call; 32]),
            })
        });
    assert!(
        keys.into_iter()
            .all(|k| rig.book.lookup_grant(&k, now()).is_none())
    );
    let again = rig
        .book
        .open_or_reuse(ask(a, restart.get(), 1), now())
        .await;
    assert!(matches!(again.unwrap(), OpenOutcome::Opened(id) if id != refused));
}

/// Stops and releases agent 1 (deleting its sandbox while stopped unless `keep`), then checks
/// nothing from before the stop matches at the modelled restart generation.
async fn release_and_restart(keep: bool) {
    let rig = Rig::new().await;
    let rt = FakeRuntime::new(Arc::new(TestClock::new(now())));
    let a = agent(1);
    let sandbox = deployed(&rt, a).await;
    let (refused, approved) = (open(&rig, a, 1).await, open(&rig, a, 2).await);
    let grant = approve(&rig, approved, 1).await;
    let (reason, by) = (why("incident"), person());
    let out = rig
        .stops
        .stop(StopTarget::Agent(a), &by, StopVia::Cli, reason.as_ref());
    assert!(out.await.unwrap().persisted);
    // Rows 19–20: the reconciler stops the sandbox; someone may delete it while stopped.
    rt.stop(&sandbox, op(3)).await.unwrap();
    if !keep {
        rt.oob_delete(&sandbox).unwrap();
    }
    let writes = rt.calls().writes().len();
    let admin = ActorRef::break_glass(0);
    assert_eq!(
        rig.stops.release(StopTarget::Agent(a), &admin, None).await,
        Ok(1)
    );
    // The switch never touches the runtime: a kept sandbox is still there to restart.
    assert_eq!(rt.calls().writes().len(), writes);
    let restart = modelled_generation(&rt, &sandbox).await;
    nothing_from_before(&rig, a, restart, refused, grant.id).await;
}

// contract: STP-008
#[tokio::test]
async fn stp_008_nothing_matches_after_release_sandbox_kept() {
    release_and_restart(true).await;
}

// contract: STP-008
#[tokio::test]
async fn stp_008_nothing_matches_after_release_sandbox_gone() {
    release_and_restart(false).await;
}
