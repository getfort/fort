//! `ApplyBundle`'s staged rows through `router()`: start-up recovery (API-006 V8) and replay
//! by `request_id` (API-007 V9), including rows left staged by a busy store; and the start-up
//! re-hash (R90) read by M08d's planner, with the planner-view helpers `apply_gate_tests` shares.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_config::openshell::Landlock;
use fort_core::runtime::{
    OpId, PolicyLoadStatus, PolicyObservation, PolicyRevision, SandboxName, SandboxObservation,
    SandboxPhase, SandboxRef, WorkspaceRef,
};
use fort_core::{AgentId, SandboxId, TimestampMs};
use fort_proto::v1::{ApplyBundleRequest, ApplyBundleResponse, ErrorCode};
use fort_reconciler::ReconcilerConfig;
use fort_reconciler::model::{DesiredAgent, Governance, ObservedAgent, Readiness};
use fort_reconciler::plan::{Action, AgentPlan, PlanConfig, converged, plan};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, BundleRepo, SandboxMapRepo};
use fort_store::types::{
    AgentStatus, ApplyState, BeginGeneration, LinkSandbox, RecordPolicy, SandboxRecord,
};
use fort_testkit::repos::FakeStore;
use tonic::{Code, Status};

use super::apply::{recover_staged, rehash_desired};
use super::apply_tests::{
    APPLY, active_hash, admin, apply, bundle, eventually, grant_all, hold, key, left_staged, parts,
    release, req, row, services, spawn_call, when_loading,
};
use super::project_tests::{NOW, agent_id};
use super::test_world::{Method, World, with_agent, world_config, world_with};

#[path = "apply_noop_tests.rs"]
mod noop;

async fn call(w: &World, r: &ApplyBundleRequest) -> Result<ApplyBundleResponse, Status> {
    w.unary(APPLY, r).await
}

/// A world over the same store, as after a restart.
fn restarted(w: &World) -> World {
    let w = world_with(w.store.clone());
    grant_all(&w, 1);
    w
}

// contract: API-006
#[tokio::test]
async fn api_006_recovery_commits_staged() {
    let w = admin();
    let id = key();
    left_staged(&w, &bundle(&["a1"]), &id).await;
    let after = restarted(&w);
    let handle = after.deps.services_handle().unwrap();
    assert_eq!(recover_staged(&handle).await.unwrap(), 1);
    let rec = row(&after, &id).await.unwrap();
    assert_eq!(rec.state, ApplyState::Committed);
    assert_eq!(active_hash(&after).await, rec.bundle_hash.prefixed());
    // `bundle_applied` and a1's `agent_desired`, written by the commit.
    assert_eq!(super::apply_tests::outbox(&after).await, 2);
    assert_eq!(recover_staged(&handle).await.unwrap(), 0);
}

// contract: API-006
#[tokio::test]
async fn api_006_recovery_aborts_conflict() {
    let w = admin();
    let id = key();
    left_staged(&w, &bundle(&["a1"]), &id).await;
    // Another apply commits while the row is staged.
    let c = apply(&w, &bundle(&["c1"]), "").await.unwrap();
    let after = restarted(&w);
    // The stale row is aborted before its rows are rebuilt or committed (gate 3 round 2): a
    // commit, or a rebuild that fails, would make recovery error out and leave it staged.
    after.faults.fail(Method::CommitApply, 0, StoreError::Io);
    let handle = after.deps.services_handle().unwrap();
    assert_eq!(recover_staged(&handle).await.unwrap(), 1);
    let rec = row(&after, &id).await.unwrap();
    assert_eq!(
        (rec.state, rec.abort_reason.as_str()),
        (ApplyState::Aborted, "conflict")
    );
    assert_eq!(active_hash(&after).await, c.bundle_hash);
}

// contract: API-007
#[tokio::test]
async fn api_007_apply_replay() {
    let w = admin();
    let id = key();
    let r = req(&bundle(&["a1"]), "", &id);
    let first = call(&w, &r).await.unwrap();
    assert_eq!(call(&w, &r).await.unwrap(), first);
    assert_eq!(row(&w, &id).await.unwrap().id.to_string(), first.apply_id);
    assert_eq!(w.gate.loads.lock().unwrap().len(), 1, "one apply, one load");
    // A row left staged while the store is still busy.
    let staged = key();
    let b = bundle(&["a1", "a2"]);
    left_staged(&w, &b, &staged).await;
    w.faults.fail(Method::CommitApply, 0, StoreError::Busy);
    let st = call(&w, &req(&b, &first.bundle_hash, &staged))
        .await
        .unwrap_err();
    assert_eq!(
        parts(&st),
        (
            Code::Unavailable,
            ErrorCode::StoreBusy,
            "apply_in_progress".to_owned()
        )
    );
    assert_eq!(row(&w, &staged).await.unwrap().state, ApplyState::Staged);
    // An aborted row.
    let aborted = key();
    w.faults.fail(Method::CommitApply, 0, StoreError::Io);
    let c = bundle(&["a3"]);
    call(&w, &req(&c, &first.bundle_hash, &aborted))
        .await
        .unwrap_err();
    let st = call(&w, &req(&c, &first.bundle_hash, &aborted))
        .await
        .unwrap_err();
    assert_eq!(
        parts(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::Internal,
            "apply_aborted".to_owned()
        )
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_replay_after_later_apply() {
    let w = admin();
    let id = key();
    let r = req(&bundle(&["a1"]), "", &id);
    let first = call(&w, &r).await.unwrap();
    apply(&w, &bundle(&["a2"]), "").await.unwrap();
    assert_eq!(call(&w, &r).await.unwrap(), first);
}

// contract: API-007
#[tokio::test]
async fn api_007_concurrent_same_request_id() {
    let w = admin();
    let held = hold(&w);
    let r = req(&bundle(&["a1"]), "", &key());
    let first = when_loading(&w, || spawn_call(&w.deps, 1, r.clone())).await;
    let second = spawn_call(&w.deps, 1, r);
    tokio::time::sleep(Duration::from_millis(100)).await;
    release(&w, &held);
    let first = first.await.unwrap().unwrap();
    assert_eq!(second.await.unwrap().unwrap(), first);
    assert_eq!(w.gate.loads.lock().unwrap().len(), 1);
    assert!(w.store.staged_applies().await.unwrap().is_empty());
}

// contract: API-007
#[tokio::test]
async fn api_007_reused_id_other_bundle() {
    let w = admin();
    let id = key();
    call(&w, &req(&bundle(&["a1"]), "", &id)).await.unwrap();
    let hash = active_hash(&w).await;
    let st = call(&w, &req(&bundle(&["a2"]), &hash, &id))
        .await
        .unwrap_err();
    assert_eq!(
        parts(&st),
        (
            Code::AlreadyExists,
            ErrorCode::IdempotencyMismatch,
            String::new()
        )
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_staged_replay_finishes() {
    let w = admin();
    let id = key();
    left_staged(&w, &bundle(&["a1"]), &id).await;
    let got = call(&w, &req(&bundle(&["a1"]), "", &id)).await.unwrap();
    let rec = row(&w, &id).await.unwrap();
    assert_eq!(rec.state, ApplyState::Committed);
    assert_eq!(got.apply_id, rec.id.to_string());
    assert_eq!(active_hash(&w).await, got.bundle_hash);
    assert_eq!(w.gate.loads.lock().unwrap().len(), 1);
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_staged_replay_survives_request_timeout() {
    let w = admin();
    let id = key();
    left_staged(&w, &bundle(&["a1"]), &id).await;
    let held = hold(&w);
    let r = req(&bundle(&["a1"]), "", &id);
    let replay = when_loading(&w, || spawn_call(&w.deps, 1, r)).await;
    replay.abort();
    assert!(replay.await.unwrap_err().is_cancelled());
    release(&w, &held);
    let s = services(&w);
    eventually(|| s.policy_loaded() && w.gate.loads.lock().unwrap().len() == 1).await;
    assert_eq!(row(&w, &id).await.unwrap().state, ApplyState::Committed);
}

// contract: API-007
#[tokio::test]
async fn api_007_bad_request_id_invalid() {
    let w = admin();
    let st = call(&w, &req(&bundle(&["a1"]), "", "not-a-uuid"))
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::InvalidArgument);
    let d = super::apply_tests::parts(&st);
    assert_eq!(d.1, ErrorCode::InvalidRequest);
    // Empty: no idempotency, so a retry is a no-change apply, not a replay.
    let r = req(&bundle(&["a1"]), "", "");
    assert!(!call(&w, &r).await.unwrap().noop);
    let st = call(&w, &r).await.unwrap_err();
    assert_eq!(
        parts(&st).1,
        ErrorCode::BundleConflict,
        "the CAS check applies"
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_replay_identical_after_inputs_change() {
    let w = admin();
    let extra = "egress:\n  - name: api\n    host: api.example.com\n    ports: [443]\n    \
                 access: read-only\n";
    let files = with_agent(
        super::policy_tests::with_ops(super::test_world::projects(&["sre"]), "sre"),
        "sre",
        "a1",
        extra,
    );
    let inside: IpAddr = "10.20.1.5".parse().unwrap();
    w.dns
        .0
        .lock()
        .unwrap()
        .insert("api.example.com".to_owned(), vec![inside]);
    let r = req(&files, "", &key());
    let first = call(&w, &r).await.unwrap();
    assert!(first.diagnostics.iter().any(|d| d.code == "POL-W0603"));
    // The resolver answers differently after a restart: the replay is still the original.
    let after = restarted(&w);
    assert!(after.dns.0.lock().unwrap().is_empty());
    assert_eq!(call(&after, &r).await.unwrap(), first);
    let count = BundleRepo::staged_applies(&*after.store)
        .await
        .unwrap()
        .len();
    assert_eq!(count, 0);
}

/// Links a live sandbox for agent `id` made from its current desired row (bundle and intent
/// hashes), with a loaded policy recorded on it, as M08e's executor would leave it.
pub(super) async fn link_desired(w: &World, id: AgentId) -> SandboxRecord {
    let store = &*w.store;
    let rec = AgentRepo::get(store, id).await.unwrap().unwrap();
    let name = SandboxName::new(rec.agent.name.as_str()).unwrap();
    let begin = BeginGeneration {
        id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        op: OpId::from_random(ulid::Ulid::generate().to_bytes()),
        target: name.clone(),
        payload_digest: [0; 32],
        now: NOW,
    };
    let (rec, op) = store.begin_generation(begin).await.unwrap();
    let sandbox_id = SandboxId::new(format!("sbx{}", rec.agent.name.as_str())).unwrap();
    let link = LinkSandbox {
        sandbox_id: sandbox_id.clone(),
        agent_id: id,
        generation: rec.generation.unwrap(),
        name,
        workspace: WorkspaceRef::new(rec.agent.project_name.as_str()).unwrap(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op: op.id,
        adopted: false,
        agent_status: AgentStatus::Running,
        now: NOW,
    };
    store.link(link).await.unwrap();
    let loaded = RecordPolicy {
        sandbox_id,
        policy_version: 1,
        policy_hash: "loaded-policy".to_owned(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op: op.id,
        now: NOW,
    };
    store.record_policy(loaded).await.unwrap();
    SandboxMapRepo::live_for_agent(store, id)
        .await
        .unwrap()
        .unwrap()
}

/// Agent `id`'s row as the planner's desired state (no stop, no tool ids resolved).
pub(super) async fn desired_view(store: &FakeStore, id: AgentId) -> DesiredAgent {
    let record = AgentRepo::get(store, id).await.unwrap().unwrap();
    let d = DesiredAgent::new(record, None, |_| None);
    assert!(d.intent.is_some(), "the stored spec decodes");
    d
}

/// What a healthy governed runtime shows for `sbx`: Ready, running `d`'s image and providers,
/// its recorded policy loaded, every read known.
pub(super) fn observed_view(d: &DesiredAgent, sbx: SandboxRecord) -> ObservedAgent {
    let intent = d.intent.as_ref().unwrap();
    let runtime = SandboxObservation {
        sandbox: SandboxRef {
            workspace: sbx.workspace.clone(),
            name: sbx.name.clone(),
            id: Some(sbx.sandbox_id.clone()),
        },
        phase: SandboxPhase::Ready,
        labels: BTreeMap::new(),
        annotations: BTreeMap::new(),
        image: intent.image.to_string(),
        providers: intent
            .providers
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        current_policy_version: 1,
        restart_count: 0,
        exit_code: None,
        conditions: vec![],
        resource_version: 1,
    };
    let latest = PolicyRevision {
        version: 1,
        policy_hash: sbx.policy_hash.clone(),
        status: PolicyLoadStatus::Loaded,
    };
    ObservedAgent {
        sandbox: Some(sbx),
        runtime: Some(runtime),
        policy: Some(PolicyObservation {
            latest,
            active_version: 1,
            source_global: false,
            provenance: BTreeMap::new(),
        }),
        tools_ready: true,
        providers_present: true,
        project_ready: true,
        governance: Governance::Governed,
        readiness: Readiness::Known,
        journal: Readiness::Known,
        ..ObservedAgent::default()
    }
}

/// M08d's planner over one agent, with the default `[reconciler]` knobs.
pub(super) fn plan_now(d: &DesiredAgent, o: &ObservedAgent) -> AgentPlan {
    let cfg = PlanConfig::from_config(&ReconcilerConfig::default(), 0.5);
    plan(
        d,
        o,
        TimestampMs::from_millis(NOW.as_millis() + 1_000),
        &cfg,
    )
}

fn landlock_config(l: Landlock) -> DaemonConfig {
    let mut c = DaemonConfig::default();
    c.openshell.landlock_compatibility = l;
    c
}

// RESOLUTIONS R90
#[tokio::test]
async fn landlock_change_recreates() {
    let w = world_config(
        Arc::new(FakeStore::new()),
        landlock_config(Landlock::BestEffort),
    );
    grant_all(&w, 1);
    apply(&w, &bundle(&["a1", "a2"]), "").await.unwrap();
    let id = agent_id(&w.store, "sre", "a1").await;
    let sbx = link_desired(&w, id).await;
    let o = observed_view(&desired_view(&w.store, id).await, sbx);
    // Before the change the agent is converged: nothing to do.
    let d = desired_view(&w.store, id).await;
    assert!(converged(&d, &o));
    assert_eq!(plan_now(&d, &o), AgentPlan::default());
    let before = AgentRepo::desired_all(&*w.store).await.unwrap();
    assert_eq!(before.len(), 2);
    // fortd restarts with `landlock_compatibility = hard_requirement`.
    let active = w.gate.active.lock().unwrap().clone().unwrap().1;
    let hard = landlock_config(Landlock::HardRequirement);
    assert_eq!(rehash_desired(&*w.store, &active, &hard).await.unwrap(), 2);
    let after = AgentRepo::desired_all(&*w.store).await.unwrap();
    for b in &before {
        let a = after.iter().find(|a| a.agent.id == b.agent.id).unwrap();
        assert_ne!(
            a.hashes.static_hash, b.hashes.static_hash,
            "{}",
            b.agent.name
        );
    }
    assert_eq!(rehash_desired(&*w.store, &active, &hard).await.unwrap(), 0);
    // The live sandbox still carries the old static hash: the planner recreates it.
    let d = desired_view(&w.store, id).await;
    let p = plan_now(&d, &o);
    let ledger = Action::Ledger {
        kind: "redeploy_requested",
        detail: BTreeMap::new(),
    };
    assert_eq!(p.actions, [ledger, Action::Stop, Action::Delete]);
    let next = p.next.unwrap();
    assert_eq!(
        (next.status, next.reason),
        (AgentStatus::Deleting, "redeploy")
    );
}
