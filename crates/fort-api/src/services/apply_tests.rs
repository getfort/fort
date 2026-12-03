//! `ApplyBundle` through `router()`: the CAS check, commit failures, the engine load, the busy
//! store and first applies (API-006, V30), with the helpers the other apply test files share.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use fort_core::identity::{Permission, Scope};
use fort_core::policy_ir::PolicyIr;
use fort_core::runtime::OpId;
use fort_core::{EngineId, OrgId};
use fort_proto::v1::watch_agents_response::Event;
use fort_proto::v1::{
    AgentState, ApplyBundleRequest, ApplyBundleResponse, ErrorCode, WatchAgentsRequest,
};
use fort_store::StoreError;
use fort_store::repos::{BundleRepo, LedgerOutboxRepo};
use fort_store::types::{AgentStatus, ApplyRecord, ApplyState};
use fort_testkit::repos::FakeStore;
use fort_warden_policy::authz_ir::{AuthzIr, AuthzRequest, AuthzVerdict};
use fort_warden_policy::{
    EngineArtifacts, LoadedAuthz, LoadedPolicy, ModelCallContext, PolicyEngine, PolicyError,
    ReferenceEngine, ToolCallContext, Verdict,
};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::agent_feed::Feed;
use super::project_tests::{Watch, agent_id, set_status};
use super::state::Services;
use super::test_world::{
    Files, Method, World, messages, projects, source, with_agent, world, world_tweaked,
};
use crate::authz::layer_tests::grpc;
use crate::error::tests::detail_of;
use crate::{ApiDeps, router};

#[path = "apply_tools_tests.rs"]
mod tools;

pub(super) const APPLY: &str = "/fort.v1.PolicyService/ApplyBundle";

/// Caller `n` holds every permission at global scope.
pub(super) fn grant_all(w: &World, n: u8) {
    for p in Permission::ALL {
        w.authz.grant(n, p, Scope::Global);
    }
}

/// A world where caller 1 holds every permission.
pub(super) fn admin() -> World {
    let w = world();
    grant_all(&w, 1);
    w
}

/// A fresh idempotency key.
pub(super) fn key() -> String {
    OpId::from_random(ulid::Ulid::generate().to_bytes()).to_string()
}

/// Project `sre` with these agents.
pub(super) fn bundle(agents: &[&str]) -> Files {
    agents
        .iter()
        .fold(projects(&["sre"]), |f, a| with_agent(f, "sre", a, ""))
}

pub(super) fn req(files: &Files, expected: &str, id: &str) -> ApplyBundleRequest {
    ApplyBundleRequest {
        bundle: source(files),
        expected_active_bundle_hash: expected.to_owned(),
        dry_run: false,
        request_id: id.to_owned(),
        allow_removals: false,
        step_up_challenge_id: String::new(),
    }
}

pub(super) async fn active_hash(w: &World) -> String {
    BundleRepo::active(&*w.store, &OrgId::default())
        .await
        .unwrap()
        .map(|a| a.bundle_hash.prefixed())
        .unwrap_or_default()
}

/// Applies `files` over the active bundle as caller 1.
pub(super) async fn apply(
    w: &World,
    files: &Files,
    id: &str,
) -> Result<ApplyBundleResponse, Status> {
    let expected = active_hash(w).await;
    w.unary(APPLY, &req(files, &expected, id)).await
}

/// One call as caller `n` on its own task, so it can be held, raced or cancelled.
pub(super) fn spawn_call(
    deps: &ApiDeps,
    n: u8,
    r: ApplyBundleRequest,
) -> JoinHandle<Result<ApplyBundleResponse, Status>> {
    let deps = deps.clone();
    tokio::spawn(async move {
        let bearer = format!("Bearer {n}");
        // A widening apply gets a real proof first (API-013).
        let r = match deps.services_handle() {
            Some(h) => super::apply_proof_tests::with_proof(&h.0, n, r).await,
            None => r,
        };
        let resp = router(&deps)
            .oneshot(grpc(APPLY, &r, Some(&bearer)))
            .await
            .unwrap();
        Ok(messages(resp).await?.remove(0))
    })
}

pub(super) fn services(w: &World) -> Arc<Services> {
    w.deps.services_handle().unwrap().0
}

/// Holds every later gate load until [`release`].
pub(super) fn hold(w: &World) -> Arc<Notify> {
    let n = Arc::new(Notify::new());
    *w.gate.hold.lock().unwrap() = Some(n.clone());
    n
}

pub(super) fn release(w: &World, n: &Notify) {
    *w.gate.hold.lock().unwrap() = None;
    n.notify_waiters();
}

/// Runs `f`, then waits until a gate load has started.
pub(super) async fn when_loading<T>(w: &World, f: impl FnOnce() -> T) -> T {
    let started = w.gate.started.notified();
    tokio::pin!(started);
    started.as_mut().enable();
    let out = f();
    tokio::time::timeout(Duration::from_secs(10), started)
        .await
        .expect("a gate load started");
    out
}

/// Waits (up to 5 s) for `f` to hold.
pub(super) async fn eventually(f: impl Fn() -> bool) {
    for _ in 0..500 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the condition never held");
}

/// The gRPC code, `ErrorCode` and sub-reason of an error.
pub(super) fn parts(st: &Status) -> (Code, ErrorCode, String) {
    let d = detail_of(st);
    (st.code(), d.code(), d.reason)
}

pub(super) async fn row(w: &World, id: &str) -> Option<ApplyRecord> {
    let id: OpId = id.parse().unwrap();
    let org = OrgId::default();
    BundleRepo::find_apply_by_request(&*w.store, &org, &id)
        .await
        .unwrap()
}

/// The pending ledger rows of the apply and its effects: `with_proof`'s setup row (the stored
/// principal of a test caller, a `global_policy_cleared` draft) is not one of them.
pub(super) async fn outbox(w: &World) -> usize {
    LedgerOutboxRepo::pending(&*w.store, 100_000)
        .await
        .unwrap()
        .iter()
        .filter(|i| i.draft.kind().as_str() != "global_policy_cleared")
        .count()
}

/// Leaves a keyed apply of `files` staged: `commit_apply` is busy on all 3 retries.
pub(super) async fn left_staged(w: &World, files: &Files, id: &str) {
    w.faults
        .fail_next(Method::CommitApply, 4, &StoreError::Busy);
    let st = apply(w, files, id).await.unwrap_err();
    assert_eq!(parts(&st).1, ErrorCode::StoreBusy);
    assert_eq!(row(w, id).await.unwrap().state, ApplyState::Staged);
}

// contract: API-006
#[tokio::test]
async fn api_006_stale_expected_hash_conflicts() {
    let w = admin();
    let a = apply(&w, &bundle(&["a1"]), "").await.unwrap();
    for stale in [
        "",
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    ] {
        let st = w
            .unary::<ApplyBundleResponse>(APPLY, &req(&bundle(&["a2"]), stale, ""))
            .await
            .unwrap_err();
        assert_eq!(st.code(), Code::Aborted);
        let d = detail_of(&st);
        assert_eq!(d.code(), ErrorCode::BundleConflict);
        assert_eq!(d.active_bundle_hash, a.bundle_hash);
    }
    assert_eq!(active_hash(&w).await, a.bundle_hash);
    assert_eq!(w.gate.loads.lock().unwrap().len(), 1);
}

// contract: API-006
#[tokio::test]
async fn api_006_commit_failure_leaves_active_and_outbox() {
    let w = admin();
    let a = apply(&w, &bundle(&["a1"]), "").await.unwrap();
    let before = outbox(&w).await;
    w.faults.fail(Method::CommitApply, 0, StoreError::Io);
    let id = key();
    let st = apply(&w, &bundle(&["a1", "a2"]), &id).await.unwrap_err();
    assert_eq!(st.code(), Code::Internal);
    assert_eq!(active_hash(&w).await, a.bundle_hash);
    assert_eq!(outbox(&w).await, before, "no bundle_applied row");
    assert_eq!(row(&w, &id).await.unwrap().state, ApplyState::Aborted);
    assert_eq!(w.gate.loads.lock().unwrap().len(), 1, "B never loaded");
}

/// The reference engine, whose `fail_at`-th load (0-based) fails.
struct FlakyEngine {
    calls: AtomicUsize,
    fail_at: usize,
}

impl PolicyEngine for FlakyEngine {
    fn id(&self) -> EngineId {
        ReferenceEngine.id()
    }
    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == self.fail_at {
            return Err(PolicyError::Internal("test".to_owned()));
        }
        ReferenceEngine.load(ir)
    }
    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict {
        ReferenceEngine.decide_tool_call(p, c)
    }
    fn decide_model_call(&self, p: &LoadedPolicy, c: &ModelCallContext) -> Verdict {
        ReferenceEngine.decide_model_call(p, c)
    }
    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
        ReferenceEngine.load_authz(ir)
    }
    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
        ReferenceEngine.authorize(p, r)
    }
    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts {
        ReferenceEngine.export(p)
    }
}

// contract: API-006
#[tokio::test]
async fn api_006_engine_load_failure_changes_nothing() {
    // The proof helper's compile (API-013) is load 0, the handler's compile is load 1, and the
    // critical section's is load 2.
    let engine = Arc::new(FlakyEngine {
        calls: AtomicUsize::new(0),
        fail_at: 2,
    });
    let w = world_tweaked(Arc::new(FakeStore::new()), |d| d.engine = engine.clone());
    grant_all(&w, 1);
    let id = key();
    let st = apply(&w, &bundle(&["a1"]), &id).await.unwrap_err();
    assert_eq!(st.code(), Code::Internal);
    assert_eq!(engine.calls.load(Ordering::SeqCst), 3);
    assert_eq!(active_hash(&w).await, "");
    assert!(row(&w, &id).await.is_none(), "nothing was staged");
    assert!(w.store.staged_applies().await.unwrap().is_empty());
    assert_eq!(outbox(&w).await, 0);
    assert!(w.gate.loads.lock().unwrap().is_empty());
    assert_eq!(w.trigger.calls.load(Ordering::SeqCst), 0);
}

// design/06 §7.2 V30
#[tokio::test]
async fn store_busy_is_unavailable() {
    let w = admin();
    let id = key();
    w.faults
        .fail_next(Method::CommitApply, 4, &StoreError::Busy);
    let st = apply(&w, &bundle(&["a1"]), &id).await.unwrap_err();
    assert_eq!(st.code(), Code::Unavailable);
    let d = detail_of(&st);
    assert_eq!(d.code(), ErrorCode::StoreBusy);
    assert!(d.retryable);
    assert_eq!(d.retry_after.unwrap().seconds, 1);
    assert_eq!(row(&w, &id).await.unwrap().state, ApplyState::Staged);
    assert_eq!(active_hash(&w).await, "");
    assert!(w.gate.loads.lock().unwrap().is_empty());
}

#[tokio::test]
async fn first_apply_has_empty_previous() {
    let w = admin();
    w.authz.grant(2, Permission::PolicyApply, Scope::Global);
    // Every path of a first apply is new: a project needs `projects:create` too.
    let st = w
        .call_as::<ApplyBundleResponse>(2, APPLY, &req(&bundle(&["a1"]), "", ""))
        .await
        .unwrap_err();
    let missing = detail_of(&st).missing_permissions;
    assert_eq!(st.code(), Code::PermissionDenied);
    assert!(missing.iter().any(|m| m.permission == "projects:create"));
    let r = apply(&w, &bundle(&["a1"]), "").await.unwrap();
    assert_eq!(r.previous_bundle_hash, "");
    assert!(!r.noop);
    assert!(!r.apply_id.is_empty());
    assert_eq!(active_hash(&w).await, r.bundle_hash);
    assert!(!r.diff.unwrap().projects.is_empty());
}

#[tokio::test]
async fn readd_before_removal_finishes_is_precondition() {
    let w = admin();
    apply(&w, &bundle(&["a1"]), "").await.unwrap();
    // a1's row is `absent` until the reconciler finishes deleting it.
    let b = apply(&w, &bundle(&[]), "").await.unwrap();
    let st = apply(&w, &bundle(&["a1"]), "").await.unwrap_err();
    assert_eq!(
        parts(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::Internal,
            "removal_pending".to_owned()
        )
    );
    assert_eq!(active_hash(&w).await, b.bundle_hash);
}

// contract: API-008
#[tokio::test]
async fn apply_publishes_through_the_feed() {
    let w = admin();
    let s = services(&w);
    let mut feed = Feed::seeded(&s).await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    assert!(matches!(
        watch.next().await.event,
        Some(Event::SnapshotEnd(_))
    ));
    apply(&w, &bundle(&["a1"]), "").await.unwrap();
    assert!(watch.quiet().await, "the apply never publishes itself");
    let woken = tokio::time::timeout(Duration::from_millis(100), s.feed.notified()).await;
    assert!(woken.is_ok(), "the apply asks the feed for a scan");
    // The reconciler moves the agent after the commit; the feed's scan sends that state only.
    let a1 = agent_id(&w.store, "sre", "a1").await;
    set_status(&w.store, a1, AgentStatus::Running, 0).await;
    feed.tick(&s).await;
    match watch.next().await.event {
        Some(Event::Upsert(a)) => assert_eq!(a.state, i32::from(AgentState::Running)),
        other => panic!("not an upsert: {other:?}"),
    }
    assert!(watch.quiet().await);
}

// contract: API-007
#[tokio::test]
async fn api_007_cas_conflict_rechecks_the_request_id() {
    // Gate 3 round 8: a keyed call whose CAS check fails because a concurrent call with the same
    // id committed meanwhile answers that call's stored response, not BUNDLE_CONFLICT.
    let w = admin();
    let id = key();
    let first = apply(&w, &bundle(&["a1"]), &id).await.unwrap();
    let rec = row(&w, &id).await.unwrap();
    let op: fort_core::runtime::OpId = id.parse().unwrap();
    let s = services(&w);
    let again = super::apply::conflict_or_replay(
        &s,
        Some(op),
        rec.bundle_hash,
        rec.applied_by.clone(),
        false,
        ApplyBundleResponse::default(),
    )
    .await
    .unwrap();
    assert_eq!(again, first);
    let other = fort_core::BundleHash::from_bytes([9; 32]);
    let st = super::apply::conflict_or_replay(&s, Some(op), other, rec.applied_by, false, first)
        .await
        .unwrap_err();
    assert_eq!(st, crate::error::ApiError::IdempotencyMismatch);
}
