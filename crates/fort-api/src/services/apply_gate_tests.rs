//! `ApplyBundle` and the gate (ENF-023, PRV-010/R88, decision A): the load before the trigger,
//! the answer after the load, a failed load, and no-change applies and replays that wait for
//! or repeat a load; and a rules-only apply that M08d's planner turns into no runtime write.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::AgentId;
use fort_core::approval::{StopError, StopScope, StopSwitch as _, StopTarget};
use fort_core::{StopId, toolhost::ToolServerName};
use fort_proto::v1::{ApplyBundleResponse, ErrorCode};
use fort_reconciler::plan::{AgentPlan, converged};
use fort_store::repos::{AgentRepo as _, SandboxMapRepo as _};
use tonic::Code;

use super::apply_recovery_tests::{desired_view, link_desired, observed_view, plan_now};
use super::apply_tests::{
    active_hash, admin, apply, bundle, eventually, hold, key, parts, release, req, services,
    spawn_call, when_loading,
};
use super::policy_tests::{agent, with_ops};
use super::project_tests::agent_id;
use super::test_world::{World, projects, with_agent};

fn fail_loads(w: &World, fail: bool) {
    *w.gate.fail.lock().unwrap() = fail;
}

fn loads(w: &World) -> usize {
    w.gate.loads.lock().unwrap().len()
}

fn triggers(w: &World) -> usize {
    w.trigger.calls.load(Ordering::SeqCst)
}

fn gate_hash(w: &World) -> String {
    w.gate
        .active
        .lock()
        .unwrap()
        .as_ref()
        .map(|(h, _)| h.prefixed())
        .unwrap_or_default()
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_apply_swaps_active_before_reconcile() {
    let w = admin();
    let held = hold(&w);
    let call = when_loading(&w, || spawn_call(&w.deps, 1, req(&bundle(&["a1"]), "", ""))).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!call.is_finished(), "no answer before the load returns");
    assert_eq!(triggers(&w), 0, "no reconcile before the load returns");
    release(&w, &held);
    let r = call.await.unwrap().unwrap();
    assert_eq!(gate_hash(&w), r.bundle_hash);
    assert_eq!(*w.trigger.loads_at_call.lock().unwrap(), [1]);
}

// contract: ENF-023
#[tokio::test]
async fn apply_with_no_agents_triggers_reconcile() {
    let w = admin();
    apply(&w, &projects(&["empty"]), "").await.unwrap();
    assert_eq!(triggers(&w), 1);
    assert_eq!(*w.trigger.loads_at_call.lock().unwrap(), [1]);
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_apply_survives_request_timeout() {
    let w = admin();
    let held = hold(&w);
    let call = when_loading(&w, || spawn_call(&w.deps, 1, req(&bundle(&["a1"]), "", ""))).await;
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    release(&w, &held);
    let s = services(&w);
    eventually(|| s.policy_loaded() && triggers(&w) == 1).await;
    assert_eq!(loads(&w), 1);
    assert_eq!(gate_hash(&w), active_hash(&w).await);
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_gate_load_failure_stops_all() {
    let w = admin();
    fail_loads(&w, true);
    let st = apply(&w, &bundle(&["a1"]), "").await.unwrap_err();
    assert_eq!(st.code(), Code::Internal);
    assert!(!services(&w).policy_loaded());
    assert_eq!(*w.stops.calls.lock().unwrap(), [StopTarget::All]);
    // In effect for every agent while the flag is clear.
    let any = AgentId::from_ulid(ulid::Ulid::generate());
    assert_eq!(w.stops.is_stopped(any), Some(StopScope::All));
    assert_ne!(active_hash(&w).await, "", "the bundle is committed");
    assert_eq!(triggers(&w), 1);
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_stop_failure_still_internal() {
    let w = admin();
    fail_loads(&w, true);
    let stop_id = StopId::from_ulid(ulid::Ulid::generate());
    *w.stops.fail_next.lock().unwrap() = Some(StopError::NotPersisted { stop_id });
    let st = apply(&w, &bundle(&["a1"]), "").await.unwrap_err();
    assert_eq!(st.code(), Code::Internal);
    assert!(!services(&w).policy_loaded());
    assert!(*w.stops.all.lock().unwrap(), "the in-memory stop holds");
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_noop_waits_for_gate_load() {
    for fails in [false, true] {
        let w = admin();
        fail_loads(&w, fails);
        let held = hold(&w);
        let a = bundle(&["a1"]);
        let first = when_loading(&w, || spawn_call(&w.deps, 1, req(&a, "", ""))).await;
        // Committed: a new request id for the same bundle is a no-change apply.
        let hash = active_hash(&w).await;
        let noop = spawn_call(&w.deps, 1, req(&a, &hash, &key()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!noop.is_finished(), "waits for the load");
        release(&w, &held);
        let first = first.await.unwrap();
        let noop = noop.await.unwrap();
        if fails {
            assert_eq!(first.unwrap_err().code(), Code::Internal);
            let st = noop.unwrap_err();
            assert_eq!(parts(&st).2, "policy_not_loaded");
        } else {
            first.unwrap();
            assert!(noop.unwrap().noop);
        }
    }
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_noop_after_failed_load_reloads() {
    let w = admin();
    let a = bundle(&["a1"]);
    fail_loads(&w, true);
    apply(&w, &a, "").await.unwrap_err();
    let st = apply(&w, &a, "").await.unwrap_err();
    assert_eq!(
        parts(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::AgentStopped,
            "policy_not_loaded".to_owned()
        )
    );
    assert_eq!(triggers(&w), 1, "a failed reload triggers nothing");
    fail_loads(&w, false);
    assert!(apply(&w, &a, "").await.unwrap().noop);
    assert!(services(&w).policy_loaded());
    assert_eq!(loads(&w), 3);
    assert_eq!(triggers(&w), 2, "the reload is paired with the trigger");
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_noop_reloads_the_committed_bundle() {
    let w = admin();
    apply(&w, &bundle(&["a1"]), "").await.unwrap();
    fail_loads(&w, true);
    let b = with_ops(bundle(&["a1"]), "sre");
    apply(&w, &b, "").await.unwrap_err();
    let b_hash = active_hash(&w).await;
    assert_ne!(gate_hash(&w), b_hash, "the gate still holds A");
    fail_loads(&w, false);
    let s = services(&w);
    s.deps.forbidden.rebuild(None);
    assert!(apply(&w, &b, "").await.unwrap().noop);
    assert_eq!(gate_hash(&w), b_hash, "B is loaded, not A");
    let ops = ToolServerName::new("ops").unwrap();
    let built = s.deps.forbidden.current();
    assert!(built.set.tool_backends.iter().any(|(n, _)| *n == ops));
    // A failed first apply, where nothing loaded before.
    let w = admin();
    fail_loads(&w, true);
    apply(&w, &bundle(&["a1"]), "").await.unwrap_err();
    fail_loads(&w, false);
    assert!(apply(&w, &bundle(&["a1"]), "").await.unwrap().noop);
    assert_eq!(gate_hash(&w), active_hash(&w).await);
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_replay_waits_for_gate_load() {
    let w = admin();
    let held = hold(&w);
    let id = key();
    let r = req(&bundle(&["a1"]), "", &id);
    let first = when_loading(&w, || spawn_call(&w.deps, 1, r.clone())).await;
    let again = spawn_call(&w.deps, 1, r);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!again.is_finished(), "the replay waits for the load");
    release(&w, &held);
    let first = first.await.unwrap().unwrap();
    assert_eq!(again.await.unwrap().unwrap(), first);
    assert_eq!(loads(&w), 1);
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_replay_after_failed_load() {
    let w = admin();
    let id = key();
    let r = req(&bundle(&["a1"]), "", &id);
    fail_loads(&w, true);
    w.unary::<ApplyBundleResponse>(super::apply_tests::APPLY, &r)
        .await
        .unwrap_err();
    let st = w
        .unary::<ApplyBundleResponse>(super::apply_tests::APPLY, &r)
        .await
        .unwrap_err();
    assert_eq!(parts(&st).2, "policy_not_loaded", "never success");
    fail_loads(&w, false);
    let got = w
        .unary::<ApplyBundleResponse>(super::apply_tests::APPLY, &r)
        .await
        .unwrap();
    assert_eq!(got.bundle_hash, active_hash(&w).await);
    assert!(!got.apply_id.is_empty() && !got.noop, "the stored result");
    assert_eq!(gate_hash(&w), got.bundle_hash);
    assert_eq!(triggers(&w), 2);
}

// contract: PRV-010
#[tokio::test]
async fn forbidden_rebuilt_on_apply() {
    let w = admin();
    let s = services(&w);
    let ops = ToolServerName::new("ops").unwrap();
    let governed = |s: &super::state::Services| {
        let built = s.deps.forbidden.current();
        built.set.tool_backends.iter().any(|(n, _)| *n == ops)
    };
    assert!(!governed(&s));
    let held = hold(&w);
    let files = with_ops(projects(&["sre"]), "sre");
    let call = when_loading(&w, || spawn_call(&w.deps, 1, req(&files, "", ""))).await;
    assert!(governed(&s), "rebuilt before the gate load");
    assert_eq!(triggers(&w), 0, "and before the trigger");
    release(&w, &held);
    call.await.unwrap().unwrap();
}

#[tokio::test]
async fn two_routers_share_one_apply_mutex() {
    let w = admin();
    let held = hold(&w);
    let a = bundle(&["a1"]);
    let first = when_loading(&w, || spawn_call(&w.deps, 1, req(&a, "", ""))).await;
    assert!(services(&w).apply.try_lock().is_err(), "the first holds it");
    // A second router over the same deps (the admin socket's).
    let deps = w.deps.clone();
    let hash = active_hash(&w).await;
    let second = spawn_call(&deps, 1, req(&bundle(&["a1", "a2"]), &hash, ""));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!second.is_finished(), "waits for the first's mutex");
    release(&w, &held);
    first.await.unwrap().unwrap();
    let second = second.await.unwrap().unwrap();
    assert_eq!(active_hash(&w).await, second.bundle_hash);
}

// contract: ENF-023
#[tokio::test]
async fn enf_023_rules_only_apply_no_runtime_write() {
    let w = admin();
    // A: agent a1 calls `ops` under ruleset `guard`, running and converged.
    let ops = with_ops(projects(&["sre"]), "sre");
    apply(&w, &agent(ops.clone(), "sre", "a1", true), "")
        .await
        .unwrap();
    let id = agent_id(&w.store, "sre", "a1").await;
    let sbx = link_desired(&w, id).await;
    let before = desired_view(&w.store, id).await;
    let seen = observed_view(&before, sbx.clone());
    assert!(converged(&before, &seen));
    assert_eq!(plan_now(&before, &seen), AgentPlan::default());
    let writes = w.runtime.calls().writes().len();
    // B: the same agent under ruleset `spare` instead; only a tool_access rule changes.
    let rules = "tool_access:\n  - server: ops\n    rulesets: [spare]\n";
    let applied = apply(&w, &with_agent(ops, "sre", "a1", rules), "")
        .await
        .unwrap();
    assert!(!applied.noop);
    assert_eq!(gate_hash(&w), applied.bundle_hash, "B is the loaded policy");
    assert_eq!(triggers(&w), 2);
    let after = desired_view(&w.store, id).await;
    assert_eq!(
        after.record.hashes, before.record.hashes,
        "intent hashes unchanged"
    );
    assert_eq!(after.record.status, before.record.status);
    // The same observed state: the sandbox row is untouched, and the planner writes nothing.
    assert_eq!(w.store.live_for_agent(id).await.unwrap(), Some(sbx));
    assert!(converged(&after, &seen));
    let plan = plan_now(&after, &seen);
    assert!(!plan.writes(), "{plan:?}");
    assert_eq!(plan, AgentPlan::default());
    assert_eq!(
        w.runtime.calls().writes().len(),
        writes,
        "the apply wrote nothing"
    );
    assert_eq!(w.store.desired_all().await.unwrap().len(), 1);
}
