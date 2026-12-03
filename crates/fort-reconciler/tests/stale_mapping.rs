//! A stale sandbox mapping (sweep finding 6 on #191): Fort maps sandbox A at name N, A is
//! deleted out of band, and another sandbox B takes N. The loader treats A as lost and no
//! runtime write ever targets N, so B, which Fort did not create for this agent, is never
//! stopped or deleted (RTM-003).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::collections::BTreeMap;

use fort_core::approval::StopScope;
use fort_core::runtime::SandboxPhase;
use fort_core::{AgentId, SandboxId};
use fort_reconciler::QueueKey;
use fort_reconciler::model::{Governance, ObservedAgent, Readiness};
use fort_reconciler::plan::{Action, AgentPlan, plan};
use fort_store::repos::SandboxMapRepo;
use fort_store::types::AgentStatus as S;
use fort_testkit::RuntimeMethod as M;
use support::exec::ExecWorld;
use support::faults::Step;
use support::{at, cfg, desired, hashes, ready, record, runtime, sandbox_row};

const REPLACEMENT: &str = "sbx-replacement";

/// Deletes `a`'s sandbox out of band and puts another under its name, with `labels` and a
/// different image; returns the mapped id.
async fn replace(x: &ExecWorld, a: AgentId, labels: BTreeMap<String, String>) -> SandboxId {
    let live = x.live(a).await;
    let rt = &x.runtime.inner;
    let mut b = rt
        .sandboxes()
        .into_iter()
        .find(|s| s.sandbox.name == live.name)
        .unwrap();
    rt.oob_delete(&b.sandbox).unwrap();
    b.sandbox.id = Some(SandboxId::new(REPLACEMENT).unwrap());
    b.labels = labels;
    b.annotations = BTreeMap::new();
    "registry.example/someone-else@sha256:0000".clone_into(&mut b.image);
    rt.oob_add(b);
    live.sandbox_id
}

/// The replacement is still there, untouched.
fn replacement_kept(x: &ExecWorld) -> bool {
    x.runtime
        .inner
        .sandboxes()
        .iter()
        .any(|s| s.sandbox.id.as_ref().map(SandboxId::as_str) == Some(REPLACEMENT))
}

fn stops_or_deletes(x: &ExecWorld, from: usize) -> Vec<M> {
    let writes = x.log.write_methods();
    let new = writes.get(from..).unwrap_or_default().iter();
    new.filter(|m| matches!(m, M::Stop | M::Delete))
        .copied()
        .collect()
}

// contract: RTM-003
#[tokio::test]
async fn stale_mapping_removal_never_touches_unlabelled_replacement() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let mapped = replace(&x, a, BTreeMap::new()).await;
    let from = x.log.write_methods().len();
    let removed = fort_core::ledger::payload::AgentChange::Removed;
    x.apply(2, support::hashes(1, 1), removed, vec![]).await;
    x.until(&h, QueueKey::Agent(a), "the mapping closed", async || {
        x.w.store.live_for_agent(a).await.unwrap().is_none()
    })
    .await;
    x.passes(&h, QueueKey::Agent(a), 5).await;
    assert!(replacement_kept(&x), "the replacement was deleted");
    assert_eq!(
        stops_or_deletes(&x, from),
        [],
        "a write targeted the reused name"
    );
    assert_ne!(mapped.as_str(), REPLACEMENT);
    x.until(&h, QueueKey::Agent(a), "the agent deleted", async || {
        x.status(a).await == fort_store::types::AgentStatus::Deleted
    })
    .await;
    assert!(
        x.kinds(a).iter().any(|k| k == "sandbox_lost"),
        "A is recorded lost"
    );
}

// contract: RTM-003
#[tokio::test]
async fn stale_mapping_drift_never_touches_replacement_of_another_agent() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let other = AgentId::from_ulid(ulid::Ulid::from_parts(9, 999));
    let labels = BTreeMap::from([
        ("fort.io/managed-by".to_owned(), "fortd".to_owned()),
        ("fort.io/agent".to_owned(), other.to_string()),
    ]);
    let mapped = replace(&x, a, labels).await;
    let from = x.log.write_methods().len();
    x.until(
        &h,
        QueueKey::Agent(a),
        "the stale mapping closed",
        async || {
            let live = x.w.store.live_for_agent(a).await.unwrap();
            live.is_none_or(|r| r.sandbox_id != mapped)
        },
    )
    .await;
    x.passes(&h, QueueKey::Agent(a), 5).await;
    assert!(
        replacement_kept(&x),
        "the replacement was stopped or deleted"
    );
    assert_eq!(
        stops_or_deletes(&x, from),
        [],
        "a write targeted the reused name"
    );
    assert!(
        x.kinds(a).iter().any(|k| k == "sandbox_lost"),
        "A is recorded lost"
    );
}

// A pass that fails while it forgets the stale mapping (the transition, or the row's `end`,
// refused once) leaves either both or neither: the next pass forgets it, and the agent is never
// left `running` without a sandbox row (gate 3 round 2).
// contract: RTM-003
#[tokio::test]
async fn stale_mapping_recovers_after_failed_forget() {
    for step in [Step::Transition, Step::End] {
        let x = ExecWorld::flaky();
        let (agents, h) = x.running(&["worker"]).await;
        let a = agents[0].id;
        x.faults().fail_at(step, 1);
        let mapped = replace(&x, a, BTreeMap::new()).await;
        let from = x.log.write_methods().len();
        x.until(
            &h,
            QueueKey::Agent(a),
            "the stale mapping closed",
            async || {
                let live = x.w.store.live_for_agent(a).await.unwrap();
                live.is_none_or(|r| r.sandbox_id != mapped)
            },
        )
        .await;
        x.passes(&h, QueueKey::Agent(a), 5).await;
        assert_eq!(x.faults().pending(step), 0, "{step:?}: the failure was hit");
        let row = x.w.store.live_for_agent(a).await.unwrap();
        let running = x.status(a).await == S::Running;
        assert!(
            !running || row.is_some(),
            "{step:?}: running on a forgotten row"
        );
        assert!(replacement_kept(&x), "{step:?}");
        assert_eq!(stops_or_deletes(&x, from), [], "{step:?}");
    }
}

/// What the planner does with a reused name in `status`: the mapping's row, the name reused.
fn reused_plan(status: S) -> Vec<Action> {
    let r = record(status, 1, hashes(2, 1));
    let o = ObservedAgent {
        sandbox: Some(sandbox_row(&r, hashes(2, 1))),
        name_reused: Some(SandboxId::new(REPLACEMENT).unwrap()),
        ..ready()
    };
    plan(&desired(r), &o, at(1_000), &cfg()).actions
}

fn lost_then_forget() -> [Action; 2] {
    let lost = Action::Ledger {
        kind: "sandbox_lost",
        detail: BTreeMap::new(),
    };
    [lost, Action::ForgetSandbox]
}

// A bare Delete (row 25's `deleting`) and a lost sandbox's own Delete (row 18) both become one
// `sandbox_lost` and a `ForgetSandbox`; nothing names the sandbox to the runtime.
// contract: RTM-003
#[test]
fn reused_name_delete_records_loss_once() {
    assert_eq!(reused_plan(S::Deleting), lost_then_forget(), "bare Delete");
    let running = reused_plan(S::Running);
    let tail = running.get(running.len().saturating_sub(2)..).unwrap();
    assert_eq!(tail, lost_then_forget(), "row 18");
    let is_lost = |a: &&Action| {
        matches!(
            a,
            Action::Ledger {
                kind: "sandbox_lost",
                ..
            }
        )
    };
    assert_eq!(running.iter().filter(is_lost).count(), 1);
    assert!(running.iter().all(|a| !a.is_runtime_write()));
}

// A `crashed` agent (the recreate limit reached when its sandbox was lost, the forget then
// failed) still forgets the stale mapping on every pass, so a failed forget is retried; so do
// the other gated states (gate 3 round 3).
// contract: RTM-003
#[test]
fn reused_name_forgotten_in_gated_states() {
    for status in [S::Crashed, S::Failed, S::Completed] {
        let r = record(status, 1, hashes(2, 1));
        let o = ObservedAgent {
            sandbox: Some(sandbox_row(&r, hashes(2, 1))),
            name_reused: Some(SandboxId::new(REPLACEMENT).unwrap()),
            ..ready()
        };
        let p = plan(&desired(r), &o, at(1_000), &cfg());
        assert_eq!(p.actions, lost_then_forget(), "{status:?}");
        assert!(p.next.is_none(), "{status:?} keeps its status");
    }
}

// A failed governance read plans nothing for a `running` agent: the stale mapping is kept
// (forgetting it would leave the agent `running` with no row, unable to record the loss) until
// a pass plans the agent out of `running` (gate 3 round 4).
// contract: RTM-003
#[test]
fn reused_name_waits_for_a_status_without_its_row() {
    let r = record(S::Running, 1, hashes(2, 1));
    let reused = ObservedAgent {
        sandbox: Some(sandbox_row(&r, hashes(2, 1))),
        name_reused: Some(SandboxId::new(REPLACEMENT).unwrap()),
        ..ready()
    };
    let unknown = ObservedAgent {
        governance: Governance::Unknown,
        readiness: Readiness::Unknown,
        ..reused.clone()
    };
    let p = plan(&desired(r.clone()), &unknown, at(1_000), &cfg());
    assert_eq!(p, AgentPlan::default(), "nothing while the reads fail");
    let p = plan(&desired(r), &reused, at(1_000), &cfg());
    let after = p.next.as_ref().map(|n| n.status);
    assert!(matches!(after, Some(S::Pending | S::Crashed)), "{after:?}");
    assert_eq!(p.actions.last(), Some(&Action::ForgetSandbox));
}

// A reused name is never stopped, even when a stop covers the agent and the runtime still
// reports a sandbox under the name.
// contract: RTM-003
#[test]
fn reused_name_is_never_stopped() {
    let r = record(S::Running, 1, hashes(2, 1));
    let o = ObservedAgent {
        sandbox: Some(sandbox_row(&r, hashes(2, 1))),
        runtime: Some(runtime(SandboxPhase::Ready)),
        name_reused: Some(SandboxId::new(REPLACEMENT).unwrap()),
        ..ready()
    };
    let mut d = desired(r);
    d.stop = Some(StopScope::All);
    let p = plan(&d, &o, at(1_000), &cfg());
    assert!(
        p.actions.iter().all(|a| !a.is_runtime_write()),
        "{:?}",
        p.actions
    );
    assert_eq!(p.actions.last(), Some(&Action::ForgetSandbox));
    let after = p.next.as_ref().map(|n| n.status);
    assert!(matches!(after, Some(S::Stopping | S::Stopped)), "{after:?}");
}
