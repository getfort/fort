//! Adoption recovered after a failure or a crash (design/06 §3.10; RTM-003; gate 3): a
//! transient link failure, bookkeeping cut after the link, a failed policy read, a restart, and
//! an adoption finished by the create's settlement.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::sync::Arc;
use std::time::Duration;

use fort_core::runtime::{OpId, SandboxPhase};
use fort_reconciler::Reconciler;
use fort_store::repos::{RuntimeOpRepo as _, SandboxMapRepo as _};
use fort_testkit::{FakeLedger, RuntimeMethod};

mod support;

use support::adopt_world::{RESYNC, phase, restored, sandbox};
use support::at;
use support::exec::within;
use support::faults::{FlakyStore, Step};
use support::harness::World;

/// A world whose ledger the test can read.
fn world() -> (World, FakeLedger) {
    let mut w = World::new();
    let ledger = FakeLedger::new();
    w.deps.ledger = Arc::new(ledger.clone());
    (w, ledger)
}

// contract: RTM-003 (a transient store failure while linking keeps the sandbox: its op stays
// open, it is linked later, and it is never stopped as an orphan)
#[tokio::test(start_paused = true)]
async fn rtm_003_transient_link_failure_keeps_sandbox() {
    let (mut w, _ledger) = world();
    let flaky = Arc::new(FlakyStore::new(w.store.clone()));
    w.deps.sandboxes = flaky.clone();
    let a = w.agent().await;
    let annotations = restored(&w, a.id).await;
    w.runtime.oob_add(sandbox(a.id, &annotations));
    flaky.fail_at(Step::Link, 1);
    let _h = Reconciler::spawn(w.deps.clone());
    within(RESYNC, "adopted after the failure", async || {
        w.store.live_for_agent(a.id).await.unwrap().is_some()
    })
    .await;
    assert_eq!(flaky.pending(Step::Link), 0, "the link failed once");
    assert_eq!(phase(&w.runtime), Some(SandboxPhase::Ready));
    let stops = w.runtime.calls().methods();
    assert!(!stops.contains(&RuntimeMethod::Stop), "never an orphan");
}

// contract: RTM-003 (gate 3 round 2: bookkeeping that fails after the link, here the revision's
// record, is retried by the next sweep, and `sandbox_adopted` is still written)
#[tokio::test(start_paused = true)]
async fn rtm_003_adoption_bookkeeping_retried() {
    let (mut w, ledger) = world();
    let flaky = Arc::new(FlakyStore::new(w.store.clone()));
    w.deps.sandboxes = flaky.clone();
    let a = w.agent().await;
    let annotations = restored(&w, a.id).await;
    w.runtime.oob_add(sandbox(a.id, &annotations));
    flaky.fail_at(Step::RecordPolicy, 1);
    let _h = Reconciler::spawn(w.deps.clone());
    within(RESYNC, "sandbox_adopted written", async || {
        ledger
            .records()
            .iter()
            .any(|r| r.body().kind().as_str() == "sandbox_adopted")
    })
    .await;
    assert_eq!(
        flaky.pending(Step::RecordPolicy),
        0,
        "the record failed once"
    );
}

// contract: RTM-003 (gate 3 round 4: a failed policy read keeps the adoption owed; its
// `sandbox_adopted` follows the revision's record)
#[tokio::test(start_paused = true)]
async fn rtm_003_adoption_policy_read_retried() {
    let (w, ledger) = world();
    let a = w.agent().await;
    let annotations = restored(&w, a.id).await;
    let orphan = sandbox(a.id, &annotations);
    let sref = orphan.sandbox.clone();
    w.runtime.oob_add(orphan);
    // Past revision 1: only a recorded revision lets its create finish.
    w.runtime.oob_update_policy(&sref, "sha256:second").unwrap();
    let unavailable = fort_core::runtime::RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    w.runtime
        .fail_next(RuntimeMethod::PolicyStatus, unavailable, 1);
    let _h = Reconciler::spawn(w.deps.clone());
    // `sandbox_adopted`, then the revision's record (gate 3 round 6).
    within(
        RESYNC,
        "sandbox_adopted written, revision 2 recorded",
        async || {
            let adopted = ledger
                .records()
                .iter()
                .any(|r| r.body().kind().as_str() == "sandbox_adopted");
            let row = w.store.live_for_agent(a.id).await.unwrap();
            adopted && row.is_some_and(|r| r.policy_version == 2)
        },
    )
    .await;
}

// contract: RTM-003 (gate 3 round 5: an adoption cut between its link and its bookkeeping by a
// restart is finished from the row, which is adopted with no recorded revision)
#[tokio::test(start_paused = true)]
async fn rtm_003_adoption_bookkeeping_after_restart() {
    use fort_store::types::{LinkSandbox, NewRuntimeOp, OpKind};
    let (w, ledger) = world();
    let a = w.agent().await;
    let annotations = restored(&w, a.id).await;
    let obs = sandbox(a.id, &annotations);
    w.runtime.oob_add(obs.clone());
    w.runtime
        .oob_update_policy(&obs.sandbox, "sha256:second")
        .unwrap();
    // The state the restart left: the op issued and the row linked, nothing recorded after.
    let rec = fort_store::repos::AgentRepo::get(&*w.store, a.id)
        .await
        .unwrap()
        .unwrap();
    let op: OpId = annotations[0].1.parse().unwrap();
    let issue = NewRuntimeOp {
        id: op,
        kind: OpKind::CreateSandbox,
        agent_id: Some(a.id),
        project_id: Some(a.project_id),
        generation: rec.generation,
        target: "orphan1".to_owned(),
        payload_digest: [0; 32],
        now: at(0),
    };
    w.store.issue(issue).await.unwrap();
    let link = LinkSandbox {
        sandbox_id: obs.sandbox.id.clone().unwrap(),
        agent_id: a.id,
        generation: rec.generation.unwrap(),
        name: obs.sandbox.name.clone(),
        workspace: obs.sandbox.workspace.clone(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op,
        adopted: true,
        agent_status: rec.status,
        now: at(0),
    };
    w.store.link(link).await.unwrap();
    let _h = Reconciler::spawn(w.deps.clone());
    // `sandbox_adopted`, then the revision's record (gate 3 round 6).
    within(
        RESYNC,
        "sandbox_adopted written, revision 2 recorded",
        async || {
            let adopted = ledger
                .records()
                .iter()
                .any(|r| r.body().kind().as_str() == "sandbox_adopted");
            let row = w.store.live_for_agent(a.id).await.unwrap();
            adopted && row.is_some_and(|r| r.policy_version == 2)
        },
    )
    .await;
}

// contract: RTM-003 (gate 3 round 7: an adoption cut before its link and recovered by the create's
// settlement stays an adoption: past revision 1 its revision is recorded and `sandbox_adopted`
// written, and the healthy sandbox is kept)
#[tokio::test(start_paused = true)]
async fn rtm_003_adoption_recovered_by_settlement() {
    let (mut w, ledger) = world();
    let flaky = Arc::new(FlakyStore::new(w.store.clone()));
    w.deps.sandboxes = flaky.clone();
    let a = w.agent().await;
    let annotations = restored(&w, a.id).await;
    let obs = sandbox(a.id, &annotations);
    w.runtime.oob_add(obs.clone());
    w.runtime
        .oob_update_policy(&obs.sandbox, "sha256:second")
        .unwrap();
    flaky.fail_at(Step::Link, 1);
    let _h = Reconciler::spawn(w.deps.clone());
    within(RESYNC, "adopted, revision 2 recorded", async || {
        let adopted = ledger
            .records()
            .iter()
            .any(|r| r.body().kind().as_str() == "sandbox_adopted");
        let row = w.store.live_for_agent(a.id).await.unwrap();
        adopted && row.is_some_and(|r| r.adopted && r.policy_version == 2)
    })
    .await;
    assert_eq!(phase(&w.runtime), Some(SandboxPhase::Ready), "kept");
}

fn writes_to_orphan(w: &World) -> Vec<RuntimeMethod> {
    let writes = w.runtime.calls().writes().into_iter();
    writes
        .filter(|c| c.target.ends_with("orphan1"))
        .map(|c| c.method)
        .collect()
}

// contract: RTM-003 (gate 3 rounds 22–23: an apply that resets an agent while its adoption
// links is never overwritten: the link is refused, its op stays open, and the sandbox is then
// linked with the new status, never orphaned)
#[tokio::test(start_paused = true)]
async fn rtm_003_adoption_keeps_a_newer_status() {
    use fort_store::types::AgentStatus;
    let (mut w, _ledger) = world();
    let flaky = Arc::new(FlakyStore::new(w.store.clone()));
    w.deps.sandboxes = flaky.clone();
    let a = w.agent().await;
    let annotations = restored(&w, a.id).await;
    support::faults::set_status(&w.store, a.id, AgentStatus::Failed).await;
    w.runtime.oob_add(sandbox(a.id, &annotations));
    flaky.status_before_link(AgentStatus::Pending);
    let _h = Reconciler::spawn(w.deps.clone());
    tokio::time::sleep(RESYNC).await;
    let r = fort_store::repos::AgentRepo::get(&*w.store, a.id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        r.status,
        AgentStatus::Failed,
        "the apply's reset was overwritten"
    );
    // The original sandbox is linked, never orphaned (gate 3 round 23).
    let live = w.store.live_for_agent(a.id).await.unwrap();
    let id = live.map(|l| l.sandbox_id.to_string());
    assert_eq!(id.as_deref(), Some("sbx-o1"));
    let writes = writes_to_orphan(&w);
    assert!(!writes.contains(&RuntimeMethod::Stop), "{writes:?}");
    assert!(!writes.contains(&RuntimeMethod::Delete), "{writes:?}");
}

// contract: RTM-003 (gate 3 round 24: an adoption whose link failed is finished by the create's
// settlement, which never overwrites a status an apply set meanwhile: refused, then linked with
// the new status, never orphaned)
#[tokio::test(start_paused = true)]
async fn rtm_003_settled_adoption_keeps_a_newer_status() {
    use fort_store::types::AgentStatus;
    let (mut w, _ledger) = world();
    let flaky = Arc::new(FlakyStore::new(w.store.clone()));
    w.deps.sandboxes = flaky.clone();
    let a = w.agent().await;
    let annotations = restored(&w, a.id).await;
    support::faults::set_status(&w.store, a.id, AgentStatus::Failed).await;
    w.runtime.oob_add(sandbox(a.id, &annotations));
    // The adoption's own link fails; settlement's, next, races an apply.
    flaky.fail_at(Step::Link, 1);
    flaky.status_before_link(AgentStatus::Pending);
    let _h = Reconciler::spawn(w.deps.clone());
    tokio::time::sleep(RESYNC).await;
    let r = fort_store::repos::AgentRepo::get(&*w.store, a.id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        r.status,
        AgentStatus::Failed,
        "the apply's reset was overwritten"
    );
    let live = w.store.live_for_agent(a.id).await.unwrap();
    let id = live.map(|l| l.sandbox_id.to_string());
    assert_eq!(id.as_deref(), Some("sbx-o1"));
    let writes = writes_to_orphan(&w);
    assert!(!writes.contains(&RuntimeMethod::Delete), "{writes:?}");
}
