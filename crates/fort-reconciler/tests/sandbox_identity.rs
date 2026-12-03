//! Every path that acts on a sandbox by name first proves the name still holds the exact
//! sandbox it means (A6, ENF-011): a Delete is never sent to a same-named replacement, and a
//! create's settlement links only the sandbox its classification would have deferred to.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::time::Duration;

use fort_core::SandboxId;
use fort_core::runtime::OpId;
use fort_reconciler::QueueKey;
use fort_store::repos::{RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{AgentStatus, NewRuntimeOp, OpKind};
use fort_testkit::RuntimeMethod as M;
use support::exec::ExecWorld;
use support::faults::{open_op, unavailable};

// contract: RTM-011 (an unsent Delete recovered after a restart reads its name first: another
// sandbox there means its own is gone, so the bookkeeping settles and nothing is deleted)
#[tokio::test]
async fn rtm_011_a_recovered_delete_never_deletes_a_same_named_replacement() {
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    x.force(a, AgentStatus::Crashed, "crash_loop", None).await;
    let sbx = x.live(a).await;
    let op = OpId::from_random([6; 16]);
    let unsent = NewRuntimeOp {
        id: op,
        kind: OpKind::DeleteSandbox,
        agent_id: Some(a),
        project_id: Some(agents[0].project_id),
        generation: Some(sbx.generation),
        target: sbx.name.as_str().to_owned(),
        payload_digest: [0; 32],
        now: support::at(0),
    };
    RuntimeOpRepo::issue(&*x.w.store, unsent).await.unwrap();
    x.prepare_restart(h).await;
    // While the daemon is down its sandbox goes, and another takes the name.
    let mut replacement = x.runtime.inner.sandboxes().remove(0);
    x.runtime.inner.oob_delete(&replacement.sandbox).unwrap();
    replacement.sandbox.id = Some(SandboxId::new("sbx-replacement").unwrap());
    x.runtime.inner.oob_add(replacement);
    x.connected_durable().await;
    let h = x.spawn();
    x.until(&h, QueueKey::Agent(a), "the delete settled", async || {
        RuntimeOpRepo::get(&*x.w.store, op)
            .await
            .unwrap()
            .is_some_and(|o| o.state != fort_store::types::OpState::Issued)
    })
    .await;
    assert!(x.runtime.entered(M::Delete).is_empty(), "nothing deleted");
    assert_eq!(
        x.runtime.inner.sandboxes()[0]
            .sandbox
            .id
            .as_ref()
            .map(SandboxId::as_str),
        Some("sbx-replacement"),
        "the replacement runs on"
    );
    assert!(
        x.w.store
            .by_sandbox_id(&sbx.sandbox_id)
            .await
            .unwrap()
            .is_some_and(|r| r.ended_at.is_some()),
        "its own mapping ended"
    );
}

// contract: RTM-006 (a create settled by name links only its own sandbox: one carrying the op's
// id but relabelled to another generation is not the create's, and is never linked)
#[tokio::test]
async fn rtm_006_a_relabelled_create_is_never_linked_by_name() {
    let mut x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_after_apply(M::CreateAgent, unavailable(), 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    open_op(&x, OpKind::CreateSandbox, 1).await;
    // The create went through, but its sandbox now names another generation.
    let mut made = x.runtime.inner.sandboxes().remove(0);
    made.labels
        .insert("fort.io/generation".to_owned(), "7".to_owned());
    let id = made.sandbox.id.clone().unwrap();
    x.runtime.inner.oob_add(made);
    x.prepare_restart(h).await;
    let _h = x.spawn();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        x.w.store.by_sandbox_id(&id).await.unwrap().is_none(),
        "never linked to the create's agent"
    );
}

// contract: RTM-011 (a restart's Start goes only to the sandbox its Stop stopped: one that took
// the name while the Stop was in flight, even one already down, is never started)
#[tokio::test]
async fn rtm_011_a_restart_never_starts_a_same_named_replacement() {
    use fort_core::runtime::SandboxPhase;
    use fort_store::types::{RestartMode, RestartRequest};
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sbx = x.live(a).await;
    let key = format!("{}/{}", sbx.workspace.as_str(), sbx.name.as_str());
    x.runtime.block(M::Stop, Some(&key));
    let restart = RestartRequest {
        mode: RestartMode::InPlace,
        request_id: OpId::from_random([5; 16]),
    };
    x.force(a, AgentStatus::Running, "", Some(restart)).await;
    support::exec::within(support::exec::FIVE_S, "the Stop sent", async || {
        x.runtime.entered(M::Stop).contains(&key)
    })
    .await;
    // While it is in flight, another sandbox takes the name, already down.
    let mut replacement = x.runtime.inner.sandboxes().remove(0);
    x.runtime.inner.oob_delete(&replacement.sandbox).unwrap();
    replacement.sandbox.id = Some(SandboxId::new("sbx-replacement").unwrap());
    replacement.phase = SandboxPhase::Stopped;
    x.runtime.inner.oob_add(replacement);
    x.runtime.release(M::Stop, Some(&key));
    x.passes(&h, QueueKey::Agent(a), 5).await;
    assert!(x.runtime.entered(M::Start).is_empty(), "never started");
}

// contract: RTM-011 (a Start reads its exact sandbox as the last await before the by-name call:
// one that takes the name while the permit's own reads run is never started)
#[tokio::test]
async fn rtm_011_a_start_rereads_its_sandbox_after_the_permit() {
    use fort_store::types::{RestartMode, RestartRequest};
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sbx = x.live(a).await;
    let key = format!("{}/{}", sbx.workspace.as_str(), sbx.name.as_str());
    let on_key = |m| x.runtime.entered(m).iter().filter(|k| **k == key).count();
    x.runtime.block(M::Stop, Some(&key));
    let restart = RestartRequest {
        mode: RestartMode::InPlace,
        request_id: OpId::from_random([5; 16]),
    };
    x.force(a, AgentStatus::Running, "", Some(restart)).await;
    support::exec::within(support::exec::FIVE_S, "the Stop sent", async || {
        on_key(M::Stop) > 0
    })
    .await;
    // Once the Stop returns, the Start's permit reads the policy: that read is held.
    let reads = on_key(M::PolicyStatus);
    x.runtime.block(M::PolicyStatus, Some(&key));
    x.runtime.release(M::Stop, Some(&key));
    support::exec::within(support::exec::FIVE_S, "the permit's read", async || {
        on_key(M::PolicyStatus) > reads
    })
    .await;
    // Meanwhile another sandbox takes the name, like it in everything but its id (the permit's
    // own policy check passes it).
    let sref = support::faults::sref(&sbx);
    let other = SandboxId::new("sbx-other").unwrap();
    x.runtime.inner.oob_replace_id(&sref, other).unwrap();
    x.runtime.release(M::PolicyStatus, Some(&key));
    x.passes(&h, QueueKey::Agent(a), 5).await;
    assert_eq!(on_key(M::Start), 0, "never started");
}

// contract: RTM-011 (an attempted Start recovered after a restart is judged by its own sandbox:
// another that took the name, even running, is never its success)
#[tokio::test]
async fn rtm_011_a_recovered_start_is_never_settled_by_a_replacement() {
    use fort_store::types::OpState;
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sbx = x.live(a).await;
    let op = OpId::from_random([9; 16]);
    let start = NewRuntimeOp {
        id: op,
        kind: OpKind::StartSandbox,
        agent_id: Some(a),
        project_id: Some(agents[0].project_id),
        generation: Some(sbx.generation),
        target: sbx.name.as_str().to_owned(),
        payload_digest: [0; 32],
        now: support::at(0),
    };
    RuntimeOpRepo::issue(&*x.w.store, start).await.unwrap();
    RuntimeOpRepo::attempt(&*x.w.store, op).await.unwrap();
    x.prepare_restart(h).await;
    // While the daemon is down another sandbox (not Fort's) takes the name, running.
    let mut other = x.runtime.inner.sandboxes().remove(0);
    x.runtime.inner.oob_delete(&other.sandbox).unwrap();
    other.sandbox.id = Some(SandboxId::new("sbx-other").unwrap());
    other.labels.clear();
    x.runtime.inner.oob_add(other);
    x.connected_durable().await;
    let h = x.spawn();
    let state = async || {
        RuntimeOpRepo::get(&*x.w.store, op)
            .await
            .unwrap()
            .unwrap()
            .state
    };
    x.until(&h, QueueKey::Agent(a), "the Start settled", async || {
        state().await != OpState::Issued
    })
    .await;
    assert_eq!(state().await, OpState::Abandoned, "never its success");
}
