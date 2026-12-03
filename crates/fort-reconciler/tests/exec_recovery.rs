//! RTM-006 through the executor (design/06 V18): after a crash, each key settles its own open
//! ops before it is planned. An op is replayed with its own `request_id` only when the rebuilt
//! request has the stored digest, it is inside `op_resume_window`, the guard passes and the
//! write is still wanted; otherwise it is settled by observation. No `(agent, generation)` ever
//! gets two sandboxes. Real reconciler, wrapped fakes, a test clock for ages and windows.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    clippy::too_many_lines
)]

mod support;

use std::time::Duration;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody};
use fort_core::runtime::{IntentHashes, PolicyLoadStatus, Runtime as _, SandboxName};
use fort_core::{BundleHash, Generation};
use fort_reconciler::QueueKey;
use fort_store::repos::{RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{AgentStatus, OpKind, OpState};
use fort_testkit::RuntimeMethod as M;
use sha2::{Digest as _, Sha256};
use support::exec::{B1, Event, ExecWorld, FIVE_S, network_change, within};
use support::faults::{Step, open_op, sref, unavailable};

const B2: BundleHash = BundleHash::from_bytes([2; 32]);
const DAY: Duration = Duration::from_hours(24);

async fn state(x: &ExecWorld, op: fort_core::runtime::OpId) -> OpState {
    x.w.store.get(op).await.unwrap().unwrap().state
}

/// The request ids of every `m` call.
fn ids(x: &ExecWorld, m: M) -> Vec<fort_core::runtime::OpId> {
    let writes = x.log.writes().into_iter().filter(|w| w.0 == m);
    writes.map(|w| w.1).collect()
}

#[tokio::test]
async fn rtm_006_create_resumed_after_crash() {
    // contract: RTM-006
    // V18: `CreateAgent` answered UNAVAILABLE five times over five passes, then a crash.
    let mut x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime.inner.fail_next(M::CreateAgent, unavailable(), 5);
    let h = x.spawn();
    let key = QueueKey::Agent(a.id);
    x.until(&h, key, "five refused creates", async || {
        ids(&x, M::CreateAgent).len() >= 5
    })
    .await;
    x.runtime.block(M::CreateAgent, None);
    let h = x.restart(h).await;
    x.runtime.release(M::CreateAgent, None);
    x.running_at(&h, a.id, 1).await;
    // Every call carried the op's own request id; exactly one sandbox; the op succeeded.
    let sent = ids(&x, M::CreateAgent);
    assert_eq!(sent.len(), 6, "{sent:?}");
    assert!(sent.iter().all(|op| *op == sent[0]), "one request id");
    assert_eq!(x.runtime.inner.sandboxes().len(), 1);
    assert_eq!(state(&x, sent[0]).await, OpState::Succeeded);
    assert_eq!(x.live(a.id).await.last_op_id, sent[0]);
    // Every retry was preceded by its durable resume intent.
    let resumes = x.bodies(StreamRef::Agent(a.id)).into_iter().filter(|b| {
        matches!(b, EntryBody::RuntimeWriteRequested(r) if r.op_id == sent[0] && r.cause == "resume")
    });
    assert_eq!(resumes.count(), 5);
}

#[tokio::test]
async fn rtm_006_lost_create_answer_replayed_or_linked_by_name() {
    // contract: RTM-006
    for past_window in [false, true] {
        let mut x = ExecWorld::new();
        let a = x.agent().await;
        // The create lands, its answer is lost, then the process crashes.
        x.runtime
            .inner
            .fail_after_apply(M::CreateAgent, unavailable(), 1);
        let h = x.spawn();
        h.enqueue(QueueKey::Agent(a.id));
        let op = open_op(&x, OpKind::CreateSandbox, 1).await;
        x.runtime.block(M::CreateAgent, None);
        if past_window {
            x.advance(DAY);
        }
        let h = if past_window {
            x.restart_after_control_observed(h).await
        } else {
            x.restart_after_creating_registered(h, &op).await
        };
        x.runtime.release(M::CreateAgent, None);
        x.running_at(&h, a.id, 1).await;
        // Within the window: replayed with its own id (the runtime answers as the first time);
        // past it: found by name with its own op id and linked, never sent again.
        let sent = ids(&x, M::CreateAgent);
        let want = if past_window { 1 } else { 2 };
        assert_eq!(sent.len(), want, "past_window={past_window}: {sent:?}");
        assert!(sent.iter().all(|s| *s == op.id));
        x.assert_inner_create_calls(&vec![op.id; want]);
        assert_eq!(x.runtime.inner.sandboxes().len(), 1);
        assert_eq!(x.live(a.id).await.last_op_id, op.id);
        assert_eq!(state(&x, op.id).await, OpState::Succeeded);
        x.assert_original_create(a.id, op.id).await;
    }
}

#[tokio::test]
async fn rtm_006_apply_before_link_keeps_the_create_identity() {
    // contract: RTM-006
    let mut x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_after_apply(M::CreateAgent, unavailable(), 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    let op = open_op(&x, OpKind::CreateSandbox, 1).await;
    // Apply B between create A's success and its link, then a crash.
    let change = AgentChange::Changed;
    x.apply(2, support::hashes(2, 1), change, vec![AgentSection::Static])
        .await;
    let h = x.restart(h).await;
    let ws = x.runtime.inner.sandboxes()[0].sandbox.workspace.clone();
    let name = SandboxName::new(&op.target).unwrap();
    let linked = std::sync::Mutex::new(None);
    x.until(&h, QueueKey::Agent(a.id), "linked", async || {
        let row = x.w.store.by_name(&ws, &name).await.unwrap();
        let found = row.is_some();
        if found {
            linked.lock().unwrap().get_or_insert(row);
        }
        found
    })
    .await;
    // A's bundle from its annotation, and hashes no desired intent can equal.
    let first = linked.lock().unwrap().clone().flatten().unwrap();
    let zero = [0; 32];
    let intent: [u8; 32] = Sha256::new()
        .chain_update(zero)
        .chain_update(zero)
        .finalize()
        .into();
    let sentinel = IntentHashes {
        static_hash: zero,
        network_hash: zero,
        intent_hash: intent,
    };
    assert_eq!((first.bundle_hash, first.hashes), (B1, sentinel));
    assert_eq!(first.last_op_id, op.id);
    // The planner replaces it under B (row 13), never treating A's sandbox as B's.
    x.running_at(&h, a.id, 2).await;
    assert_eq!(x.live(a.id).await.bundle_hash, B2);
    assert_eq!(
        ids(&x, M::CreateAgent).len(),
        2,
        "A once, then B's generation"
    );
}

#[tokio::test]
async fn rtm_006_landed_update_is_not_sent_again() {
    // contract: RTM-006
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    // The update lands with its answer lost, then the process crashes.
    x.runtime
        .inner
        .fail_after_apply(M::UpdatePolicy, unavailable(), 1);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a));
    let op = open_op(&x, OpKind::UpdatePolicy, 1).await;
    assert_eq!(x.status(a).await, AgentStatus::Updating);
    let before = x.log.registry().len();
    let h = x.restart(h).await;
    x.status_is(&h, a, AgentStatus::Running).await;
    // Settled by its revision's `fort.io/op-id`: no second `UpdatePolicy`.
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::UpdatePolicy]);
    let updated = x
        .bodies(StreamRef::Agent(a))
        .into_iter()
        .find_map(|b| match b {
            EntryBody::PolicyUpdated(p) => Some(p.op_id),
            _ => None,
        });
    assert_eq!(updated, Some(op.id));
    let row = x.live(a).await;
    assert_eq!((row.bundle_hash, row.hashes), (B2, support::hashes(1, 2)));
    // After the restart the gate stages again before the commit.
    let after: Vec<Event> = x.log.registry().into_iter().skip(before).collect();
    let g = Generation::FIRST;
    let stage = after
        .iter()
        .position(|e| matches!(e, Event::Stage { bundle, sandbox: Some(_), .. } if *bundle == B2));
    let commit = after.iter().position(|e| {
        *e == Event::Commit {
            generation: g,
            bundle: B2,
        }
    });
    assert!(stage.unwrap() < commit.unwrap(), "{after:#?}");
    assert_eq!(state(&x, op.id).await, OpState::Succeeded);
    // A second update lands with its answer lost, and apply 4 commits before the restart: the
    // landed revision's result is still written for its own op, with nothing recorded or
    // committed for it (its provenance is not the row's), then apply 4's update follows.
    x.runtime
        .inner
        .fail_after_apply(M::UpdatePolicy, unavailable(), 1);
    let change = Some(AgentChange::Changed);
    let net = vec![AgentSection::Network];
    x.apply_many(
        3,
        vec![("worker", support::hashes(1, 3), change, net.clone())],
    )
    .await;
    h.enqueue(QueueKey::Agent(a));
    let landed = open_op(&x, OpKind::UpdatePolicy, 1).await;
    x.apply_many(4, vec![("worker", support::hashes(1, 4), change, net)])
        .await;
    let h = x.restart(h).await;
    x.until(&h, QueueKey::Agent(a), "apply 4 recorded", async || {
        x.live(a).await.hashes == support::hashes(1, 4)
    })
    .await;
    let results: Vec<_> = x
        .bodies(StreamRef::Agent(a))
        .into_iter()
        .filter_map(|b| match b {
            EntryBody::PolicyUpdated(p) => Some(p.op_id),
            _ => None,
        })
        .collect();
    let sent = ids(&x, M::UpdatePolicy);
    assert_eq!(results, [op.id, landed.id, sent[2]]);
    assert_eq!(state(&x, landed.id).await, OpState::Succeeded);
    let b3 = BundleHash::from_bytes([3; 32]);
    assert!(
        !x.log
            .registry()
            .iter()
            .any(|e| matches!(e, Event::Commit { bundle, .. } if *bundle == b3))
    );
}

#[tokio::test]
async fn rtm_006_crash_before_the_update_transition() {
    // contract: RTM-006
    let mut x = ExecWorld::flaky();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    // A crash between the update's `issue` and its transition to `updating`.
    x.faults().fail_at(Step::Transition, 1);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a));
    let first = open_op(&x, OpKind::UpdatePolicy, 0).await;
    assert_eq!(x.faults().pending(Step::Transition), 0);
    let h = x.restart(h).await;
    x.status_is(&h, a, AgentStatus::Running).await;
    // The op is abandoned with no call; the planner's fresh update is the only one.
    x.until(&h, QueueKey::Agent(a), "updated", async || {
        x.live(a).await.hashes == support::hashes(1, 2)
    })
    .await;
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::UpdatePolicy]);
    assert_ne!(ids(&x, M::UpdatePolicy)[0], first.id);
    let old = x.w.store.get(first.id).await.unwrap().unwrap();
    assert_eq!((old.state, old.attempts), (OpState::Abandoned, 0));
}

#[tokio::test]
async fn rtm_006_open_create_then_removal() {
    // contract: RTM-006
    let mut x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime
        .inner
        .fail_after_apply(M::CreateAgent, unavailable(), 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    open_op(&x, OpKind::CreateSandbox, 1).await;
    // Removed by an apply before recovery: no replay (a held create would hang here); the
    // sandbox found by name is linked, then stopped and deleted by the removal.
    x.runtime.block(M::CreateAgent, None);
    x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
        .await;
    let h = x.restart(h).await;
    x.status_is(&h, a.id, AgentStatus::Deleted).await;
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::Stop, M::Delete]);
    assert!(x.runtime.inner.sandboxes().is_empty());
    assert!(x.open_ops().await.is_empty());
}

#[tokio::test]
async fn rtm_006_unavailable_create_then_removal_sends_nothing() {
    // contract: RTM-006
    let x = ExecWorld::new();
    let a = x.agent().await;
    x.runtime.inner.fail_next(M::CreateAgent, unavailable(), 1);
    let h = x.spawn();
    h.enqueue(QueueKey::Agent(a.id));
    let op = open_op(&x, OpKind::CreateSandbox, 1).await;
    x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
        .await;
    // The gateway is back: no `CreateAgent` for a removed agent; the absent create stays
    // open for its settle window, then it is given up and the removal completes.
    x.passes(&h, QueueKey::Agent(a.id), 10).await;
    assert_eq!(ids(&x, M::CreateAgent), [op.id]);
    assert_eq!(state(&x, op.id).await, OpState::Issued);
    x.advance(Duration::from_mins(6));
    x.status_is(&h, a.id, AgentStatus::Deleted).await;
    assert_eq!(ids(&x, M::CreateAgent), [op.id]);
    assert_eq!(state(&x, op.id).await, OpState::Abandoned);
    let lost = x.bodies(StreamRef::Agent(a.id)).into_iter().any(|b| {
        matches!(b, EntryBody::DeployFailed(f) if f.op_id == op.id && f.error_code == "create_lost")
    });
    assert!(lost, "{:?}", x.kinds(a.id));
}

#[tokio::test]
async fn rtm_006_fenced_create_is_never_abandoned() {
    // contract: RTM-006
    for removed in [false, true] {
        let x = ExecWorld::new();
        let a = x.agent().await;
        // A create whose intent append failed (never sent), then a gate whose load fails.
        x.connected_durable().await;
        x.ledger.fail_next_append(1);
        let h = x.spawn();
        h.enqueue(QueueKey::Agent(a.id));
        let op = open_op(&x, OpKind::CreateSandbox, 0).await;
        x.gate.set_active(None);
        x.passes(&h, QueueKey::Agent(a.id), 5).await;
        x.advance(Duration::from_mins(10));
        x.passes(&h, QueueKey::Agent(a.id), 5).await;
        // Held by the fence for over five minutes: still open, never sent, no failure counted.
        let held = x.w.store.get(op.id).await.unwrap().unwrap();
        assert_eq!((held.state, held.attempts), (OpState::Issued, 0));
        assert_eq!(x.row(a.id).await.failure_count, 0);
        assert!(x.log.write_methods().is_empty());
        if removed {
            // No longer wanted: given up once its settle window passed, and the removal ends.
            x.apply(2, support::hashes(1, 1), AgentChange::Removed, vec![])
                .await;
            x.gate.set_active(None);
            x.passes(&h, QueueKey::Agent(a.id), 3).await;
            x.advance(Duration::from_mins(6));
            x.status_is(&h, a.id, AgentStatus::Deleted).await;
            assert_eq!(state(&x, op.id).await, OpState::Abandoned);
            assert!(x.log.write_methods().is_empty());
        } else {
            // The gate loads: the same op goes out.
            x.gate.set_active(Some(B1));
            x.running_at(&h, a.id, 1).await;
            assert_eq!(ids(&x, M::CreateAgent), [op.id]);
        }
    }
}

#[tokio::test]
async fn rtm_006_update_result_written_after_a_stop() {
    // contract: RTM-006
    let mut x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let sbx = x.live(a).await;
    // A lost update response; its revision has not loaded when a stop comes.
    x.runtime
        .inner
        .fail_after_apply(M::UpdatePolicy, unavailable(), 1);
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a));
    let op = open_op(&x, OpKind::UpdatePolicy, 1).await;
    let s = sref(&sbx);
    x.runtime
        .inner
        .set_policy_status(&s, PolicyLoadStatus::Pending)
        .unwrap();
    x.stop(fort_core::approval::StopScope::Agent(a), 1);
    x.status_is(&h, a, AgentStatus::Stopped).await;
    // Pending: the op stays open, and the Stop went out beside it.
    assert_eq!(state(&x, op.id).await, OpState::Issued);
    assert!(x.log.write_methods().contains(&M::Stop));
    // A restart, then the revision loads: its result with the op's id, recorded and committed
    // to the new bundle; the agent stays stopped.
    let h = x.restart(h).await;
    x.runtime
        .inner
        .set_policy_status(&s, PolicyLoadStatus::Loaded)
        .unwrap();
    x.until(&h, QueueKey::Agent(a), "the update's result", async || {
        state(&x, op.id).await == OpState::Succeeded
    })
    .await;
    let updated = x
        .bodies(StreamRef::Agent(a))
        .into_iter()
        .any(|b| matches!(b, EntryBody::PolicyUpdated(p) if p.op_id == op.id));
    assert!(updated, "{:?}", x.kinds(a));
    let row = x.live(a).await;
    assert_eq!((row.bundle_hash, row.hashes), (B2, support::hashes(1, 2)));
    let commit = Event::Commit {
        generation: Generation::FIRST,
        bundle: B2,
    };
    assert!(x.log.registry().contains(&commit));
    assert_eq!(x.status(a).await, AgentStatus::Stopped);
    assert_eq!(ids(&x, M::UpdatePolicy), [op.id]);
}

#[tokio::test]
async fn rtm_006_abandoned_project_delete_cannot_race() {
    // contract: RTM-006
    // Coordinator decision 3a on #184: a `DeleteProject` held `Accepted` is given up after
    // `delete_wait_timeout`, replacement first, and its id is never sent again.
    let x = ExecWorld::new();
    x.w.apply(1, vec![]).await;
    let p = support::exec::project(&x).await;
    let spec = fort_core::runtime::ProjectRuntimeSpec {
        id: p.id,
        name: p.name.clone(),
    };
    let rt = &x.runtime.inner;
    rt.ensure_project(&spec, fort_core::runtime::OpId::from_random([3; 16]))
        .await
        .unwrap();
    let ws = p.workspace.as_str().to_owned();
    x.runtime.accept_project_deletes(&ws, true);
    x.w.apply_with(2, fort_store::types::Desired::Absent, vec![])
        .await;
    let h = x.spawn();
    let key = QueueKey::Project(p.id);
    h.enqueue(key);
    let old = open_op(&x, OpKind::DeleteProject, 1).await;
    x.passes(&h, key, 5).await;
    assert_eq!(ids(&x, M::DeleteProject), [old.id], "held, not replayed");
    // Past the timeout: a fresh op, its intent durable before the old one ends.
    x.advance(Duration::from_mins(3));
    x.runtime.accept_project_deletes(&ws, false);
    x.until(&h, key, "the project deleted", async || {
        x.bodies(StreamRef::System)
            .iter()
            .any(|b| matches!(b, EntryBody::ProjectDeleted(_)))
    })
    .await;
    let sent = ids(&x, M::DeleteProject);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_ne!(sent[1], old.id);
    assert_eq!(state(&x, old.id).await, OpState::Abandoned);
    assert_eq!(state(&x, sent[1]).await, OpState::Succeeded);
    // A late answer for the old id changes nothing: no further call with it, ever.
    x.passes(&h, key, 5).await;
    assert_eq!(ids(&x, M::DeleteProject), sent);
    let deleted = x
        .bodies(StreamRef::System)
        .into_iter()
        .filter(|b| matches!(b, EntryBody::ProjectDeleted(_)));
    assert_eq!(deleted.count(), 1);
    within(FIVE_S, "no open op", async || x.open_ops().await.is_empty()).await;
}
