//! The executor's gate-registry calls (design/06 §3.11 "Gate registry calls", R80) and the
//! approvals book's generation notice (APR-016).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::panic, clippy::too_many_lines, clippy::many_single_char_names)]

mod support;

use std::time::Duration;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody};
use fort_core::runtime::PolicyLoadStatus;
use fort_core::{BundleHash, Generation};
use fort_reconciler::QueueKey;
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{AgentStatus, OpKind, OpState};
use fort_testkit::RuntimeMethod as M;
use support::exec::{B1, Event, ExecWorld, FIVE_S, network_change, within};

const B2: BundleHash = BundleHash::from_bytes([2; 32]);

/// The position of the first event matching `f`.
fn at(events: &[Event], f: impl Fn(&Event) -> bool) -> usize {
    events
        .iter()
        .position(f)
        .unwrap_or_else(|| panic!("not found in {events:#?}"))
}

fn runtime(m: M) -> impl Fn(&Event) -> bool {
    move |e| matches!(e, Event::Runtime { method, .. } if *method == m)
}

#[tokio::test]
async fn gate_registry_call_order() {
    // R80 and design/06 §3.11 "Gate registry calls": a test the M08e1a card names, with no CONTRACTS.md id.
    let x = ExecWorld::new();
    let a = x.agent().await;
    let h = x.spawn();
    x.status_is(&h, a.id, AgentStatus::Running).await;
    let g = Generation::FIRST;
    let sbx = x.live(a.id).await;
    // Create: stage (no sandbox yet) before the call, bind after the link, commit at Ready.
    let ev = x.log.all();
    let stage = at(
        &ev,
        |e| matches!(e, Event::Stage { sandbox: None, generation, bundle } if *generation == g && *bundle == B1),
    );
    let create = at(&ev, runtime(M::CreateAgent));
    let bind = at(
        &ev,
        |e| matches!(e, Event::Bind { sandbox, .. } if *sandbox == sbx.sandbox_id),
    );
    let commit = at(
        &ev,
        |e| matches!(e, Event::Commit { generation, bundle } if *generation == g && *bundle == B1),
    );
    assert!(stage < create && create < bind && bind < commit, "{ev:#?}");
    // Update: a network change from bundle B2.
    let before = x.log.all().len();
    x.apply_many(2, vec![network_change("worker")]).await;
    h.enqueue(QueueKey::Agent(a.id));
    within(FIVE_S, "the update sent", async || {
        x.log.write_methods().contains(&M::UpdatePolicy)
            && x.status(a.id).await == AgentStatus::Updating
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The revision has not loaded yet: the sandbox is Ready, but nothing is committed.
    let sref = fort_core::runtime::SandboxRef {
        workspace: sbx.workspace.clone(),
        name: sbx.name.clone(),
        id: Some(sbx.sandbox_id.clone()),
    };
    x.runtime
        .inner
        .set_policy_status(&sref, PolicyLoadStatus::Pending)
        .unwrap();
    x.passes(&h, QueueKey::Agent(a.id), 5).await;
    assert_eq!(x.status(a.id).await, AgentStatus::Updating);
    let pending: Vec<Event> = x.log.all().split_off(before);
    assert!(
        !pending.iter().any(|e| matches!(e, Event::Commit { .. })),
        "never a commit on Ready alone: {pending:#?}"
    );
    let stage = at(
        &pending,
        |e| matches!(e, Event::Stage { sandbox: Some(s), bundle, .. } if *s == sbx.sandbox_id && *bundle == B2),
    );
    let update = at(&pending, runtime(M::UpdatePolicy));
    assert!(
        stage < update,
        "stage with the live sandbox before the update: {pending:#?}"
    );
    // Loaded: recorded, staged again and committed under B2.
    x.runtime
        .inner
        .set_policy_status(&sref, PolicyLoadStatus::Loaded)
        .unwrap();
    x.status_is(&h, a.id, AgentStatus::Running).await;
    let tail: Vec<Event> = x.log.registry().into_iter().rev().take(2).collect();
    assert_eq!(
        tail,
        [
            Event::Commit {
                generation: g,
                bundle: B2
            },
            Event::Stage {
                generation: g,
                bundle: B2,
                sandbox: Some(sbx.sandbox_id.clone())
            },
        ]
    );
    let row = x.live(a.id).await;
    assert_eq!(
        (row.bundle_hash, row.hashes),
        (B2, support::hashes(1, 2)),
        "the loaded intent is recorded"
    );
    let update_op = x.log.op_of(M::UpdatePolicy);
    let op = RuntimeOpRepo::get(&*x.w.store, update_op).await.unwrap();
    assert_eq!(op.unwrap().state, OpState::Succeeded);
    let updated = x
        .bodies(StreamRef::Agent(a.id))
        .into_iter()
        .find_map(|b| match b {
            EntryBody::PolicyUpdated(p) => Some(p),
            _ => None,
        });
    assert_eq!(
        updated.unwrap().op_id,
        update_op,
        "the result names the update's op"
    );
    assert_eq!(x.log.write_methods(), [M::CreateAgent, M::UpdatePolicy]);
}

#[tokio::test]
async fn gate_registry_calls_on_recovery() {
    // R80 after a restart: a replayed create stages again before its call; a create settled by
    // name (past `op_resume_window`) is indexed and bound, never sent again. A restart
    // mid-update stages before the commit (`rtm_006_landed_update_is_not_sent_again`).
    for past_window in [false, true] {
        let mut x = ExecWorld::new();
        let a = x.agent().await;
        x.runtime
            .inner
            .fail_after_apply(M::CreateAgent, support::faults::unavailable(), 1);
        let h = x.spawn();
        h.enqueue(QueueKey::Agent(a.id));
        let create_op = support::faults::open_op(&x, OpKind::CreateSandbox, 1).await;
        if past_window {
            x.advance(Duration::from_hours(24));
        }
        let mark = x.log.all().len();
        let h = if past_window {
            x.restart_after_control_observed(h).await
        } else {
            x.restart_after_creating_registered(h, &create_op).await
        };
        x.running_at(&h, a.id, 1).await;
        let ev = x.log.all().split_off(mark);
        let sbx = x.live(a.id).await;
        let bind = at(
            &ev,
            |e| matches!(e, Event::Bind { sandbox, .. } if *sandbox == sbx.sandbox_id),
        );
        if past_window {
            assert!(!ev.iter().any(runtime(M::CreateAgent)), "{ev:#?}");
        } else {
            let stage = at(&ev, |e| matches!(e, Event::Stage { sandbox: None, .. }));
            let create = at(&ev, runtime(M::CreateAgent));
            assert!(stage < create && create < bind, "{ev:#?}");
        }
        let calls = if past_window { 1 } else { 2 };
        x.assert_inner_create_calls(&vec![create_op.id; calls]);
        let indexed = x.w.deps.sandbox_index.get(&sbx.sandbox_id);
        assert_eq!(indexed, Some((a.id, Generation::FIRST)));
        x.assert_original_create(a.id, sbx.last_op_id).await;
    }
}

#[tokio::test]
async fn apr_016_reconciler_notifies_book() {
    // contract: APR-016
    let x = ExecWorld::new();
    let a = x.agent().await;
    let h = x.spawn();
    x.status_is(&h, a.id, AgentStatus::Running).await;
    let first = x.live(a.id).await;
    // A static change: the sandbox is replaced by generation 2.
    x.apply(
        2,
        support::hashes(2, 1),
        AgentChange::Changed,
        vec![AgentSection::Static],
    )
    .await;
    x.running_at(&h, a.id, 2).await;
    let g2 = Generation::new(2).unwrap();
    let ev = x.log.registry();
    let notices: Vec<&Event> = ev
        .iter()
        .filter(|e| matches!(e, Event::Superseded(..)))
        .collect();
    assert_eq!(
        notices,
        [&Event::Superseded(a.id, Generation::FIRST)],
        "exactly once"
    );
    let commit = at(
        &ev,
        |e| matches!(e, Event::Commit { generation, bundle } if *generation == g2 && *bundle == B2),
    );
    let notice = at(&ev, |e| matches!(e, Event::Superseded(..)));
    let ended = at(&ev, |e| *e == Event::End(first.sandbox_id.clone()));
    assert!(
        ended < commit && commit < notice,
        "superseded after the new generation's commit: {ev:#?}"
    );
    assert_eq!(
        x.log.write_methods(),
        [M::CreateAgent, M::Stop, M::Delete, M::CreateAgent]
    );
    // Removal: the gate forgets the agent, so the book refuses what is pending for it.
    x.apply(3, support::hashes(2, 1), AgentChange::Removed, vec![])
        .await;
    x.status_is(&h, a.id, AgentStatus::Deleted).await;
    assert_eq!(x.log.registry().last(), Some(&Event::Remove(a.id)));
}
