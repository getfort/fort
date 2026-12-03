//! What keeps an orphan's discovery unfinished (design/06 §3.10; RTM-008, RTM-014): a sandbox
//! under another op's name, a delete only accepted, and the holds an orphan puts on its agent.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::time::Duration;

use fort_core::AgentId;
use fort_core::runtime::{OpId, SandboxPhase};
use fort_store::repos::RuntimeOpRepo as _;
use fort_testkit::RuntimeMethod;

mod support;

use support::adopt_world::{RESYNC, begin, phase, sandbox, sandbox_n};
use support::exec::{ExecWorld, within};
use support::faults::unavailable;

// contract: RTM-014 (gate 3 round 13: an open create defers only its own sandbox; one under
// the create's name with another op's `fort.io/op-id` is an orphan, stopped on discovery, not
// left running until the create is abandoned)
#[tokio::test(start_paused = true)]
async fn rtm_014_foreign_sandbox_under_open_create_stopped() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    begin(&x.w.store, a.id, OpId::from_random([5; 16])).await;
    // Another op's sandbox under the create's name: the create's settlement never links it.
    let other = [("fort.io/op-id", OpId::from_random([7; 16]).to_string())];
    x.runtime.inner.oob_add(sandbox(a.id, &other));
    let _h = x.spawn();
    within(
        Duration::from_secs(30),
        "the foreign sandbox stopped",
        async || {
            let target = |m| x.runtime.entered(m).iter().any(|t| t == "proj/orphan1");
            // Stopped, then deleted: the agent's bundle is active.
            target(RuntimeMethod::Stop) && target(RuntimeMethod::Delete)
        },
    )
    .await;
}

// contract: RTM-014 (an orphan delete answered `Accepted` keeps the sweep pending; a sandbox
// that is still there is deleted again)
#[tokio::test(start_paused = true)]
async fn rtm_014_accepted_delete_observed() {
    let x = ExecWorld::new();
    x.agent().await; // an active bundle: orphans are deleted
    let orphan = sandbox(AgentId::from_ulid(ulid::Ulid::from_parts(7, 1)), &[]);
    x.runtime.inner.oob_add(orphan);
    x.runtime.accept_deletes("proj/orphan1");
    let _h = x.spawn();
    within(RESYNC, "the delete accepted", async || {
        x.runtime
            .entered(RuntimeMethod::Delete)
            .iter()
            .any(|t| t == "proj/orphan1")
    })
    .await;
    // The accepted delete never finishes: the sandbox is back, deletes complete again.
    x.runtime.finish_deletes();
    x.runtime.inner.oob_add(sandbox(
        AgentId::from_ulid(ulid::Ulid::from_parts(7, 1)),
        &[],
    ));
    within(RESYNC, "deleted again", async || {
        phase(&x.runtime.inner).is_none()
    })
    .await;
    assert!(x.w.store.open_ops().await.unwrap().is_empty());
}

fn stray(n: u128) -> AgentId {
    AgentId::from_ulid(ulid::Ulid::from_parts(7, n))
}

fn stops(x: &ExecWorld) -> Vec<String> {
    x.runtime.entered(RuntimeMethod::Stop)
}

// contract: RTM-014 (one orphan's Stop, answer held, never delays another's: every orphan is
// its own task over its own discovery)
#[tokio::test(start_paused = true)]
async fn rtm_014_second_orphan_stopped_while_first_stop_held() {
    let x = ExecWorld::new();
    x.runtime.inner.oob_add(sandbox_n(1, stray(1), &[]));
    x.runtime.inner.oob_add(sandbox_n(2, stray(2), &[]));
    x.runtime.hold_stop_answers(true);
    let _h = x.spawn();
    within(RESYNC, "both orphans' Stops are in flight", async || {
        let s = stops(&x);
        s.iter().any(|t| t == "proj/orphan1") && s.iter().any(|t| t == "proj/orphan2")
    })
    .await;
    x.runtime.hold_stop_answers(false);
}

// contract: RTM-014 (an orphan's Stop that fails is retried: its discovery stays unacknowledged
// until the sandbox is observed down, so a Stop that did not take effect is never forgotten)
#[tokio::test(start_paused = true)]
async fn rtm_014_failed_quarantine_stop_is_retried_until_the_orphan_is_down() {
    let x = ExecWorld::new();
    x.runtime.inner.oob_add(sandbox(stray(1), &[]));
    x.runtime
        .inner
        .fail_next(RuntimeMethod::Stop, unavailable(), 2);
    let _h = x.spawn();
    within(RESYNC, "stopped after two failures", async || {
        phase(&x.runtime.inner) == Some(SandboxPhase::Stopped)
    })
    .await;
    assert!(stops(&x).len() >= 3, "{:?}", stops(&x));
    assert!(
        x.w.store
            .open_ops()
            .await
            .unwrap()
            .iter()
            .all(|o| o.kind != fort_store::types::OpKind::StopSandbox || o.agent_id.is_some())
    );
}

// contract: RTM-008 (an agent's creates wait while an orphan of it is up, and go on once it is
// observed down, not on the acknowledgement alone)
#[tokio::test(start_paused = true)]
async fn rtm_008_no_create_beside_a_running_orphan_until_it_is_down() {
    let x = ExecWorld::new();
    let a = x.agent().await;
    // An orphan of the agent's that cannot be stopped.
    x.runtime.inner.oob_add(sandbox(a.id, &[]));
    x.runtime
        .inner
        .fail_next(RuntimeMethod::Stop, unavailable(), u32::MAX);
    let _h = x.spawn();
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(
        x.runtime.entered(RuntimeMethod::CreateAgent).is_empty(),
        "no create beside a running orphan of the agent"
    );
    // It goes down (an error phase stays): the hold ends and the create goes out.
    let s = x.runtime.inner.sandboxes()[0].sandbox.clone();
    let broken = fort_core::runtime::Condition {
        kind: "Ready".into(),
        status: "False".into(),
        reason: "Broken".into(),
        message: String::new(),
    };
    x.runtime.inner.oob_error(&s, broken).unwrap();
    within(RESYNC, "the create follows", async || {
        !x.runtime.entered(RuntimeMethod::CreateAgent).is_empty()
    })
    .await;
}

// contract: RTM-014 (a Stop that keeps failing writes a bounded number of journal rows: each
// failure waits twice as long as the last, up to five minutes)
#[tokio::test(start_paused = true)]
async fn rtm_014_a_persistently_failing_quarantine_writes_a_bounded_number_of_rows() {
    let x = ExecWorld::new();
    x.runtime.inner.oob_add(sandbox(stray(1), &[]));
    x.runtime
        .inner
        .fail_next(RuntimeMethod::Stop, unavailable(), u32::MAX);
    let _h = x.spawn();
    tokio::time::sleep(Duration::from_mins(2)).await;
    let rows = stops(&x).len();
    // 1 + 2 + 4 + 8 + 16 + 32 + 64 s of waits: at most seven or eight calls in two minutes.
    assert!((2..=9).contains(&rows), "{rows} Stop calls in 120 s");
}

// contract: RTM-014 (the wait after a failure is for that identity only: a relabelled sandbox
// is a fresh cause and is tried at once; another listing of the same identity is not)
#[tokio::test(start_paused = true)]
async fn rtm_014_only_a_changed_identity_is_not_held_back_by_an_old_wait() {
    let x = ExecWorld::new();
    let orphan = sandbox(stray(1), &[]);
    x.runtime.inner.oob_add(orphan.clone());
    x.runtime
        .inner
        .fail_next(RuntimeMethod::Stop, unavailable(), u32::MAX);
    let _h = x.spawn();
    // Long enough for the wait to have grown past ten seconds.
    tokio::time::sleep(Duration::from_secs(40)).await;
    // A changed listing of the same identity (here its policy) is no fresh cause: the wait,
    // 16 s or more by now, stands.
    let before = stops(&x).len();
    x.runtime
        .inner
        .oob_update_policy(&orphan.sandbox, "h2")
        .unwrap();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(stops(&x).len(), before, "the backoff stands");
    // A relabelled sandbox is another identity: a poll or two is all it needs.
    let mut relabelled = orphan;
    relabelled
        .labels
        .insert("fort.io/extra".to_owned(), "x".to_owned());
    x.runtime.inner.oob_add(relabelled);
    within(Duration::from_secs(5), "tried at once", async || {
        stops(&x).len() > before
    })
    .await;
}

// contract: RTM-014 (an open create defers only a sandbox its settlement can link: its own op id,
// its generation and its project's workspace; the same name and op id elsewhere is an orphan)
#[tokio::test(start_paused = true)]
async fn rtm_014_an_open_create_defers_only_its_own_workspace_and_generation() {
    for elsewhere in [true, false] {
        let x = ExecWorld::new();
        let a = x.agent().await;
        let op = OpId::from_random([5; 16]);
        begin(&x.w.store, a.id, op).await;
        let mut found = sandbox(a.id, &[("fort.io/op-id", op.to_string())]);
        if elsewhere {
            found.sandbox.workspace = fort_core::runtime::WorkspaceRef::new("elsewhere").unwrap();
        } else {
            found
                .labels
                .insert("fort.io/generation".to_owned(), "2".to_owned());
        }
        let key = format!("{}/orphan1", found.sandbox.workspace.as_str());
        x.runtime.inner.oob_add(found);
        let _h = x.spawn();
        within(Duration::from_secs(30), "quarantined", async || {
            x.runtime.entered(RuntimeMethod::Stop).contains(&key)
        })
        .await;
    }
}
