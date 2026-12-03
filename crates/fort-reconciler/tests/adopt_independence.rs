//! RTM-014's per-sandbox quarantine (design/06 §3.10): one orphan's held classification read,
//! probe lookup or live Delete never delays another orphan's Stop; a failed quarantine journal
//! write leaves the discovery unacknowledged; a Delete that keeps failing backs off.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use fort_core::AgentId;
use fort_core::runtime::SandboxPhase;
use fort_testkit::RuntimeMethod;
use support::adopt_world::{RESYNC, phase, sandbox, sandbox_n};
use support::exec::{ExecWorld, within};
use support::faults::{Step, unavailable};
use support::reads::Read;

fn stray(n: u128) -> AgentId {
    AgentId::from_ulid(ulid::Ulid::from_parts(7, n))
}

fn stopped(x: &ExecWorld, key: &str) -> bool {
    x.runtime
        .entered(RuntimeMethod::Stop)
        .iter()
        .any(|t| t == key)
}

// contract: RTM-014 (one orphan's held classification read or probe lookup never delays another
// orphan's Stop: each discovery is its own task)
#[tokio::test(start_paused = true)]
async fn rtm_014_orphan_quarantine_independent_per_sandbox() {
    // Classification: the first orphan's agent lookup is held.
    let x = ExecWorld::flaky();
    x.faults().reads.hold(Read::AgentId(stray(1)), true);
    x.runtime.inner.oob_add(sandbox_n(1, stray(1), &[]));
    x.runtime.inner.oob_add(sandbox_n(2, stray(2), &[]));
    let _h = x.spawn();
    within(RESYNC, "the second orphan stopped", async || {
        stopped(&x, "proj/orphan2")
    })
    .await;
    assert!(
        !stopped(&x, "proj/orphan1"),
        "the first is still classifying"
    );
    x.faults().reads.hold(Read::AgentId(stray(1)), false);
    // Probe lookup: the first orphan carries a probe label, and the probe runs are held.
    let mut x = ExecWorld::flaky();
    x.w.deps.probes = Arc::new(support::probes::Probes::new(
        x.flaky.as_ref().unwrap().clone(),
    ));
    x.faults().reads.hold(Read::Probes, true);
    let run = fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::from_parts(9, 9));
    let probe = [("fort.io/probe", run.to_string())];
    let mut labelled = sandbox_n(1, stray(1), &[]);
    labelled
        .labels
        .extend(probe.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));
    x.runtime.inner.oob_add(labelled);
    x.runtime.inner.oob_add(sandbox_n(2, stray(2), &[]));
    let _h = x.spawn();
    within(RESYNC, "the second orphan stopped", async || {
        stopped(&x, "proj/orphan2")
    })
    .await;
    assert!(!stopped(&x, "proj/orphan1"), "the first is still looked up");
    x.faults().reads.hold(Read::Probes, false);
}

// contract: RTM-014 (one orphan's Delete, its call held, never delays another orphan's Stop)
#[tokio::test(start_paused = true)]
async fn rtm_014_second_orphan_stopped_while_first_delete_held() {
    let x = ExecWorld::new();
    x.agent().await; // an active bundle: orphans are deleted
    x.runtime.block(RuntimeMethod::Delete, Some("proj/orphan1"));
    x.runtime.inner.oob_add(sandbox_n(1, stray(1), &[]));
    let _h = x.spawn();
    within(RESYNC, "the first orphan's Delete in flight", async || {
        x.runtime.waiting(RuntimeMethod::Delete) > 0
    })
    .await;
    x.runtime.inner.oob_add(sandbox_n(2, stray(2), &[]));
    within(RESYNC, "the second orphan stopped", async || {
        stopped(&x, "proj/orphan2")
    })
    .await;
    x.runtime
        .release(RuntimeMethod::Delete, Some("proj/orphan1"));
}

// contract: RTM-014 (a quarantine whose journal write fails sends nothing and leaves its
// discovery unacknowledged: the same listing, unchanged, is quarantined once the store recovers)
#[tokio::test(start_paused = true)]
async fn rtm_014_failed_quarantine_journal_leaves_the_discovery_unacked() {
    let x = ExecWorld::flaky();
    x.faults().fail_at(Step::Issue, 3);
    x.runtime.inner.oob_add(sandbox(stray(1), &[]));
    let _h = x.spawn();
    within(RESYNC, "the failed journal writes", async || {
        x.faults().pending(Step::Issue) == 0
    })
    .await;
    // Nothing changed in the listing, so only an unacknowledged discovery is handled again.
    within(RESYNC, "stopped once the store recovers", async || {
        phase(&x.runtime.inner) == Some(SandboxPhase::Stopped)
    })
    .await;
    assert!(stopped(&x, "proj/orphan1"));
}

// contract: RTM-014 (a Delete that keeps failing writes a bounded number of journal rows: each
// failure waits twice as long as the last, up to five minutes)
#[tokio::test(start_paused = true)]
async fn rtm_014_a_persistently_failing_orphan_delete_writes_a_bounded_number_of_rows() {
    let x = ExecWorld::new();
    x.agent().await; // an active bundle: orphans are deleted
    x.runtime.inner.oob_add(sandbox(stray(1), &[]));
    x.runtime
        .inner
        .fail_next(RuntimeMethod::Delete, unavailable(), u32::MAX);
    let _h = x.spawn();
    tokio::time::sleep(Duration::from_mins(2)).await;
    let rows = x.runtime.entered(RuntimeMethod::Delete).len();
    // 1 + 2 + 4 + 8 + 16 + 32 + 64 s of waits: at most seven or eight calls in two minutes.
    assert!((2..=9).contains(&rows), "{rows} Delete calls in 120 s");
}

// contract: RTM-014 (a Delete that is accepted but never completes is not re-sent every second:
// it backs off like a failed one, so it writes a bounded number of journal rows)
#[tokio::test(start_paused = true)]
async fn rtm_014_an_accepted_orphan_delete_that_never_completes_writes_a_bounded_number_of_rows() {
    let x = ExecWorld::new();
    x.agent().await; // an active bundle: orphans are deleted
    x.runtime.inner.oob_add(sandbox(stray(1), &[]));
    x.runtime.stall_deletes("proj/orphan1");
    let _h = x.spawn();
    tokio::time::sleep(Duration::from_mins(2)).await;
    let rows = x.runtime.entered(RuntimeMethod::Delete).len();
    assert!((2..=9).contains(&rows), "{rows} Delete calls in 120 s");
}
