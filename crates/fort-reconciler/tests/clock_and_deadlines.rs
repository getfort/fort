//! How the planner reads time (SPA-348): a clock that stepped back never resets the failure
//! count or stretches a deadline, a stop's deadline rides in `next_attempt_at` from the latest
//! Stop and ends with the stop, and a `creating` agent whose sandbox is confirmed gone takes
//! row 18 at once. Each test names its design/06 §3.5 rows.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing
)]

mod support;

use fort_core::SandboxId;
use fort_core::approval::StopScope;
use fort_core::runtime::{OpId, SandboxPhase};
use fort_reconciler::model::{DesiredAgent, Governance, ObservedAgent};
use fort_reconciler::plan::{Action, AgentPlan, Next, plan};
use fort_store::types::{AgentRecord, AgentStatus as S, Desired, RestartMode, RestartRequest};
use support::*;

/// One hour, in ms: far past the 60 s a start may sit ahead of `now` before it reads as a step
/// back of the clock.
const HOUR: i64 = 3_600_000;
/// `ready_timeout` in `cfg()`, in ms.
const READY: i64 = 300_000;

fn run_at(d: &DesiredAgent, o: &ObservedAgent, now_ms: i64) -> AgentPlan {
    plan(d, o, at(now_ms), &cfg())
}

fn kinds(p: &AgentPlan) -> Vec<String> {
    p.actions
        .iter()
        .map(|a| match a {
            Action::Ledger { kind, .. } => format!("ledger:{kind}"),
            other => format!("{other:?}")
                .split([' ', '{', '('])
                .next()
                .unwrap_or("")
                .to_owned(),
        })
        .collect()
}

fn next(p: &AgentPlan) -> Next {
    p.next.clone().expect("a transition")
}

fn with_phase(phase: SandboxPhase) -> ObservedAgent {
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = Some(runtime(phase));
    o
}

/// Mapped, but the runtime answered without it.
fn gone() -> ObservedAgent {
    let mut o = with_phase(SandboxPhase::Ready);
    o.runtime = None;
    o
}

fn no_sandbox() -> ObservedAgent {
    ready()
}

fn ungoverned(mut o: ObservedAgent) -> ObservedAgent {
    o.governance = Governance::Ungoverned;
    o
}

fn stopped_by_switch(r: AgentRecord) -> DesiredAgent {
    DesiredAgent::new(r, Some(StopScope::All), |_| None)
}

fn rec(status: S) -> AgentRecord {
    record(status, 1, hashes(1, 1))
}

/// The row as the executor writes it back after `n`.
fn written(mut r: AgentRecord, n: &Next, now_ms: i64) -> AgentRecord {
    r.status = n.status;
    n.reason.clone_into(&mut r.status_reason);
    r.failure_count = n.failure_count;
    r.failure_window_start = n.failure_window_start;
    r.next_attempt_at = n.next_attempt_at;
    r.updated_at = at(now_ms);
    r
}

#[test]
fn clock_back_failure_counts_in_window() {
    // row: 9 (a failed create), 18 (`live::lost` records failures the same way)
    for ahead in [HOUR, 30_000] {
        let mut r = rec(S::Creating);
        r.failure_count = 1;
        r.failure_window_start = Some(at(1_000 + ahead));
        let p = run_at(&desired(r), &with_phase(SandboxPhase::Error), 1_000);
        let n = next(&p);
        assert_eq!((n.status, n.reason), (S::Pending, "not_ready"), "{ahead}");
        assert_eq!(
            n.failure_count, 2,
            "a window starting {ahead} ms ahead counts the failure"
        );
        assert_eq!(
            n.failure_window_start,
            Some(at(1_000)),
            "and restarts at now"
        );
        assert_eq!(
            n.next_attempt_at,
            Some(at(1_000 + 10_000)),
            "second backoff"
        );
    }
    // A window in the past is kept as it was.
    let mut r = rec(S::Creating);
    r.failure_count = 1;
    r.failure_window_start = Some(at(500));
    let n = next(&run_at(
        &desired(r),
        &with_phase(SandboxPhase::Error),
        1_000,
    ));
    assert_eq!(
        (n.failure_count, n.failure_window_start),
        (2, Some(at(500)))
    );
}

#[test]
fn clock_back_create_deadline_expires() {
    // row: 9
    let mut o = with_phase(SandboxPhase::Provisioning);
    let r = rec(S::Creating);
    let mut sbx = sandbox_row(&r, hashes(1, 1));
    sbx.created_at = at(1_000 + HOUR);
    o.sandbox = Some(sbx.clone());
    let p = run_at(&desired(r.clone()), &o, 1_000);
    assert_eq!(kinds(&p), ["Delete"], "a large step back gives up once");
    let n = next(&p);
    assert_eq!(
        (n.status, n.reason, n.failure_count),
        (S::Pending, "not_ready", 1)
    );
    // A small step (NTP correction) is no time passed: still provisioning.
    sbx.created_at = at(1_000 + 30_000);
    o.sandbox = Some(sbx);
    assert_eq!(run_at(&desired(r), &o, 1_000), AgentPlan::default());
}

#[test]
fn clock_back_attempt_without_deadline_expires() {
    // row: 15 -> 18 (a restart attempt, and a released stop that never settles)
    for (status, phase) in [
        (S::Restarting, SandboxPhase::Starting),
        (S::Stopping, SandboxPhase::Stopping),
    ] {
        let mut r = rec(status);
        r.updated_at = at(1_000 + HOUR);
        let p = run_at(&desired(r.clone()), &with_phase(phase), 1_000);
        assert_eq!(kinds(&p), ["ledger:sandbox_lost", "Delete"], "{status:?}");
        let n = next(&p);
        assert_eq!(
            (n.status, n.reason),
            (S::Pending, "sandbox_lost"),
            "{status:?}"
        );
        r.updated_at = at(1_000 + 30_000);
        assert_eq!(
            run_at(&desired(r), &with_phase(phase), 1_000),
            AgentPlan::default(),
            "{status:?}: a small step still waits"
        );
    }
}

#[test]
fn stop_deadline_rides_in_next_attempt_at() {
    // row: 19 (first Stop, and a sandbox found already stopping), 29, 23 and 29's repeat
    let deadline = Some(at(1_000 + READY));
    let first = run_at(
        &stopped_by_switch(rec(S::Running)),
        &with_phase(SandboxPhase::Ready),
        1_000,
    );
    assert_eq!(kinds(&first), ["ledger:agent_stop_requested", "Stop"]);
    let n = next(&first);
    assert_eq!(
        (n.status, n.next_attempt_at),
        (S::Stopping, deadline),
        "row 19"
    );
    let p = run_at(
        &stopped_by_switch(rec(S::Running)),
        &with_phase(SandboxPhase::Stopping),
        1_000,
    );
    assert!(p.actions.is_empty(), "already stopping: no Stop");
    let n = next(&p);
    assert_eq!(
        (n.status, n.next_attempt_at),
        (S::Stopping, deadline),
        "row 19 settle"
    );
    let p = run_at(
        &desired(rec(S::Running)),
        &ungoverned(with_phase(SandboxPhase::Ready)),
        1_000,
    );
    assert_eq!(kinds(&p), ["ledger:runtime_ungoverned_stop", "Stop"]);
    let n = next(&p);
    assert_eq!(
        (n.status, n.next_attempt_at),
        (S::Stopping, deadline),
        "row 29"
    );

    // A repeated Stop restarts the deadline from itself.
    let mut stopping = rec(S::Stopping);
    stopping.next_attempt_at = Some(at(100_000));
    let p = run_at(
        &stopped_by_switch(stopping.clone()),
        &with_phase(SandboxPhase::Ready),
        200_000,
    );
    assert_eq!(kinds(&p), ["ledger:stop_violation_corrected", "Stop"]);
    assert_eq!(
        next(&p).next_attempt_at,
        Some(at(200_000 + READY)),
        "row 23"
    );
    let p = run_at(
        &desired(stopping),
        &ungoverned(with_phase(SandboxPhase::Ready)),
        200_000,
    );
    assert_eq!(kinds(&p), ["ledger:runtime_ungoverned_stop", "Stop"]);
    assert_eq!(
        next(&p).next_attempt_at,
        Some(at(200_000 + READY)),
        "row 29 repeat"
    );

    // Released with the sandbox still stopping, after an unrelated write to the row: row 18
    // just past the first Stop's deadline.
    let released = written(rec(S::Running), &next(&first), 250_000);
    let o = with_phase(SandboxPhase::Stopping);
    assert_eq!(
        run_at(&desired(released.clone()), &o, 1_000 + READY),
        AgentPlan::default(),
        "at the deadline: still waiting"
    );
    let p = run_at(&desired(released), &o, 1_000 + READY + 1);
    assert_eq!(kinds(&p), ["ledger:sandbox_lost", "Delete"], "row 15 -> 18");
    assert_eq!(next(&p).status, S::Pending);
}

#[test]
fn stop_deadline_ends_with_the_stop() {
    // row: 20 (settled, nothing left), 22 (gone, then a new generation), 24 (removed)
    let mut stopping = rec(S::Stopping);
    stopping.next_attempt_at = Some(at(1_000 + READY));
    let switched = || stopped_by_switch(stopping.clone());
    let released = || desired(stopping.clone());
    let cases: Vec<(&str, DesiredAgent, ObservedAgent, S)> = vec![
        (
            "settled under the stop",
            switched(),
            with_phase(SandboxPhase::Stopped),
            S::Stopped,
        ),
        (
            "settled, released",
            released(),
            with_phase(SandboxPhase::Stopped),
            S::Stopped,
        ),
        (
            "settled, ungoverned",
            released(),
            ungoverned(with_phase(SandboxPhase::Stopped)),
            S::Stopped,
        ),
        ("gone under the stop", switched(), gone(), S::Stopped),
        ("gone, released", released(), gone(), S::Stopped),
        (
            "nothing left under the stop",
            switched(),
            no_sandbox(),
            S::Stopped,
        ),
        (
            "nothing left, released",
            released(),
            no_sandbox(),
            S::Stopped,
        ),
        (
            "nothing left, ungoverned",
            released(),
            ungoverned(no_sandbox()),
            S::Stopped,
        ),
        (
            "removed",
            {
                let mut r = stopping.clone();
                r.desired = Desired::Absent;
                desired(r)
            },
            with_phase(SandboxPhase::Stopping),
            S::Deleting,
        ),
    ];
    for (what, d, o, want) in cases {
        let n = next(&run_at(&d, &o, 1_000));
        assert_eq!(n.status, want, "{what}");
        assert_eq!(
            n.next_attempt_at, None,
            "{what}: the stop's deadline is dropped"
        );
    }

    // A release after the stop ended creates at once: no deadline is waited out as a backoff.
    let n = next(&run_at(&released(), &no_sandbox(), 1_000));
    let stopped = written(stopping.clone(), &n, 1_000);
    let n = next(&run_at(&desired(stopped.clone()), &no_sandbox(), 2_000));
    assert_eq!((n.status, n.next_attempt_at), (S::Pending, None), "row 22");
    let pending = written(stopped, &n, 2_000);
    let p = run_at(&desired(pending), &no_sandbox(), 3_000);
    assert_eq!(kinds(&p), ["CreateAgent"]);

    // A `pending` agent's backoff survives a stop and a removal (§3.7).
    let mut pending = rec(S::Pending);
    pending.next_attempt_at = Some(at(61_000));
    let n = next(&run_at(
        &stopped_by_switch(pending.clone()),
        &no_sandbox(),
        1_000,
    ));
    assert_eq!(
        (n.status, n.next_attempt_at),
        (S::Stopped, Some(at(61_000))),
        "row 4"
    );
    pending.desired = Desired::Absent;
    let n = next(&run_at(
        &desired(pending),
        &with_phase(SandboxPhase::Stopped),
        1_000,
    ));
    assert_eq!(
        (n.status, n.next_attempt_at),
        (S::Deleting, Some(at(61_000))),
        "row 24"
    );
}

#[test]
fn creating_gone_sandbox_is_row_18_at_once() {
    // row: 18
    let p = run_at(&desired(rec(S::Creating)), &gone(), 1_000);
    assert_eq!(
        kinds(&p),
        ["ledger:sandbox_lost", "Delete"],
        "well inside ready_timeout"
    );
    let n = next(&p);
    assert_eq!((n.status, n.reason), (S::Pending, "sandbox_lost"));
    assert_eq!(n.failure_count, 1, "the failure counts");
    assert_eq!(n.next_attempt_at, Some(at(1_000 + 5_000)), "with backoff");
    assert!(!n.restart_consumed);

    // The replacement satisfies a restart request.
    let mut r = rec(S::Creating);
    r.restart_request = Some(RestartRequest {
        mode: RestartMode::InPlace,
        request_id: OpId::from_random([3; 16]),
    });
    assert!(next(&run_at(&desired(r), &gone(), 1_000)).restart_consumed);

    // At the recreate limit in the window: crashed.
    let mut r = rec(S::Creating);
    r.failure_count = 5;
    r.failure_window_start = Some(at(0));
    let n = next(&run_at(&desired(r), &gone(), 1_000));
    assert_eq!((n.status, n.next_attempt_at), (S::Crashed, None));

    // A reused name is never named to the runtime: the mapping is forgotten instead.
    let mut o = gone();
    o.name_reused = Some(SandboxId::new("sbx-2").unwrap());
    let p = run_at(&desired(rec(S::Creating)), &o, 1_000);
    assert_eq!(kinds(&p), ["ledger:sandbox_lost", "ForgetSandbox"]);
    assert_eq!(next(&p).status, S::Pending);
}
