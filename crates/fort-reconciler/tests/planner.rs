//! The planner's contract tests (design/06 §3.5, §3.11, §7.2) and the rows the plan names.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

mod support;

use fort_core::approval::StopScope;
use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use fort_core::{Generation, TimestampMs};
use fort_reconciler::model::{AuthExit, DesiredAgent, Governance, ObservedAgent, Readiness};
use fort_reconciler::plan::{Action, AgentPlan, converged as is_converged, plan};
use fort_store::types::{AgentStatus as S, RestartMode, RestartRequest};
use support::*;

fn run(d: &DesiredAgent, o: &ObservedAgent) -> AgentPlan {
    plan(d, o, at(1_000), &cfg())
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

fn status(p: &AgentPlan) -> Option<S> {
    p.next.as_ref().map(|n| n.status)
}

#[test]
fn rtm_002_converged_plans_no_writes_pure() {
    // contract: RTM-002
    let (d, o) = converged(hashes(1, 1));
    assert!(is_converged(&d, &o));
    for _ in 0..3 {
        assert_eq!(run(&d, &o), AgentPlan::default(), "no write, no transition");
    }
}

#[test]
fn rtm_002_other_agent_change_no_writes() {
    // contract: RTM-002
    // Agent A's row and sandbox are untouched by an apply that changed only agent B.
    let (d, o) = converged(hashes(1, 1));
    let before = d.record.bundle_hash;
    let p = run(&d, &o);
    assert!(!p.writes() && p.next.is_none());
    assert_eq!(d.record.bundle_hash, before);
}

#[test]
fn rtm_013_network_change_updates_in_place() {
    // contract: RTM-013
    let (_, o) = converged(hashes(1, 1));
    let d = desired(record(S::Running, 1, hashes(1, 2)));
    let p = run(&d, &o);
    assert_eq!(
        kinds(&p),
        ["ledger:policy_update_requested", "UpdatePolicy"]
    );
    assert!(p.actions.contains(&Action::UpdatePolicy {
        expected_resource_version: 7
    }));
    assert_eq!(status(&p), Some(S::Updating));
    assert!(
        !p.actions
            .iter()
            .any(|a| matches!(a, Action::CreateAgent { .. })),
        "generation unchanged"
    );
}

#[test]
fn rtm_013_static_change_recreates() {
    // contract: RTM-013
    let (_, o) = converged(hashes(1, 1));
    let d = desired(record(S::Running, 1, hashes(2, 1)));
    let p = run(&d, &o);
    assert_eq!(kinds(&p), ["ledger:redeploy_requested", "Stop", "Delete"]);
    assert_eq!(status(&p), Some(S::Deleting));
    // The sandbox is gone: pending, then a create of generation 2 with no live row.
    let gone = ObservedAgent {
        sandbox: None,
        runtime: None,
        policy: None,
        ..ready()
    };
    let p = run(&desired(record(S::Deleting, 1, hashes(2, 1))), &gone);
    assert_eq!(status(&p), Some(S::Pending));
    let p = run(&desired(record(S::Pending, 1, hashes(2, 1))), &gone);
    assert_eq!(
        p.actions,
        [Action::CreateAgent {
            generation: Generation::new(2).unwrap()
        }]
    );
}

#[test]
fn rtm_015_crash_loop_limit() {
    // contract: RTM-015
    let (_, mut o) = converged(hashes(1, 1));
    let d = desired(record(S::Restarting, 1, hashes(1, 1)));
    let mut rt = runtime(SandboxPhase::Starting);
    rt.restart_count = 9;
    o.runtime = Some(rt.clone());
    assert_eq!(
        run(&d, &o),
        AgentPlan::default(),
        "9 restarts: still restarting"
    );
    rt.restart_count = 10;
    o.runtime = Some(rt);
    let p = run(&d, &o);
    assert_eq!(kinds(&p), ["ledger:agent_crash_loop", "Stop"]);
    assert_eq!(status(&p), Some(S::Crashed));
    assert!(
        !p.actions
            .iter()
            .any(|a| matches!(a, Action::CreateAgent { .. } | Action::Delete))
    );
}

#[test]
fn state_26_failed_waits_without_restart_or_reset() {
    let d = desired(record(S::Failed, 1, hashes(1, 1)));
    assert_eq!(run(&d, &ready()), AgentPlan::default());
    let mut r = record(S::Failed, 1, hashes(1, 1));
    r.failure_count = 4;
    r.restart_request = Some(RestartRequest {
        mode: RestartMode::Recreate,
        request_id: fort_core::runtime::OpId::from_random([2; 16]),
    });
    let p = run(&desired(r), &ready());
    let next = p.next.unwrap();
    assert_eq!(
        (next.status, next.failure_count, next.restart_consumed),
        (S::Pending, 0, true)
    );
}

#[test]
fn state_26_restart_from_crashed_recreates() {
    // crashed with its stopped sandbox, reset to pending by RestartAgent: delete, then create.
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = Some(runtime(SandboxPhase::Stopped));
    let p = run(&desired(record(S::Pending, 1, hashes(1, 1))), &o);
    assert_eq!(
        (kinds(&p), status(&p)),
        (vec!["Delete".to_owned()], Some(S::Deleting))
    );
    // failed with its last-known-good sandbox still running: stop first.
    o.runtime = Some(runtime(SandboxPhase::Ready));
    let p = run(&desired(record(S::Pending, 1, hashes(1, 1))), &o);
    assert_eq!(kinds(&p), ["Stop", "Delete"]);
}

#[test]
fn state_stop_survives_readiness_read_failures() {
    // contract: STP-006
    let (_, mut o) = converged(hashes(1, 1));
    o.readiness = Readiness::Unknown;
    o.runtime = None;
    o.policy = None;
    let mut r = record(S::Running, 1, hashes(1, 1));
    r.spec_json = "not json".to_owned();
    let d = DesiredAgent::new(r, Some(StopScope::All), |_| None);
    assert!(d.intent.is_none());
    let p = run(&d, &o);
    assert_eq!(kinds(&p), ["ledger:agent_stop_requested", "Stop"]);
}

#[test]
fn state_stop_survives_runtime_info_failure() {
    let (d, mut o) = converged(hashes(1, 1));
    o.governance = Governance::Unknown;
    assert_eq!(
        run(&d, &o),
        AgentPlan::default(),
        "row 29 is not guessed, nothing permissive"
    );
    let stopped = DesiredAgent::new(d.record.clone(), Some(StopScope::All), |_| None);
    assert_eq!(
        kinds(&run(&stopped, &o)),
        ["ledger:agent_stop_requested", "Stop"]
    );
}

#[test]
fn state_ungoverned_stops_despite_other_read_failures() {
    let (d, mut o) = converged(hashes(1, 1));
    o.governance = Governance::Ungoverned;
    o.readiness = Readiness::Unknown;
    let p = run(&d, &o);
    assert_eq!(
        (kinds(&p), status(&p)),
        (
            vec![
                "ledger:runtime_ungoverned_stop".to_owned(),
                "Stop".to_owned()
            ],
            Some(S::Stopping)
        )
    );
}

fn held() -> (DesiredAgent, ObservedAgent) {
    let (d, mut o) = converged(hashes(1, 1));
    let mut rt = runtime(SandboxPhase::Error);
    rt.conditions = vec![condition("ConfigurationReady", "ConfigurationPending")];
    o.runtime = Some(rt);
    (d, o)
}

#[test]
fn state_17b_held_while_degraded() {
    let (d, mut o) = held();
    o.extension_auth.degraded = true;
    o.extension_auth.held_since = Some(at(0));
    assert_eq!(
        run(&d, &o),
        AgentPlan::default(),
        "no start, no sandbox_lost"
    );
    o.extension_auth.degraded = false;
    o.extension_auth.exit = Some(AuthExit {
        confirmed: true,
        at: at(500),
    });
    let p = run(&d, &o);
    assert_eq!(
        kinds(&p),
        ["ledger:sandbox_restart_after_gateway", "Stop", "Start"]
    );
    o.extension_auth.restarted_this_outage = true;
    assert_eq!(
        run(&d, &o),
        AgentPlan::default(),
        "once per sandbox per outage"
    );
}

#[test]
fn state_17b_stop_wins() {
    // contract: STP-006
    let (d, mut o) = held();
    o.extension_auth.exit = Some(AuthExit {
        confirmed: true,
        at: at(500),
    });
    let stopped = DesiredAgent::new(d.record, Some(StopScope::All), |_| None);
    let p = run(&stopped, &o);
    assert!(!p.actions.contains(&Action::Start), "row 19 wins");
}

#[test]
fn state_17b_quiet_exit_after_hold() {
    let (d, mut o) = held();
    o.extension_auth.exit = Some(AuthExit {
        confirmed: false,
        at: at(0),
    });
    o.extension_auth.held_since = Some(at(0));
    assert_eq!(
        run(&d, &o),
        AgentPlan::default(),
        "quiet exit needs an hour of hold"
    );
    let later = TimestampMs::from_millis(T0 + 3_600_001);
    let p = plan(&d, &o, later, &cfg());
    assert_eq!(
        kinds(&p),
        ["ledger:sandbox_restart_after_gateway", "Stop", "Start"]
    );
}

#[test]
fn probe_rows_ignored_by_planner() {
    let mut r = record(S::Pending, 0, hashes(1, 1));
    r.agent = agent_ref(1, "fort-probe");
    assert_eq!(run(&desired(r), &ready()), AgentPlan::default());
    let (d, mut o) = converged(hashes(1, 1));
    let mut rt = runtime(SandboxPhase::Ready);
    rt.labels
        .insert("fort.io/probe".to_owned(), "p1".to_owned());
    o.runtime = Some(rt);
    let removed = DesiredAgent {
        present: false,
        ..d
    };
    assert_eq!(
        run(&removed, &o),
        AgentPlan::default(),
        "a probe sandbox is never touched"
    );
}

#[test]
fn state_missing_provider_still_stops() {
    let (d, mut o) = converged(hashes(1, 1));
    o.providers_present = false;
    let stopped = DesiredAgent::new(d.record.clone(), Some(StopScope::All), |_| None);
    assert_eq!(
        kinds(&run(&stopped, &o)),
        ["ledger:agent_stop_requested", "Stop"]
    );
    let removed = DesiredAgent {
        present: false,
        ..d
    };
    assert_eq!(
        kinds(&run(&removed, &o)),
        ["ledger:agent_removal_requested", "Stop", "Delete"]
    );
}

#[test]
fn state_policy_loaded_is_required_for_convergence() {
    let (d, mut o) = converged(hashes(1, 1));
    o.policy = Some(policy(PolicyLoadStatus::Pending));
    assert!(!is_converged(&d, &o));
}

#[test]
fn state_gated_stop_without_runtime_read() {
    // contract: STP-006
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = None;
    o.readiness = Readiness::Unknown;
    let failed = DesiredAgent::new(
        record(S::Failed, 1, hashes(1, 1)),
        Some(StopScope::All),
        |_| None,
    );
    let p = run(&failed, &o);
    assert!(
        p.actions.contains(&Action::Stop) && p.next.is_none(),
        "stops, keeps failed: {p:?}"
    );
}

#[test]
fn state_17b_outside_an_outage_falls_to_row_18() {
    let (d, o) = held();
    let p = run(&d, &o);
    assert_eq!(
        kinds(&p),
        ["ledger:sandbox_lost", "Delete"],
        "no outage: not held"
    );
    let (d, mut o) = held();
    o.extension_auth.exit = Some(AuthExit {
        confirmed: true,
        at: at(0),
    });
    o.extension_auth.restarted_this_outage = true;
    assert_eq!(
        run(&d, &o),
        AgentPlan::default(),
        "within ready_timeout of the exit: held"
    );
    let later = TimestampMs::from_millis(T0 + 600_001);
    let p = plan(&d, &o, later, &cfg());
    assert_eq!(
        kinds(&p),
        ["ledger:sandbox_lost", "Delete"],
        "still in error afterwards: row 18"
    );
}

#[test]
fn state_18a_while_creating() {
    let (_, mut o) = converged(hashes(1, 1));
    let mut rt = runtime(SandboxPhase::Provisioning);
    rt.conditions = vec![condition("ConfigurationAdmission", "Rejected")];
    o.runtime = Some(rt);
    let p = run(&desired(record(S::Creating, 1, hashes(1, 1))), &o);
    assert_eq!(
        (kinds(&p), status(&p)),
        (
            vec!["ledger:sandbox_lost".to_owned(), "Delete".to_owned()],
            Some(S::Deleting)
        )
    );
}

#[test]
fn state_row_6_needs_the_recorded_policy() {
    let (_, mut o) = converged(hashes(1, 1));
    let mut other = policy(PolicyLoadStatus::Loaded);
    other.latest.policy_hash = "another-policy".to_owned();
    o.policy = Some(other);
    let p = run(&desired(record(S::Creating, 1, hashes(1, 1))), &o);
    assert_eq!(
        p,
        AgentPlan::default(),
        "a Ready sandbox with another loaded policy is not deployed"
    );
}
