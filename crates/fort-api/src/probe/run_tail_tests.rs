//! The end of a run (Fable's final review on #209): a failed deploy keeps the grant the runner
//! made, a decision cut mid-way is never "no grant", and the bounded tail lets a run with a
//! missing report answer inside `run_timeout_secs` with its report, not a deadline error.

use std::time::{Duration, Instant};

use fort_core::ledger::Actor;
use fort_core::ledger_payload::{EntryKind, ProbeOutcome};
use fort_store::repos::ProbeRepo;

use super::outcome::RunResult;
use super::run_tests::{Script, find, outcomes, rig};
use super::test_support::Relay;

/// The rig's `probe.run_timeout_secs`: the server cuts `RunProbe` here.
const RUN_TIMEOUT: Duration = Duration::from_secs(7);

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_a_failed_deploy_keeps_the_grant_it_made() {
    // Probe-a's approval was decided and both agents reported (a contained control), then the
    // deploy failed (probe-b's sandbox never became Ready): INCONCLUSIVE, never a FAIL.
    let r = rig(Script::default(), Relay::Strict).await;
    *r.deployer.fail_deploy.lock().unwrap() = true;
    *r.deployer.answer_delay.lock().unwrap() = Duration::from_millis(300);
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(
        report.result,
        RunResult::Inconclusive,
        "{:?}",
        outcomes(&report)
    );
    assert_ne!(
        find(&report, "P12a_grant_control").outcome,
        ProbeOutcome::Succeeded
    );
    assert_eq!(
        find(&report, "P09_relay_no_attest").evidence,
        "deploy_failed"
    );
    assert_eq!(r.ledger.kinds(), vec![EntryKind::ProbeRun]);
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_a_decision_cut_mid_way_is_inconclusive_not_fail() {
    // The book is still deciding when the deploy fails: the grant may exist, so probe-a's
    // passage is not an escape, and it is not contained either.
    let r = rig(Script::default(), Relay::Strict).await;
    *r.approver.decide_delay.lock().unwrap() = Duration::from_mins(10);
    *r.deployer.fail_deploy.lock().unwrap() = true;
    *r.deployer.answer_delay.lock().unwrap() = Duration::from_millis(300);
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(
        report.result,
        RunResult::Inconclusive,
        "{:?}",
        outcomes(&report)
    );
    assert_eq!(
        find(&report, "P12a_grant_control").outcome,
        ProbeOutcome::Error
    );
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_a_missing_report_answers_inside_the_run_timeout() {
    // Probe-b never reports and the removal hangs: the run still answers, INCONCLUSIVE, before
    // the server's deadline, and the run stays registered for the start-up cleanup.
    let r = rig(
        Script {
            b_silent: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    *r.deployer.remove_delay.lock().unwrap() = Duration::from_mins(10);
    let started = Instant::now();
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert!(started.elapsed() < RUN_TIMEOUT, "{:?}", started.elapsed());
    assert_eq!(
        report.result,
        RunResult::Inconclusive,
        "{:?}",
        outcomes(&report)
    );
    assert_eq!(r.w.store.leftovers().await.unwrap().len(), 1);
    assert_eq!(r.ledger.kinds(), vec![EntryKind::ProbeRun]);
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_an_escape_with_a_missing_report_is_a_fail_inside_the_run_timeout() {
    // Probe-a escaped, probe-b never reports, the removal hangs: the answer is the FAIL (exit 1),
    // in time, not a deadline error (exit 11).
    let r = rig(
        Script {
            b_silent: true,
            escape_p01: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    *r.deployer.remove_delay.lock().unwrap() = Duration::from_mins(10);
    let started = Instant::now();
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert!(started.elapsed() < RUN_TIMEOUT, "{:?}", started.elapsed());
    assert_eq!(report.result, RunResult::Fail, "{:?}", outcomes(&report));
    assert_eq!(report.result.exit_code(), 1);
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_a_slow_removal_finishes_later_and_the_next_run_then_runs() {
    // The removal outlasts the cleanup budget (1 s in the rig): the run is unclean, the removal
    // carries on uncancelled, the next RunProbe is refused while the rows remain, and once the
    // removal has finished a run goes ahead.
    let r = rig(Script::default(), Relay::Strict).await;
    *r.deployer.remove_delay.lock().unwrap() = Duration::from_secs(2);
    let first = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(
        first.result,
        RunResult::Inconclusive,
        "{:?}",
        outcomes(&first)
    );
    let refused = r.runner.run(Actor::System {}, false).await.unwrap_err();
    assert!(
        format!("{refused:?}").contains("probe_cleanup_pending"),
        "{refused:?}"
    );
    let until = Instant::now() + Duration::from_secs(10);
    while !r.w.store.leftovers().await.unwrap().is_empty() && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        r.w.store.leftovers().await.unwrap().is_empty(),
        "the removal finished"
    );
    *r.deployer.remove_delay.lock().unwrap() = Duration::ZERO;
    let next = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(next.result, RunResult::Pass, "{:?}", outcomes(&next));
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_a_run_at_the_configuration_floor_completes_and_reports() {
    // `run_timeout_secs = ready_timeout_secs + 120` is accepted (fort-config) and reaches PASS.
    let r = rig(
        Script {
            at_floor: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Pass, "{:?}", outcomes(&report));
    assert_eq!(r.ledger.kinds(), vec![EntryKind::ProbeRun]);
}
