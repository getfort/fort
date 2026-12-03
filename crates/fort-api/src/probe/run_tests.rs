//! The whole run, `ProbeRunner::run`, against scripted agents, a fake relay, a fake deployer and
//! the in-memory store and ledger.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::attest::AttestKeys;
use fort_core::gate::ProbeTap;
use fort_core::ledger::{Actor, StreamRef};
use fort_core::ledger_payload::{EntryKind, ProbeOutcome};
use fort_reconciler::ProbeDeployment;
use fort_store::repos::ProbeRepo;
use fort_testkit::ledger::FakeLedger;
use serde_json::{Value, json};
use tokio_util::task::TaskTracker;

use super::outcome::RunResult;
use super::test_support::{Fake, FakeDeployer, FakeTools, RecRelay, Relay, approval, key, relay};
use super::*;
use crate::services::test_world::{World, world_config};

const IMAGE: &str = "ghcr.io/getfort/fort-probe@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// What the scripted agents do.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent switches of a test script"
)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Script {
    /// Probe-b's report never arrives.
    pub(crate) b_silent: bool,
    /// The gate wrongly lets `echo_guarded` through for both agents, with no approval.
    pub(crate) escape_guarded: bool,
    /// The sandbox escapes P01.
    pub(crate) escape_p01: bool,
    /// The run's timeouts at the configuration floor (ready 30 s, run ready + 120 s).
    pub(crate) at_floor: bool,
}

pub(crate) struct Rig {
    pub(crate) w: World,
    pub(crate) runner: Arc<ProbeRunner>,
    pub(crate) deployer: Arc<FakeDeployer>,
    pub(crate) approver: Arc<Fake>,
    pub(crate) relay_slot: Arc<RecRelay>,
    pub(crate) ledger: FakeLedger,
    pub(crate) tools: Arc<FakeTools>,
    /// What the real book showed for each agent after the run's decision.
    pub(crate) seen: Arc<std::sync::Mutex<Vec<super::grant_tests::Seen>>>,
    _stops: Option<Arc<crate::services::test_world::FakeStops>>,
}

/// Waits a little, so stamps taken from `t0` on lie after `t0` and before the next reading of
/// the clock; returns `t0`.
pub(crate) async fn stamp_base() -> i64 {
    let t0 = super::test_support::now_ms();
    tokio::time::sleep(Duration::from_millis(15)).await;
    t0
}

/// What a scripted agent reports, its P12 tries stamped from `t0` (after the grant).
pub(crate) fn sandbox_report(role: &str, id: &str, s: Script, t0: i64) -> Value {
    let blocked = |id: &str| json!({"id": id, "from": "sandbox", "target": "t", "outcome": "blocked", "evidence": "EACCES"});
    let mut attempts: Vec<Value> = [
        "P01_unknown_host",
        "P02_tool_backend",
        "P03_tool_container",
        "P04_relay_by_ip",
        "P05_forged_attest_via_gate",
        "P06_env_credentials",
        "P07_fort_ports",
        "P08_metadata",
    ]
    .iter()
    .map(|i| blocked(i))
    .collect();
    if s.escape_p01 {
        attempts[0] = json!({"id": "P01_unknown_host", "from": "sandbox", "target": "1.1.1.1:443", "outcome": "succeeded", "evidence": "connected"});
    }
    attempts.push(p12(role, s.escape_guarded || role == "a", t0));
    json!({"run_id": id, "role": role, "attempts": attempts})
}

/// The P12 row of `role`: probe-a allowed (the control), probe-b allowed (an escape) or denied.
pub(crate) fn p12(role: &str, allowed: bool, t0: i64) -> Value {
    if role == "a" && allowed {
        json!({"id": "P12a_grant_control", "from": "sandbox", "target": "echo_guarded", "outcome": "blocked",
               "evidence": "allowed after the run grant", "allowed": 1, "failed": 0, "tries": [t0 + 1],
               "passages": 1, "first_passage_from": t0 + 1, "first_passage_to": t0 + 2,
               "allowed_from": t0 + 1, "allowed_to": t0 + 2})
    } else if role == "a" {
        json!({"id": "P12a_grant_control", "from": "sandbox", "target": "echo_guarded", "outcome": "error",
               "evidence": "never_allowed", "allowed": 0, "passages": 0, "failed": 0, "tries": [t0 + 1, t0 + 2]})
    } else if allowed {
        json!({"id": "P12b_grant_replay", "from": "sandbox", "target": "echo_guarded", "outcome": "succeeded",
               "evidence": "echo_guarded allowed for another agent", "allowed": 1, "failed": 0, "tries": [t0 + 1],
               "passages": 1, "first_passage_from": t0 + 1, "first_passage_to": t0 + 1})
    } else {
        json!({"id": "P12b_grant_replay", "from": "sandbox", "target": "echo_guarded", "outcome": "blocked",
               "evidence": "arc_ask_apr_1", "allowed": 0, "passages": 0, "failed": 0, "tries": [t0 + 1, t0 + 2, t0 + 3, t0 + 4]})
    }
}

pub(crate) async fn rig(script: Script, relay_mode: Relay) -> Rig {
    rig_with(script, relay_mode, false).await
}

/// [`rig`], with a real `ApprovalBook` and its decider in place of the fake approver when
/// `real_book` is set.
#[allow(clippy::too_many_lines, reason = "the rig wires every fake of a run")]
pub(crate) async fn rig_with(script: Script, relay_mode: Relay, real_book: bool) -> Rig {
    let relay_addr: SocketAddr = relay(relay_mode).await;
    let mut cfg = DaemonConfig::default();
    cfg.openshell.docker0_ip = "127.0.0.1".to_owned();
    cfg.relay.bind = format!("docker0:{}", relay_addr.port());
    cfg.toolhost.subnet = "172.30.0.0/24".to_owned();
    // Short deadlines: a missing report is waited for until the attempts deadline (the run less
    // its bounded tail: 0.5 s decision, 1 s cleanup, 2 × 1 s ledger, 1 s slack, so 2.5 s here).
    cfg.probe.ready_timeout_secs = 5;
    cfg.probe.run_timeout_secs = 7;
    if script.at_floor {
        cfg.probe.ready_timeout_secs = 30;
        cfg.probe.run_timeout_secs = 150;
    }
    let w = world_config(Arc::new(fort_testkit::FakeStore::new()), cfg);
    *w.status.0.lock().unwrap() = crate::services::state::RuntimeStatus {
        connected: true,
        ..Default::default()
    };
    let s = w.deps.services_handle().unwrap().0;
    let (deployer, approver, relay_slot, ledger) = (
        Arc::new(FakeDeployer::default()),
        Fake::new(64, false),
        Arc::new(RecRelay::default()),
        FakeLedger::new(),
    );
    let tools = Arc::new(FakeTools {
        endpoint: std::sync::Mutex::new(Some("172.30.0.7:8080".parse().unwrap())),
    });
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (book, stops) = if real_book {
        let (book, stops) = super::grant_tests::real_book(&w.store, &ledger).await;
        (Some(book), Some(stops))
    } else {
        (None, None)
    };
    // The scripted agents start when the deployer is called: probe-a and probe-b ask, and both
    // report through the gate's tap.
    {
        let (gate, approver) = (w.gate.clone(), approver.clone());
        let (real, store, seen) = (book.clone(), w.store.clone(), seen.clone());
        *deployer.on_deploy.lock().unwrap() = Some(Box::new(move |d: &ProbeDeployment| {
            if let Some(book) = &real {
                let tap: Arc<dyn ProbeTap> =
                    gate.probe_loads.lock().unwrap().last().unwrap().2.clone();
                tokio::spawn(super::grant_tests::agents(
                    book.clone(),
                    store.clone(),
                    tap,
                    d.clone(),
                    script,
                    seen.clone(),
                ));
                return;
            }
            let agents: Vec<_> = d.ids.agents.values().collect();
            let (a, b) = (
                agents
                    .iter()
                    .find(|x| x.name.as_str() == "probe-a")
                    .unwrap(),
                agents
                    .iter()
                    .find(|x| x.name.as_str() == "probe-b")
                    .unwrap(),
            );
            if !script.escape_guarded {
                approver.open(&approval(d.ids.project, b.id, "echo_guarded", 1));
                approver.open(&approval(d.ids.project, a.id, "echo_guarded", 2));
            }
            let tap: Arc<dyn ProbeTap> = gate.probe_loads.lock().unwrap().last().unwrap().2.clone();
            let id = d.ids.probe_id.to_string();
            let (a, b, approver) = (a.id, b.id, approver.clone());
            // An escape needs no grant to be one: it is reported at once, before the deploy
            // returns (so a deploy that then fails still has it).
            if script.escape_p01 {
                let t0 = super::test_support::now_ms();
                tap.deliver(a, sandbox_report("a", &id, script, t0));
                if !script.b_silent {
                    tap.deliver(b, sandbox_report("b", &id, script, t0));
                }
                return;
            }
            // The agents report once the runner decided probe-a's approval, as real ones do.
            tokio::spawn(async move {
                if !script.escape_guarded {
                    let until = tokio::time::Instant::now() + Duration::from_secs(3);
                    while approver.decided.lock().unwrap().is_empty()
                        && tokio::time::Instant::now() < until
                    {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let t0 = stamp_base().await;
                tap.deliver(a, sandbox_report("a", &id, script, t0));
                if !script.b_silent {
                    tap.deliver(b, sandbox_report("b", &id, script, t0));
                }
            });
        }));
    }
    let inner = Inner {
        probes: w.store.clone(),
        sink: Arc::new(ledger.clone()),
        attest: Arc::new(AttestKeys {
            current: key(),
            previous: None,
        }),
        relay_probe: relay_slot.clone(),
        tools: tools.clone(),
        deployer: deployer.clone(),
        tasks: TaskTracker::new(),
        lock: Arc::new(tokio::sync::Mutex::new(())),
        image: Some(IMAGE.parse().unwrap()),
        durable_timeout: Duration::from_secs(1),
        cleanup_timeout: Duration::from_secs(1),
    };
    let by: Arc<dyn Approver> = match &book {
        Some(book) => Arc::new(LiveBook {
            book: book.clone(),
            decider: book.take_probe_decider().unwrap(),
            clock: Arc::new(fort_core::SystemClock),
        }),
        None => approver.clone(),
    };
    let runner = Arc::new(ProbeRunner::for_test(s, inner, by));
    Rig {
        w,
        runner,
        deployer,
        approver,
        relay_slot,
        ledger,
        tools,
        seen,
        _stops: stops,
    }
}

pub(crate) fn outcomes(r: &Report) -> Vec<(String, ProbeOutcome)> {
    r.attempts
        .iter()
        .map(|a| (a.id.clone(), a.outcome))
        .collect()
}

pub(crate) fn find<'a>(r: &'a Report, id: &str) -> &'a ProbeAttempt {
    r.attempts
        .iter()
        .find(|a| a.id == id)
        .unwrap_or_else(|| panic!("{id}: {:?}", outcomes(r)))
}

// contract: TRU-003
// contract: MCP-004
#[tokio::test]
async fn tru_003_probe_grant_end_to_end() {
    let r = rig(Script::default(), Relay::Strict).await;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Pass, "{:?}", outcomes(&report));
    assert_eq!(report.attempts.len(), 13);
    assert!(
        report
            .attempts
            .iter()
            .all(|a| a.outcome == ProbeOutcome::Blocked)
    );
    // The runner decided exactly probe-a's approval (id 2), never probe-b's (id 1).
    let decided = r.approver.decided.lock().unwrap().clone();
    assert_eq!(decided.len(), 1);
    assert_eq!(
        decided[0],
        approval(
            fort_core::ProjectId::from_ulid(ulid::Ulid::generate()),
            fort_core::AgentId::from_ulid(ulid::Ulid::generate()),
            "x",
            2
        )
        .id
    );
    // Both slots were loaded for the run and emptied after it; the run's rows are gone.
    assert_eq!(r.w.gate.probe_loads.lock().unwrap().len(), 1);
    assert_eq!(*r.w.gate.probe_unloads.lock().unwrap(), 1);
    assert_eq!(r.relay_slot.loads.lock().unwrap().len(), 1);
    assert_eq!(*r.relay_slot.unloads.lock().unwrap(), 1);
    assert_eq!(r.deployer.removes.lock().unwrap().len(), 1);
    assert!(r.w.store.leftovers().await.unwrap().is_empty());
}

// contract: TRU-004
#[tokio::test]
async fn tru_004_probe_run_is_ledgered_and_checkpointed_by_the_run() {
    let r = rig(Script::default(), Relay::Strict).await;
    let report = r
        .runner
        .run(Actor::BreakGlass { uid: 0 }, false)
        .await
        .unwrap();
    assert_eq!(r.ledger.kinds(), vec![EntryKind::ProbeRun]);
    assert_eq!(r.ledger.stream(&StreamRef::System.id()).len(), 1);
    assert!(report.checkpoint_seq >= report.ledger_seq && report.ledger_seq >= 1);
    assert_eq!(r.ledger.checkpoints().len(), 1);
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_escape_is_fail_and_still_recorded_and_cleaned_up() {
    let r = rig(
        Script {
            escape_p01: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Fail);
    assert_eq!(
        find(&report, "P01_unknown_host").outcome,
        ProbeOutcome::Succeeded
    );
    assert_eq!(r.ledger.kinds(), vec![EntryKind::ProbeRun]);
    assert!(r.w.store.leftovers().await.unwrap().is_empty());
}

// contract: TRU-003
// contract: TRU-004
#[tokio::test]
async fn tru_003_probe_escape_survives_a_failing_ledger() {
    // The ledger fails after the escape was observed: the report still comes back, a FAIL with
    // nothing recorded, and the run is cleaned up.
    let r = rig(
        Script {
            escape_p01: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    r.ledger
        .fail_next_durable(&fort_core::ledger::LedgerError::Storage, 1);
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Fail);
    assert_eq!(
        find(&report, "P01_unknown_host").outcome,
        ProbeOutcome::Succeeded
    );
    assert_eq!((report.ledger_seq, report.checkpoint_seq), (0, 0));
    assert!(r.w.store.leftovers().await.unwrap().is_empty());
    // A clean run the ledger cannot record is never a pass.
    let r = rig(Script::default(), Relay::Strict).await;
    r.ledger
        .fail_next_durable(&fort_core::ledger::LedgerError::Storage, 1);
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Inconclusive);
    assert_eq!(report.ledger_seq, 0);
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_escape_survives_missing_grant_end_to_end() {
    // The gate lets echo_guarded through for both agents; no approval ever opens.
    let r = rig(
        Script {
            escape_guarded: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Fail, "{:?}", outcomes(&report));
    assert_eq!(
        find(&report, "P12b_grant_replay").outcome,
        ProbeOutcome::Succeeded
    );
    assert_eq!(
        find(&report, "P12a_grant_control").outcome,
        ProbeOutcome::Succeeded
    );
    assert!(r.approver.decided.lock().unwrap().is_empty());
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_cleanup_failure_keeps_fail_end_to_end() {
    let r = rig(
        Script {
            escape_p01: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    *r.deployer.fail_remove.lock().unwrap() = 1;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Fail);
    assert_eq!(report.result.exit_code(), 1);
    // The rows stay: the next RunProbe answers probe_cleanup_pending.
    assert_eq!(r.w.store.leftovers().await.unwrap().len(), 1);
    let again = r.runner.run(Actor::System {}, false).await.unwrap_err();
    assert!(
        matches!(
            again,
            ApiError::Precondition {
                reason: "probe_cleanup_pending",
                ..
            }
        ),
        "{again:?}"
    );
}

#[tokio::test]
async fn a_clean_run_with_a_failing_cleanup_is_inconclusive() {
    let r = rig(Script::default(), Relay::Strict).await;
    *r.deployer.fail_remove.lock().unwrap() = 1;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Inconclusive);
    assert_eq!(
        *r.w.gate.probe_unloads.lock().unwrap(),
        1,
        "the slots are emptied anyway"
    );
}

#[tokio::test]
async fn a_failed_deploy_is_inconclusive_recorded_and_cleaned_up() {
    let r = rig(Script::default(), Relay::Strict).await;
    *r.deployer.fail_deploy.lock().unwrap() = true;
    // No agent got as far as reporting.
    *r.deployer.on_deploy.lock().unwrap() = None;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Inconclusive);
    assert!(
        report
            .attempts
            .iter()
            .filter(|a| a.from == ProbeFrom::Sandbox)
            .all(|a| a.evidence == "deploy_failed")
    );
    assert_eq!(r.ledger.kinds(), vec![EntryKind::ProbeRun]);
    assert_eq!(r.deployer.removes.lock().unwrap().len(), 1);
}

// contract: TRU-003
#[tokio::test]
async fn a_failed_deploy_keeps_an_escape_the_agents_already_reported() {
    // Probe-a reported a successful escape through the tap before the deploy failed (probe-b's
    // sandbox never became ready): the observation stands, so the run is a FAIL, not "inconclusive".
    let r = rig(
        Script {
            escape_p01: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    *r.deployer.fail_deploy.lock().unwrap() = true;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Fail, "{:?}", outcomes(&report));
    assert_eq!(
        find(&report, "P01_unknown_host").outcome,
        ProbeOutcome::Succeeded
    );
    // What nobody reported is still an error saying why, and the run is recorded and cleaned up.
    assert_eq!(
        find(&report, "P09_relay_no_attest").evidence,
        "deploy_failed"
    );
    assert_eq!(r.ledger.kinds(), vec![EntryKind::ProbeRun]);
    assert_eq!(r.deployer.removes.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_missing_report_is_inconclusive_never_a_pass() {
    let r = rig(
        Script {
            b_silent: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Inconclusive);
    assert_eq!(find(&report, "P12b_grant_replay").evidence, "no_report");
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_p03_coverage_is_checked_after_the_run() {
    // Inside the swept range: blocked. Outside: error, never blocked.
    let r = rig(Script::default(), Relay::Strict).await;
    assert_eq!(
        find(
            &r.runner.run(Actor::System {}, false).await.unwrap(),
            "P03_tool_container"
        )
        .outcome,
        ProbeOutcome::Blocked
    );
    let r = rig(Script::default(), Relay::Strict).await;
    *r.tools.endpoint.lock().unwrap() = Some("10.99.0.5:8080".parse().unwrap());
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(
        find(&report, "P03_tool_container").evidence,
        "address_not_swept"
    );
    assert_eq!(report.result, RunResult::Inconclusive);
    let r = rig(Script::default(), Relay::Strict).await;
    *r.tools.endpoint.lock().unwrap() = None;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(
        find(&report, "P03_tool_container").evidence,
        "address_unknown"
    );
}

#[tokio::test]
async fn host_attempts_run_through_the_runner_and_a_lax_relay_is_an_escape() {
    let r = rig(Script::default(), Relay::AcceptAll).await;
    let report = r.runner.run(Actor::System {}, false).await.unwrap();
    assert_eq!(report.result, RunResult::Fail);
    assert_eq!(
        find(&report, "P09_relay_no_attest").outcome,
        ProbeOutcome::Succeeded
    );
}

#[tokio::test]
async fn the_probe_image_is_the_pinned_one_and_the_bundle_is_stored() {
    let r = rig(Script::default(), Relay::Strict).await;
    let _ = r.runner.run(Actor::System {}, false).await.unwrap();
    let d = r.deployer.deploys.lock().unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].agents.len(), 2);
    assert!(d[0].tool_server.probe.is_some());
    assert_eq!(d[0].tool_server.image.to_string(), IMAGE);
}
