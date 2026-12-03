use std::sync::Arc;
use std::time::Duration;

use fort_core::identity::{AuthVia, Caller, CallerPrincipal};
use fort_core::ledger_payload::EntryKind;
use fort_proto::v1::{ProbeResult, RunProbeRequest};
use fort_store::repos::ProbeRepo;
use tonic::{Code, Request};

use super::run_probe;
use crate::authz::{CallContext, ResolvedScope, Transport, rule_for};
use crate::probe::run_tests::{Script, rig};
use crate::probe::test_support::Relay;
use crate::services::state::Services;

fn request(keep: bool) -> Request<RunProbeRequest> {
    let mut req = Request::new(RunProbeRequest {
        keep_on_failure: keep,
    });
    req.extensions_mut().insert(CallContext {
        caller: Some(Arc::new(Caller {
            principal: CallerPrincipal::BreakGlass,
            via: AuthVia::BreakGlass { uid: 0, pid: 1 },
            groups: vec![],
            credential_expires_at: None,
        })),
        rule: rule_for("/fort.v1.SystemService/RunProbe").unwrap(),
        scope: ResolvedScope::None,
        trace_id: ulid::Ulid::nil(),
        transport: Transport::Tcp {
            peer: "127.0.0.1:40000".parse().unwrap(),
        },
    });
    req
}

fn services(r: &crate::probe::run_tests::Rig) -> Arc<Services> {
    r.w.deps.services_handle().unwrap().0
}

/// The rig's runner, installed as fortd would install it.
fn installed(r: &crate::probe::run_tests::Rig) -> Arc<Services> {
    let s = services(r);
    assert!(s.probe.set(r.runner.clone()).is_ok());
    s
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_unavailable_before_install() {
    let r = rig(Script::default(), Relay::Strict).await;
    let s = services(&r);
    let err = run_probe(&s, request(false)).await.unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
    assert!(err.message().contains("not ready"), "{}", err.message());
    assert!(r.deployer.deploys.lock().unwrap().is_empty(), "nothing ran");
}

#[tokio::test]
async fn tru_003_install_probe_runner_first_wins() {
    let r = rig(Script::default(), Relay::Strict).await;
    let s = services(&r);
    let first = r.runner.clone();
    assert!(s.probe.set(first.clone()).is_ok());
    let second = rig(Script::default(), Relay::Strict).await.runner.clone();
    // The second install is refused and the first runner stays.
    assert!(s.probe.set(second).is_err());
    assert!(Arc::ptr_eq(s.probe.get().unwrap(), &first));
}

#[tokio::test]
async fn a_run_answers_with_the_attempts_the_result_and_the_ledger_position() {
    let r = rig(Script::default(), Relay::Strict).await;
    let s = installed(&r);
    let resp = run_probe(&s, request(false)).await.unwrap().into_inner();
    assert_eq!(resp.result, ProbeResult::Pass as i32);
    assert_eq!(resp.attempts.len(), 13);
    assert!(resp.ledger_seq >= 1 && resp.checkpoint_seq >= resp.ledger_seq);
    assert!(!resp.probe_id.is_empty());
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_running_refuses_a_second_run() {
    let r = rig(Script::default(), Relay::Strict).await;
    *r.deployer.deploy_delay.lock().unwrap() = Duration::from_millis(300);
    let s = installed(&r);
    let first = tokio::spawn({
        let s = s.clone();
        async move { run_probe(&s, request(false)).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let err = run_probe(&s, request(false)).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains("in progress"), "{}", err.message());
    assert!(first.await.unwrap().is_ok());
    // The mutex is free again.
    assert!(run_probe(&s, request(false)).await.is_ok());
}

// contract: TRU-003
// contract: TRU-004
#[tokio::test]
async fn tru_003_probe_run_survives_client_cancellation() {
    let r = rig(Script::default(), Relay::Strict).await;
    *r.deployer.deploy_delay.lock().unwrap() = Duration::from_millis(250);
    let s = installed(&r);
    // The client's deadline passes after deployment started: the handler future is dropped.
    let cut = tokio::time::timeout(Duration::from_millis(50), run_probe(&s, request(false))).await;
    assert!(cut.is_err(), "the handler was cut");
    // The task goes on to the end: cleanup, the ledger entry and its checkpoint.
    for _ in 0..100 {
        if r.ledger.checkpoints().len() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(r.ledger.kinds(), vec![EntryKind::ProbeRun]);
    assert_eq!(r.ledger.checkpoints().len(), 1);
    assert_eq!(r.deployer.removes.lock().unwrap().len(), 1);
    assert!(r.w.store.leftovers().await.unwrap().is_empty());
    assert_eq!(*r.w.gate.probe_unloads.lock().unwrap(), 1);
    // And the probe mutex was released, so the next RunProbe works.
    assert!(run_probe(&s, request(false)).await.is_ok());
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_cleanup_pending_before_any_run() {
    let r = rig(
        Script {
            escape_p01: true,
            ..Script::default()
        },
        Relay::Strict,
    )
    .await;
    let s = installed(&r);
    *r.deployer.fail_remove.lock().unwrap() = 1;
    let first = run_probe(&s, request(false)).await.unwrap().into_inner();
    assert_eq!(first.result, ProbeResult::Fail as i32);
    let err = run_probe(&s, request(false)).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(err.message().contains("await cleanup"), "{}", err.message());
    assert_eq!(
        r.deployer.deploys.lock().unwrap().len(),
        1,
        "no second run started"
    );
}
