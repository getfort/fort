use std::time::Duration;

use fort_core::AgentId;
use fort_core::control_plane::CommittedOp;
use fort_core::ledger::{LedgerUnavailable, StreamRef};
use fort_core::ledger_payload::EntryBody;
use fort_openshell::interceptor::InstanceRole::Audit;
use fort_testkit::TestClock;
use fort_testkit::gateway::{Phase, principal, proto_json};
use serde_json::json;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::support::{Harness, NOW, PINNED, Script, budget, eventually, op_id, real};

const AGENT: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH";

fn agent() -> AgentId {
    AGENT.parse().unwrap()
}

async fn done(rx: &mut UnboundedReceiver<()>) {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
}

fn sandbox_response() -> serde_json::Value {
    json!({"sandbox": {"metadata": {
        "id": "649c9875-99d8-451e-9f3f-fc9357312843",
        "name": "aabc",
        "workspace": "sre",
        "labels": {"fort.io/agent": AGENT, "fort.io/managed-by": "fortd", "other": "x"},
        "annotations": {"fort.io/op-id": op_id(1).to_string()},
    }}})
}

// contract: ICP-003 (I30, I31: committed writes on the audit socket are allowed and recorded on
// the agent's stream)
#[tokio::test]
async fn icp_003_post_commit_ledger() {
    let (g, mut rx) = real();
    let h = Harness::start(g.clone(), g.clock.clone(), |_| {}).await;
    let op = principal::operator(PINNED);
    let v =
        h.gw.post_commit("CreateSandbox", op.clone(), sandbox_response())
            .await
            .unwrap();
    assert!(v.allowed);
    assert_eq!(v.status_code, "");
    done(&mut rx).await;
    let policy = json!({
        "version": 3,
        "policyHash": "sha256:policy",
        "annotations": {"fort.io/agent-id": AGENT, "fort.io/op-id": op_id(2).to_string()},
    });
    assert!(
        h.gw.post_commit("UpdateConfig", op, policy)
            .await
            .unwrap()
            .allowed
    );
    done(&mut rx).await;
    let entries = g.entries();
    let on_agent: Vec<_> = entries
        .iter()
        .filter(|(s, _)| *s == StreamRef::Agent(agent()))
        .collect();
    match on_agent.as_slice() {
        [
            (_, EntryBody::RuntimeSandboxCommitted(c)),
            (_, EntryBody::RuntimePolicyCommitted(p)),
        ] => {
            assert_eq!(c.sandbox_id, "649c9875-99d8-451e-9f3f-fc9357312843");
            assert!(c.labels.keys().all(|k| k.starts_with("fort.io/")));
            assert_eq!(p.policy_version.map(fort_core::ledger::U53::get), Some(3));
        }
        other => panic!("unexpected {other:?}"),
    }
}

// contract: ICP-003 (I32: a refused ledger write never blocks or denies, and is reported by
// the next flush; a full queue drops the event, counted, and still answers allowed)
#[tokio::test]
async fn icp_003_never_blocks() {
    let (g, mut rx) = real();
    let h = Harness::start(g.clone(), g.clock.clone(), |_| {}).await;
    g.ledger
        .fail_next_append_with(LedgerUnavailable::QueueFull, 1);
    let provider =
        json!({"provider": {"metadata": {"name": "anth", "workspace": "sre"}, "type": "t"}});
    let v =
        h.gw.post_commit("CreateProvider", principal::operator(PINNED), provider)
            .await;
    assert!(v.unwrap().allowed);
    done(&mut rx).await;
    assert!(g.entries().is_empty());
    g.guard.flush();
    match g.entries().as_slice() {
        [(StreamRef::System, EntryBody::InterceptorObservationLost(l))] => {
            assert_eq!(l.count.get(), 1);
        }
        other => panic!("unexpected {other:?}"),
    }

    // The worker holds the first event in a blocked guard; 1,024 more fill the queue; the next
    // is dropped.
    let (h, guard) = {
        let guard = crate::support::ScriptedGuard::new(Script::Gate);
        let h = Harness::start(guard.clone(), TestClock::new(NOW), |c| budget(c, 30_000)).await;
        (h, guard)
    };
    let body = proto_json("DeleteSandbox", false, json!({"sandboxId": "s"})).unwrap();
    let e = h.gw.evaluation(
        Audit,
        "DeleteSandbox",
        principal::operator(PINNED),
        Phase::PostCommit(body),
    );
    let token = h.gw.token(Audit).unwrap();
    let entered = guard.entered.notified();
    assert!(
        h.gw.evaluate_raw(Audit, Some(token.clone()), &e)
            .await
            .unwrap()
            .allowed
    );
    entered.await;
    for _ in 0..1025 {
        assert!(
            h.gw.evaluate_raw(Audit, Some(token.clone()), &e)
                .await
                .unwrap()
                .allowed
        );
    }
    let stats = h.gw.shell.handles.stats();
    assert_eq!((stats.audit_queued, stats.audit_dropped), (1025, 1));
    guard.release.notify_one();
}

// contract: ICP-006 (a post-commit guard that never returns is aborted at the budget, and the
// worker goes on; at shutdown no guard task is left)
#[tokio::test]
async fn audit_hanging_guard_cancelled() {
    let guard = crate::support::ScriptedGuard::new(Script::Hang(2));
    let h = Harness::start(guard.clone(), TestClock::new(NOW), |c| budget(c, 100)).await;
    let send = |id: &str| {
        let r = json!({"sandboxId": id, "outcome": "DELETION_OUTCOME_ACCEPTED"});
        h.gw.post_commit("DeleteSandbox", principal::operator(PINNED), r)
    };
    assert!(send("a").await.unwrap().allowed);
    eventually(|| h.gw.shell.handles.stats().audit_timeouts == 1).await;
    assert_eq!(guard.dropped(), [true]);
    assert!(send("b").await.unwrap().allowed);
    // The second call hangs too; shutdown waits for its abort.
    eventually(|| guard.dropped().len() == 2).await;
    h.gw.shell.stop().await;
    assert_eq!(guard.dropped(), [true, true]);
    assert_eq!(h.gw.shell.handles.stats().audit_timeouts, 2);
}

// contract: ICP-003 (an event already received is recorded in full even when the gateway
// cancels the call: the handler queues it before any await)
#[tokio::test]
async fn icp_003_post_commit_survives_cancel() {
    let guard = crate::support::ScriptedGuard::new(Script::Gate);
    let h = Harness::start(guard.clone(), TestClock::new(NOW), |c| budget(c, 30_000)).await;
    let client = h.gw.client(Audit);
    let token = h.gw.token(Audit).unwrap();
    let body = proto_json("CreateSandbox", false, sandbox_response()).unwrap();
    let e = h.gw.evaluation(
        Audit,
        "CreateSandbox",
        principal::operator(PINNED),
        Phase::PostCommit(body),
    );
    let entered = guard.entered.notified();
    let call = tokio::spawn(async move { client.evaluate(Some(&token), &e).await });
    entered.await;
    call.abort();
    let _ = call.await;
    guard.release.notify_one();
    eventually(|| !guard.commits().is_empty()).await;
    match guard.commits().as_slice() {
        [
            (
                CommittedOp::SandboxCreated {
                    sandbox_id,
                    name,
                    workspace,
                    labels,
                    annotations,
                },
                _,
            ),
        ] => {
            assert_eq!(sandbox_id, "649c9875-99d8-451e-9f3f-fc9357312843");
            assert_eq!((name.as_str(), workspace.as_str()), ("aabc", "sre"));
            assert_eq!(labels.len(), 3);
            assert_eq!(annotations["fort.io/op-id"], op_id(1).to_string());
        }
        other => panic!("unexpected {other:?}"),
    }
}
