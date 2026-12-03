use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use fort_core::control_plane::ControlPlaneOp;
use fort_openshell::interceptor::InstanceRole::{Audit, Validate};
use fort_testkit::TestClock;
use fort_testkit::gateway::{Evaluation, Phase, Verdict, principal};
use serde_json::{Value, json};

use crate::support::{Harness, NOW, PINNED, Script, ScriptedGuard, budget};

fn denied(v: &Verdict, code: &str) {
    assert!(!v.allowed, "{v:?}");
    assert_eq!(v.status_code, "PERMISSION_DENIED");
    assert_eq!(v.reason, format!("fort: {code}"));
    assert_eq!(v.log_annotations["fort.reason"], code);
    assert_eq!(v.log_annotations["fort.decision"], "deny");
    assert_eq!(v.patches, 0);
}

// contract: ICP-006 (I24: a guard slower than the handler budget is denied `guard_timeout`
// before it finishes)
#[tokio::test]
async fn icp_006_guard_timeout() {
    // A guard that never returns: the deny can only come from the budget.
    let guard = ScriptedGuard::new(Script::Hang(1));
    let h = Harness::start(guard.clone(), TestClock::new(NOW), |c| budget(c, 100)).await;
    let started = Instant::now();
    let v =
        h.gw.validate(
            "DeleteSandbox",
            principal::operator(PINNED),
            json!({"name": "a"}),
        )
        .await
        .unwrap();
    denied(&v, "guard_timeout");
    assert!(!guard.finished.load(Ordering::SeqCst));
    // Generous, for loaded CI: the paused-time unit test `budget_runs_from_receipt` checks 110 ms.
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(h.gw.shell.handles.stats().guard_timeouts, 1);
}

// contract: ICP-006 (an allow that is ready only after the budget expired is still denied
// `guard_timeout`: the deadline is checked again once the guard has answered)
#[tokio::test]
async fn late_allow_denied() {
    // One runtime thread: the blocking guard keeps the handler from running until after its
    // deadline, then its allow is already there.
    let guard = ScriptedGuard::new(Script::Block(Duration::from_millis(200)));
    let h = Harness::start(guard.clone(), TestClock::new(NOW), |c| budget(c, 50)).await;
    let v =
        h.gw.validate(
            "DeleteSandbox",
            principal::operator(PINNED),
            json!({"name": "a"}),
        )
        .await
        .unwrap();
    assert!(guard.finished.load(Ordering::SeqCst));
    denied(&v, "guard_timeout");
    assert_eq!(h.gw.shell.handles.stats().guard_timeouts, 1);
}

/// The validate evaluation of `method` with `phase`, bent by `f`.
fn eval(h: &Harness, method: &str, phase: Phase, f: impl FnOnce(&mut Evaluation)) -> Evaluation {
    let mut e =
        h.gw.evaluation(Validate, method, principal::operator(PINNED), phase);
    f(&mut e);
    e
}

async fn send(h: &Harness, e: &Evaluation) -> Verdict {
    let token = h.gw.token(e_role(e)).unwrap();
    h.gw.evaluate_raw(e_role(e), Some(token), e).await.unwrap()
}

fn e_role(e: &Evaluation) -> fort_openshell::interceptor::InstanceRole {
    if e.binding_id.starts_with("arc-pc-") {
        Audit
    } else {
        Validate
    }
}

// contract: ICP-006 (I25 and decode errors: an envelope that does not match the socket, or a
// body that cannot be read, is denied even though the guard allows everything; the malformed
// op still reaches the guard, keeping its RPC, so the denial is recorded)
#[tokio::test]
async fn icp_006_envelope_and_decode_deny() {
    let (h, guard) = Harness::scripted(Script::Allow).await;
    let body = || Phase::Validate(json!({"name": "a"}));
    let envelopes = [
        eval(&h, "DeleteSandbox", body(), |e| {
            e.binding_id = "arc-v-other".into();
        }),
        eval(&h, "DeleteSandbox", body(), |e| {
            e.binding_id = "arc-v-create-sandbox".into();
        }),
        eval(&h, "DeleteSandbox", body(), |e| {
            e.interceptor_name = "fort-audit".into();
        }),
        eval(&h, "DeleteSandbox", body(), |e| {
            e.service = "openshell.v1.Other".into();
        }),
        eval(&h, "StopSandbox", body(), |_| {}),
        eval(&h, "DeleteSandbox", Phase::PostCommit(json!({})), |_| {}),
        eval(&h, "DeleteSandbox", Phase::Modify(json!({})), |_| {}),
        eval(&h, "DeleteSandbox", Phase::None, |_| {}),
    ];
    for e in &envelopes {
        denied(&send(&h, e).await, "malformed_operation");
    }
    let bodies: [Value; 6] = [
        Value::Null,
        json!({"workspaceScope": {"allWorkspaces": {}}}),
        json!({"requestId": "f3f3f3f3-0000-1000-8000-000000000001"}),
        json!({"requestId": "a", "request_id": "b"}),
        json!({"policy": {}, "deleteSetting": true}),
        json!({"name": 7}),
    ];
    for b in bodies {
        let method = if b.get("policy").is_some() {
            "UpdateConfig"
        } else {
            "DeleteSandbox"
        };
        let e = eval(&h, method, Phase::Validate(b.clone()), |_| {});
        denied(&send(&h, &e).await, "malformed_operation");
    }
    let checks = guard.checks();
    assert_eq!(checks.len(), 14);
    for op in &checks {
        let ControlPlaneOp::Malformed { method, .. } = op else {
            panic!("{op:?}")
        };
        assert!(["DeleteSandbox", "UpdateConfig", "StopSandbox"].contains(&method.as_str()));
    }
    assert_eq!(h.gw.shell.handles.stats().validate_errors, 14);

    // A forbidden method is denied whatever the guard answers.
    let e = eval(&h, "ApproveDraftChunk", Phase::Validate(json!({})), |_| {});
    denied(&send(&h, &e).await, "forbidden_approve_draft_chunk");

    // An audit-socket mismatch is counted and still allowed (post-commit cannot deny).
    let mut e = h.gw.evaluation(
        Audit,
        "DeleteSandbox",
        principal::operator(PINNED),
        Phase::Validate(json!({})),
    );
    e.binding_id = "arc-pc-delete-sandbox".into();
    assert!(send(&h, &e).await.allowed);
    assert_eq!(h.gw.shell.handles.stats().audit_malformed, 1);
    assert_eq!(h.gw.shell.handles.stats().audit_queued, 0);
}

// contract: ICP-006 (a guard that panics is caught at its task boundary and denied
// `internal_error`; the shell keeps serving)
#[tokio::test]
async fn icp_006_guard_panic_denies() {
    let (h, _) = Harness::scripted(Script::Panic).await;
    for _ in 0..2 {
        let v =
            h.gw.validate(
                "DeleteSandbox",
                principal::operator(PINNED),
                json!({"name": "a"}),
            )
            .await
            .unwrap();
        denied(&v, "internal_error");
    }
    assert_eq!(h.gw.shell.handles.stats().guard_panics, 2);
}
