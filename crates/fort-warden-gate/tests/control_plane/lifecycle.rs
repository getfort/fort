//! The sandbox lifecycle RPCs OpenShell v0.1.9 made interceptable (M26a; design/07 §3.4).
//! `StartSandbox` is fortd's write with an intent; `SuspendSandbox`, `ResumeSandbox` and
//! `UpdateSandbox` are never allowed; `StopSandbox` is not bound at all (owner decision `1A`
//! on #442), so a Stop reaching the guard is unexpected input.

use fort_core::control_plane::{
    ControlPlaneOp, ForbiddenMethod, GuardDecision, GuardReason, LifecycleOp,
};
use fort_core::runtime::OpId;
use fort_core::write_intent::WriteKind;

use crate::support::{NAME, WS, deny, env, op_id, operator, operator_with, sandbox, user};

fn start(id: Option<OpId>) -> ControlPlaneOp {
    ControlPlaneOp::SandboxLifecycle {
        op: LifecycleOp::Start,
        request_id: id,
        workspace: WS.into(),
        name: NAME.into(),
    }
}

#[tokio::test]
async fn icp_002_suspend_resume_update_always_denied() {
    // contract: ICP-002
    let e = env();
    for m in [
        ForbiddenMethod::SuspendSandbox,
        ForbiddenMethod::ResumeSandbox,
        ForbiddenMethod::UpdateSandbox,
    ] {
        assert!(ForbiddenMethod::ALL.contains(&m), "{m:?}");
        for caller in [operator(), sandbox(), user("oidc")] {
            let op = ControlPlaneOp::Forbidden { method: m };
            assert_eq!(
                e.check(op, caller).await,
                deny(GuardReason::Forbidden(m)),
                "{m:?}"
            );
        }
    }
    assert_eq!(ForbiddenMethod::SuspendSandbox.as_str(), "suspend_sandbox");
    assert_eq!(ForbiddenMethod::ResumeSandbox.as_str(), "resume_sandbox");
    assert_eq!(ForbiddenMethod::UpdateSandbox.as_str(), "update_sandbox");
}

#[tokio::test]
async fn icp_001_foreign_start_denied() {
    // contract: ICP-001
    let e = env();
    let id = op_id(1);
    e.intent(WriteKind::StartSandbox, id, WS, NAME, "");
    let other = operator_with(&"b".repeat(64));
    assert_eq!(
        e.check(start(Some(id)), other).await,
        deny(GuardReason::OperatorNotPinned)
    );
    assert_eq!(
        e.check(start(Some(id)), user("oidc")).await,
        deny(GuardReason::CallerNotFortd)
    );
    assert_eq!(
        e.check(start(Some(id)), sandbox()).await,
        deny(GuardReason::CallerNotFortd)
    );
    // No refused caller spent fortd's intent.
    assert_eq!(e.intents.len(), 1);
}

#[tokio::test]
async fn icp_004_start_sandbox_needs_intent() {
    // contract: ICP-004
    let e = env();
    // No intent at all.
    let got = e.check(start(Some(op_id(1))), operator()).await;
    assert!(matches!(got, GuardDecision::Deny { .. }), "{got:?}");
    // An intent for another sandbox or another kind matches nothing.
    e.intent(WriteKind::StartSandbox, op_id(2), WS, "other", "");
    e.intent(WriteKind::DeleteSandbox, op_id(3), WS, NAME, "");
    for id in [op_id(2), op_id(3)] {
        let got = e.check(start(Some(id)), operator()).await;
        assert!(matches!(got, GuardDecision::Deny { .. }), "{got:?}");
    }
    // A start with no request id is refused before any intent is read.
    e.intent(WriteKind::StartSandbox, op_id(4), WS, NAME, "");
    let got = e.check(start(None), operator()).await;
    assert!(matches!(got, GuardDecision::Deny { .. }), "{got:?}");
    // The matching intent admits exactly one start.
    assert_eq!(
        e.check(start(Some(op_id(4))), operator()).await,
        GuardDecision::Allow
    );
    let again = e.check(start(Some(op_id(4))), operator()).await;
    assert!(matches!(again, GuardDecision::Deny { .. }), "{again:?}");
}

#[tokio::test]
async fn icp_004_start_kind_cannot_ride_provider_write() {
    // contract: ICP-004
    let e = env();
    let id = op_id(1);
    e.intent(WriteKind::StartSandbox, id, WS, NAME, "");
    let op = ControlPlaneOp::ProviderWrite {
        kind: WriteKind::StartSandbox,
        request_id: Some(id),
        workspace: WS.into(),
        target: NAME.into(),
    };
    assert_eq!(
        e.check(op, operator()).await,
        deny(GuardReason::MalformedOperation)
    );
    assert_eq!(e.intents.len(), 1);
}

#[tokio::test]
async fn icp_006_unbound_stop_is_malformed() {
    // contract: ICP-006
    let e = env();
    let op = ControlPlaneOp::SandboxLifecycle {
        op: LifecycleOp::Stop,
        request_id: Some(op_id(1)),
        workspace: WS.into(),
        name: NAME.into(),
    };
    assert_eq!(
        e.check(op, operator()).await,
        deny(GuardReason::MalformedOperation)
    );
}
