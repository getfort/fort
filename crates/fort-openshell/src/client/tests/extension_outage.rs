//! Sandbox stop and start once the interceptor binds `StartSandbox` but not `StopSandbox`
//! (OpenShell v0.1.9, owner decision `1A` on #442): a stop never depends on the interceptor or
//! on the gateway's own extension credential (M0 L-A12, design/06 §4), a start does.

use fort_core::runtime::{Runtime, RuntimeError, SandboxPhase, SandboxRef};

use super::support::*;

async fn created(t: &T) -> SandboxRef {
    t.rt.ensure_project(&project(), op(90)).await.unwrap();
    let d = deployment(AGENT, 1);
    t.rt.create_agent(&d, &ws(), op(91)).await.unwrap().sandbox
}

async fn phase(t: &T, s: &SandboxRef) -> SandboxPhase {
    t.rt.get_agent(s).await.unwrap().unwrap().phase
}

#[tokio::test]
async fn stp_006_stop_works_with_expired_extension_credential() {
    // contract: STP-006 (the stop reaches the sandbox whatever the interceptor's state)
    let t = harness(Opts {
        interceptor: true,
        ..Opts::default()
    })
    .await;
    let s = created(&t).await;
    t.fake.expire_extension_credential(true);
    t.rt.stop(&s, op(1)).await.unwrap();
    assert_eq!(phase(&t, &s).await, SandboxPhase::Stopped);
    // The bound start is refused by the gateway itself, as in M0 L-A12.
    let r = t.rt.start(&s, op(2)).await;
    assert_eq!(
        r.unwrap_err(),
        RuntimeError::Denied {
            reason: "gateway_extension_auth".to_owned(),
        }
    );
    assert_eq!(phase(&t, &s).await, SandboxPhase::Stopped);
    // Refreshed: the start goes through the interceptor with its intent.
    t.fake.expire_extension_credential(false);
    t.rt.start(&s, op(3)).await.unwrap();
    assert_eq!(phase(&t, &s).await, SandboxPhase::Ready);
}

#[tokio::test]
async fn stp_006_start_reaches_gateway_through_interceptor() {
    // contract: STP-006 (and ICP-004: Fort's own start carries its intent)
    let t = harness(Opts {
        interceptor: true,
        ..Opts::default()
    })
    .await;
    let s = created(&t).await;
    t.rt.stop(&s, op(1)).await.unwrap();
    t.rt.start(&s, op(2)).await.unwrap();
    assert_eq!(phase(&t, &s).await, SandboxPhase::Ready);
    let seen = t.seen.lock().unwrap().clone();
    assert!(
        seen.contains(&("StartSandbox".to_owned(), true)),
        "{seen:?}"
    );
    assert!(
        !seen.iter().any(|(m, _)| m == "StopSandbox"),
        "Stop is never sent to the interceptor: {seen:?}"
    );
    assert!(t.intents.is_empty(), "the start's intent was consumed");
}
