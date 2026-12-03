//! `StartSandbox`, newly interceptable at OpenShell v0.1.9 (M26a): a readable request becomes a
//! neutral lifecycle op, and every malformed one is `Malformed`, which the guard never allows.

use fort_core::control_plane::{ControlPlaneOp, LifecycleOp};
use serde_json::{Value, json};

use super::op;
use super::tests::to_struct;
use crate::interceptor::routes::{Route, SANDBOX_UPDATES_SERVICE, SERVICE, route};

const ID: &str = "6f1e0f5e-8a6b-4b8e-9c3d-2a1b0c9d8e7f";

fn start(body: Option<&Value>) -> ControlPlaneOp {
    let r = route(SERVICE, "StartSandbox").unwrap();
    let s = body.map(to_struct);
    op(r, "StartSandbox", s.as_ref(), "fort-mcp")
}

fn malformed(o: &ControlPlaneOp) -> bool {
    matches!(o, ControlPlaneOp::Malformed { method, .. } if method == "StartSandbox")
}

#[test]
fn start_translates_to_lifecycle() {
    let body = json!({"name": "aabc", "workspaceScope": {"workspace": "sre"}, "requestId": ID});
    assert_eq!(
        start(Some(&body)),
        ControlPlaneOp::SandboxLifecycle {
            op: LifecycleOp::Start,
            request_id: Some(ID.parse().unwrap()),
            workspace: "sre".into(),
            name: "aabc".into(),
        }
    );
}

#[test]
fn icp_006_new_rpc_malformed_denied() {
    // contract: ICP-006 (every malformed or unexpected input is never an allowable op)
    assert!(malformed(&start(None)), "no body");
    let bad_id = json!({"name": "aabc", "requestId": "not-a-uuid"});
    assert!(malformed(&start(Some(&bad_id))), "bad request id");
    let all = json!({"name": "aabc", "workspaceScope": {"allWorkspaces": true}, "requestId": ID});
    assert!(malformed(&start(Some(&all))), "all workspaces");
    let typed = json!({"name": 7, "requestId": ID});
    assert!(malformed(&start(Some(&typed))), "name not a string");
    // StopSandbox is not bound and a method under the wrong service never routes: the service
    // refuses both as `Malformed` before translating (`service.rs` `envelope`).
    assert_eq!(route(SERVICE, "StopSandbox"), None);
    assert_eq!(route(SERVICE, "UpdateSandbox"), None);
    assert!(matches!(
        route(SANDBOX_UPDATES_SERVICE, "UpdateSandbox"),
        Some(Route::Forbidden(_))
    ));
}
