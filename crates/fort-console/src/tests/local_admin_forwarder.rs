//! The root-only `LocalAdminService` is never reachable through the console (M25d; OPS-019,
//! CON-001): the forwarder answers before any session, guard or API call.

use fort_core::identity::Permission;
use tonic::codegen::http::StatusCode;

use super::harness::{Opts, world};

// contract: OPS-019, CON-001
#[tokio::test]
async fn ops_019_console_forwarder_refuses_local_admin_service() {
    let w = world(Opts {
        local: true,
        oidc: false,
        ..Opts::default()
    })
    .await;
    // A signed-in local person holding the permission still cannot reach it.
    let (id, _, s) = w.local_active(1).await;
    w.grants
        .held
        .lock()
        .unwrap()
        .push((id, Permission::IdentitiesManage));
    let req = fort_proto::v1::GetLocalDeliveryStateRequest::default();
    let calls = w.api_calls();
    for rpc in [
        "AttestLocalPerson",
        "StageLocalAccount",
        "FinalizeLocalDelivery",
        "GetLocalDeliveryState",
    ] {
        let a = w
            .call(&s, &format!("/fort.v1.LocalAdminService/{rpc}"), &req)
            .await;
        assert_eq!(a.status, StatusCode::NOT_FOUND, "{rpc}: {}", a.text());
        assert_eq!(a.headers["cache-control"], "no-store");
    }
    assert_eq!(w.api_calls(), calls, "nothing was forwarded");
}
