use fort_openshell::interceptor::InstanceRole::{Audit, Validate};
use fort_openshell::interceptor::routes::{AUDITED, INTERCEPTABLE, route_of};
use fort_testkit::gateway::{Gateway, contract_gateway};

use crate::support::{Harness, Script};

const CONTRACT: &str = "openshell.gateway-interceptor.contract";

// contract: ICP-007 (I29: `fort` binds validate, fail_closed, on the 29 RPCs of v0.1.9 it binds and
// `fort-audit` binds post_commit, fail_open, on the 12 audited ones, with stable ids; the
// vendored-descriptor check of each name is `routes::tests::icp_007_names_are_unary_methods`)
#[tokio::test]
async fn icp_007_manifest_snapshot() {
    let (h, _) = Harness::scripted(Script::Allow).await;
    let validate =
        h.gw.describe(Validate, Some(&contract_gateway()))
            .await
            .unwrap();
    let audit =
        h.gw.describe(Audit, Some(&contract_gateway()))
            .await
            .unwrap();
    assert_eq!(validate.bindings.len(), 29);
    assert_eq!(audit.bindings.len(), 12);
    assert!(AUDITED.iter().all(|m| INTERCEPTABLE.contains(m)));
    let rpcs = |m: &fort_testkit::gateway::Manifest| -> Vec<String> {
        m.bindings.iter().map(|b| b.rpc.clone()).collect()
    };
    let want = |list: &[&str]| -> Vec<String> { list.iter().map(|m| route_of(m)).collect() };
    assert_eq!(rpcs(&validate), want(&INTERCEPTABLE));
    assert_eq!(rpcs(&audit), want(&AUDITED));
    insta::assert_debug_snapshot!("icp_007_validate_manifest", validate);
    insta::assert_debug_snapshot!("icp_007_audit_manifest", audit);
}

/// I28: the gateway's metadata must speak protocol 1 and the contract.
#[tokio::test]
async fn describe_negotiation() {
    let (h, _) = Harness::scripted(Script::Allow).await;
    let cases = [
        (None, "gateway metadata missing"),
        (
            Some(Gateway {
                protocol: (2, 0),
                ..contract_gateway()
            }),
            "unsupported interceptor protocol 2.0",
        ),
        (
            Some(Gateway {
                supported: vec![],
                required: vec![],
                ..contract_gateway()
            }),
            "gateway lacks capability",
        ),
        (
            Some(Gateway {
                required: vec![CONTRACT.into(), "x.other".into()],
                ..contract_gateway()
            }),
            "gateway requires unsupported capability x.other",
        ),
    ];
    for role in [Validate, Audit] {
        for (gateway, message) in &cases {
            let err = h.gw.describe(role, gateway.as_ref()).await.unwrap_err();
            assert_eq!(err.code, "FailedPrecondition", "{message}");
            assert!(err.message.contains(message), "{}: {message}", err.message);
        }
        let minor = Gateway {
            protocol: (1, 3),
            ..contract_gateway()
        };
        assert!(h.gw.describe(role, Some(&minor)).await.is_ok());
    }
}

/// M10c: after the token check, `fort` serves the catalogue (the sentinel alone here) and
/// `fort-audit`, which does not advertise `provider_profiles`, answers `UNIMPLEMENTED`.
#[tokio::test]
async fn snapshot_served_by_validate_only() {
    let (h, _) = Harness::scripted(Script::Allow).await;
    let token = h.gw.token(Validate).unwrap();
    let (_, ids) = h.gw.client(Validate).snapshot(Some(&token)).await.unwrap();
    assert_eq!(ids, ["arc-fort-probe-sentinel"]);
    let token = h.gw.token(Audit).unwrap();
    let err = h.gw.client(Audit).snapshot(Some(&token)).await.unwrap_err();
    assert_eq!(err.code, "Unimplemented");
    for role in [Validate, Audit] {
        let err = h.gw.client(role).snapshot(None).await.unwrap_err();
        assert_eq!(err.code, "Unauthenticated");
    }
}
