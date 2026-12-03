use std::net::Ipv4Addr;
use std::str::FromStr;

use fort_core::policy_ir::ImageRef;
use toml::{Table, Value};
use zeroize::Zeroizing;

use super::bindings::{AUDIT_RPCS, VALIDATE_RPCS, route_of};
use super::*;

const SUPERVISOR: &str = "ghcr.io/nvidia/openshell/supervisor@sha256:fabcd01f656e9d23df4386f82e80b4f48b90f3452d7d5c58889007643a069161";
const RUNTIME: &str = "ghcr.io/nvidia/openshell/sandbox@sha256:e9adf9ecde328122414ad2ee8c6fc5d5b389e4cf168daf4357c46f5a77d55851";
const DEFAULT: &str = "nvcr.io/nvidia/base/ubuntu@sha256:7e0f726d635d440d28a7f18e6498d3bdb76c7038bd4c90a090c21eb7c9f40686";

pub(super) fn inputs() -> GatewayInputs {
    GatewayInputs {
        docker0_ip: Ipv4Addr::new(172, 17, 0, 1),
        supervisor_image: ImageRef::from_str(SUPERVISOR).unwrap(),
        sandbox_runtime_image: ImageRef::from_str(RUNTIME).unwrap(),
        default_image: ImageRef::from_str(DEFAULT).unwrap(),
        max_payload_bytes: 1_048_576,
        otlp_token: OtlpToken::new(Zeroizing::new("tok-123_ABC.x~y".into())).unwrap(),
    }
}

pub(super) fn rendered() -> String {
    gateway_toml(&inputs()).unwrap()
}

fn parsed() -> Table {
    rendered().parse::<Table>().unwrap()
}

fn at<'a>(t: &'a Table, path: &[&str]) -> &'a Value {
    let (first, rest) = path.split_first().unwrap();
    rest.iter().fold(&t[*first], |v, k| &v[*k])
}

fn registration<'a>(t: &'a Table, name: &str) -> &'a Value {
    let all = at(t, &["openshell", "gateway", "interceptors"])
        .as_array()
        .unwrap();
    all.iter()
        .find(|r| r["name"].as_str() == Some(name))
        .unwrap()
}

#[test]
fn render_gateway_toml_snapshot() {
    insta::assert_snapshot!("gateway_toml", rendered());
}

#[test]
fn render_gateway_env_snapshot() {
    insta::assert_snapshot!("gateway_env", gateway_env(&inputs()).unwrap());
}

#[test]
fn render_is_deterministic() {
    assert_eq!(rendered(), rendered());
    assert_eq!(gateway_env(&inputs()), gateway_env(&inputs()));
}

#[test]
fn render_toml_parses() {
    let t = parsed();
    assert_eq!(at(&t, &["openshell", "version"]).as_integer(), Some(2));
    let docker = at(&t, &["openshell", "drivers", "docker"]);
    assert_eq!(docker["host_gateway_ip"].as_str(), Some("172.17.0.1"));
}

#[test]
fn ops_006_gateway_toml_images_by_digest() {
    // contract: OPS-006
    let t = parsed();
    let docker = at(&t, &["openshell", "drivers", "docker"]);
    for (key, want) in [
        ("supervisor_image", SUPERVISOR),
        ("sandbox_runtime_image", RUNTIME),
        ("default_image", DEFAULT),
    ] {
        assert_eq!(docker[key].as_str(), Some(want), "{key}");
    }
}

#[test]
fn sec_009_rendered_images_by_digest() {
    // contract: SEC-009
    let toml = rendered();
    let images: Vec<&str> = toml
        .lines()
        .filter(|l| l.contains("_image ") || l.starts_with("default_image"))
        .filter_map(|l| l.split('"').nth(1))
        .collect();
    assert_eq!(images.len(), 3, "{images:?}");
    for image in images {
        let parsed = ImageRef::from_str(image);
        assert!(parsed.is_ok(), "{image} is not digest-pinned");
    }
}

#[test]
fn icp_007_rendered_bindings_match_manifest() {
    // contract: ICP-007
    let t = parsed();
    for (name, order, phase, policy, rpcs) in [
        ("fort", 0, "validate", "fail_closed", &VALIDATE_RPCS[..]),
        (
            "fort-audit",
            10,
            "post_commit",
            "fail_open",
            &AUDIT_RPCS[..],
        ),
    ] {
        let r = registration(&t, name);
        assert_eq!(r["binding_policy"].as_str(), Some("exact"));
        assert_eq!(r["order"].as_integer(), Some(order));
        assert_eq!(r["failure_policy"].as_str(), Some(policy));
        let bound: Vec<&str> = r["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| {
                assert_eq!(b["phases"].as_array().unwrap(), &[Value::from(phase)]);
                assert_eq!(b["failure_policy"].as_str(), Some(policy));
                b["rpc"].as_str().unwrap()
            })
            .collect();
        let want: Vec<String> = rpcs.iter().map(|r| route_of(r)).collect();
        assert_eq!(bound, want, "{name}");
    }
    // design/07 §3.4: the RPCs bound at OpenShell v0.1.9 (every interceptable one but
    // StopSandbox), and the 12 audited.
    let mut validate = VALIDATE_RPCS.to_vec();
    validate.sort_unstable();
    let mut want: Vec<&str> = UPSTREAM_V019
        .iter()
        .map(|(_, m)| *m)
        .filter(|m| *m != "StopSandbox")
        .collect();
    want.sort_unstable();
    assert_eq!(validate, want);
    assert!(AUDIT_RPCS.iter().all(|r| VALIDATE_RPCS.contains(r)));
}

/// Upstream v0.1.9's interceptable RPCs, as `(service, method)`: `INTERCEPTABLE_METHODS` and
/// `INTERCEPTABLE_SANDBOX_UPDATE_METHODS` of `crates/openshell-gateway-interceptors/src/routes.rs`
/// at `ce58cf8`, copied by hand; a new pin must re-copy them (conformance diff, ICP-007).
const UPSTREAM_V019: [(&str, &str); 30] = [
    ("openshell.v1.OpenShell", "CreateSandbox"),
    ("openshell.v1.OpenShell", "AttachSandboxProvider"),
    ("openshell.v1.OpenShell", "DetachSandboxProvider"),
    ("openshell.v1.OpenShell", "DeleteSandbox"),
    ("openshell.v1.OpenShell", "StopSandbox"),
    ("openshell.v1.OpenShell", "StartSandbox"),
    ("openshell.v1.OpenShell", "SuspendSandbox"),
    ("openshell.v1.OpenShell", "ResumeSandbox"),
    ("openshell.v1.OpenShell", "CreateSshSession"),
    ("openshell.v1.OpenShell", "ExposeService"),
    ("openshell.v1.OpenShell", "DeleteService"),
    ("openshell.v1.OpenShell", "RevokeSshSession"),
    ("openshell.v1.OpenShell", "CreateProvider"),
    ("openshell.v1.OpenShell", "ImportProviderProfiles"),
    ("openshell.v1.OpenShell", "UpdateProviderProfiles"),
    ("openshell.v1.OpenShell", "UpdateProvider"),
    ("openshell.v1.OpenShell", "ConfigureProviderRefresh"),
    ("openshell.v1.OpenShell", "RotateProviderCredential"),
    ("openshell.v1.OpenShell", "DeleteProviderRefresh"),
    ("openshell.v1.OpenShell", "DeleteProvider"),
    ("openshell.v1.OpenShell", "DeleteProviderProfile"),
    ("openshell.v1.OpenShell", "UpdateConfig"),
    ("openshell.v1.OpenShell", "SubmitPolicyAnalysis"),
    ("openshell.v1.OpenShell", "ApproveDraftChunk"),
    ("openshell.v1.OpenShell", "RejectDraftChunk"),
    ("openshell.v1.OpenShell", "ApproveAllDraftChunks"),
    ("openshell.v1.OpenShell", "EditDraftChunk"),
    ("openshell.v1.OpenShell", "UndoDraftChunk"),
    ("openshell.v1.OpenShell", "ClearDraftChunks"),
    ("openshell.v1.SandboxUpdates", "UpdateSandbox"),
];

#[test]
fn icp_007_binds_every_v019_interceptable_rpc() {
    // contract: ICP-007
    // Fort binds every upstream interceptable RPC under its own service, except StopSandbox.
    let bound: Vec<String> = VALIDATE_RPCS.iter().map(|r| route_of(r)).collect();
    for (service, method) in UPSTREAM_V019 {
        let route = format!("{service}/{method}");
        assert_eq!(bound.contains(&route), method != "StopSandbox", "{route}");
    }
    assert_eq!(bound.len(), UPSTREAM_V019.len() - 1);
}

#[test]
fn icp_007_stop_sandbox_unbound() {
    // contract: ICP-007 (the owner's `1A` exception: the stop switch never depends on the
    // interceptor or the gateway's extension credential)
    let t = parsed();
    for name in ["fort", "fort-audit"] {
        let r = registration(&t, name);
        let any_stop = r["bindings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["rpc"].as_str().unwrap().ends_with("/StopSandbox"));
        assert!(!any_stop, "{name}");
    }
    assert!(!VALIDATE_RPCS.contains(&"StopSandbox"));
}

#[test]
fn enf_020_rendered_middleware_registration() {
    // contract: ENF-020
    let t = parsed();
    let all = at(&t, &["openshell", "supervisor", "middleware"])
        .as_array()
        .unwrap();
    assert_eq!(all.len(), 1);
    let m = &all[0];
    for (key, want) in [
        ("name", "fort-mcp"),
        ("grpc_endpoint", "https://127.0.0.1:7444"),
        ("tls_ca_cert_path", "/etc/fort/ca.pem"),
        ("audience", "urn:openshell:extension:middleware:fort-mcp"),
        ("timeout", "500ms"),
    ] {
        assert_eq!(m[key].as_str(), Some(want), "{key}");
    }
    assert_eq!(m["allow_insecure_transport"].as_bool(), Some(false));
    assert_eq!(m["max_payload_bytes"].as_integer(), Some(1_048_576));
    // Exactly the binding Fort's `Describe` advertises (`middleware/describe.rs`), so the gateway
    // runs no other one Fort might add by mistake.
    assert_eq!(m["binding_policy"].as_str(), Some("exact"));
    assert_eq!(
        m["bindings"].as_array().unwrap(),
        &[Value::from("http_request_pre_credentials")]
    );
    let mut i = inputs();
    i.max_payload_bytes = 2_000_000;
    let t: Table = gateway_toml(&i).unwrap().parse().unwrap();
    let m = &at(&t, &["openshell", "supervisor", "middleware"])[0];
    assert_eq!(m["max_payload_bytes"].as_integer(), Some(2_000_000));
}

#[test]
fn ops_002_env_sets_telemetry_off() {
    // contract: OPS-002
    let env = gateway_env(&inputs()).unwrap();
    let telemetry: Vec<&str> = env
        .lines()
        .filter(|l| l.starts_with("OPENSHELL_TELEMETRY_ENABLED"))
        .collect();
    assert_eq!(telemetry, ["OPENSHELL_TELEMETRY_ENABLED=false"]);
    assert!(
        env.contains("OTEL_EXPORTER_OTLP_LOGS_HEADERS=authorization=Bearer%20tok-123_ABC.x~y\n")
    );
    assert!(!env.contains("Bearer "));
}

#[test]
fn ops_002_token_debug_redacted() {
    // contract: OPS-002
    let i = inputs();
    assert_eq!(format!("{:?}", i.otlp_token), "[redacted]");
    assert!(!format!("{i:?}").contains("tok-123"));
}

#[test]
fn render_refuses_bad_token() {
    for bad in [
        "",
        "a b",
        "a\nOPENSHELL_TELEMETRY_ENABLED=true",
        "a%20b",
        "tok\"en",
    ] {
        let r = OtlpToken::new(Zeroizing::new(bad.into()));
        assert!(matches!(r, Err(RenderError::Invalid { .. })), "{bad:?}");
    }
}

#[test]
fn render_refuses_bad_docker0() {
    for ip in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(224, 0, 0, 1),
    ] {
        let mut i = inputs();
        i.docker0_ip = ip;
        let r = gateway_toml(&i);
        assert!(
            matches!(
                r,
                Err(RenderError::Invalid {
                    key: "host_gateway_ip",
                    ..
                })
            ),
            "{ip}"
        );
    }
}

#[test]
fn render_refuses_payload_out_of_range() {
    for n in [0, 4_194_305] {
        let mut i = inputs();
        i.max_payload_bytes = n;
        let r = gateway_toml(&i);
        assert!(matches!(
            r,
            Err(RenderError::Invalid {
                key: "max_payload_bytes",
                ..
            })
        ));
    }
}

// contract: PRV-001
#[test]
fn prv_001_profile_source_constant_is_the_one_the_gateway_is_given() {
    // The gateway names a profile source `<type>/<name>`; fortd's lint skips the "managed by
    // source" answer only for the source it renders itself.
    let text = rendered();
    let line = text
        .lines()
        .find(|l| l.starts_with("provider_profile_sources"))
        .expect("the rendered config names the profile source");
    let field = |key: &str| {
        let rest = line.split(&format!("{key} = \"")).nth(1).expect("the key");
        rest.split('"').next().expect("its value").to_owned()
    };
    let source = format!("{}/{}", field("type"), field("name"));
    assert_eq!(source, crate::client::FORT_PROFILE_SOURCE);
}
