//! The scan's own checks, with no machine (impl-plan §12): the reader fails closed on every
//! way a read can go wrong, passes the healthy `grpcurl -emit-defaults` fixture, and the same
//! fixture with any one forbidden value fails. Each case asserts a failure, never a pass.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

use super::{
    PolicyReader, RELAY_HOST, STATUS_METHOD, ScanError, gateway_images, gateway_of, listed_images,
    mcp_outside_relay, normalise, policy_of, unpinned,
};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn fixture_path() -> PathBuf {
    root().join("tests/e2e/fixtures/security/grpcurl/policy_status_ok.json")
}

fn fixture() -> Value {
    serde_json::from_str(&std::fs::read_to_string(fixture_path()).expect("fixture"))
        .expect("fixture json")
}

/// A reader whose `grpcurl` is a shell stub with this body.
fn stub(body: &str) -> PolicyReader {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "fort-e2e-scan-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("stub dir");
    let program = dir.join("grpcurl");
    std::fs::write(&program, format!("#!/bin/sh\n{body}\n")).expect("stub");
    std::process::Command::new("chmod")
        .args(["755", &program.to_string_lossy()])
        .status()
        .expect("chmod");
    PolicyReader {
        program,
        repo: root(),
        gateway: "127.0.0.1:17670".to_owned(),
    }
}

fn read(r: &PolicyReader) -> Result<Value, ScanError> {
    r.installed_policy("sec-driver-a", "fort-sec")
}

#[test]
fn scan_fails_closed_on_a_missing_reader() {
    let mut r = stub("exit 0");
    r.program = PathBuf::from("/nonexistent/grpcurl");
    assert_eq!(read(&r), Err(ScanError::ReaderMissing));
}

#[test]
fn scan_fails_closed_on_a_failed_call() {
    let r = stub("echo 'Failed to dial target host' >&2; exit 1");
    assert_eq!(read(&r), Err(ScanError::Failed { code: Some(1) }));
}

#[test]
fn scan_fails_closed_when_unauthenticated() {
    for code in ["Unauthenticated", "PermissionDenied"] {
        let r = stub(&format!(
            "printf 'ERROR:\\n  Code: {code}\\n  Message: no\\n' >&2; exit 1"
        ));
        assert_eq!(read(&r), Err(ScanError::Unauthenticated), "{code}");
    }
}

#[test]
fn scan_fails_closed_on_an_unparseable_response() {
    for out in ["not json", "[]", "{\"a\": 1} {\"b\": 2}"] {
        let r = stub(&format!("echo '{out}'"));
        assert_eq!(read(&r), Err(ScanError::Unparseable), "{out}");
    }
}

#[test]
fn scan_fails_closed_without_a_policy() {
    // An empty response is not even the active revision; the active one without its policy
    // is no policy.
    let empty = read(&stub("echo '{\"revision\": {}}'"));
    assert_eq!(empty, Err(ScanError::NotActive));
    let mut gone = fixture();
    gone["revision"].as_object_mut().map(|r| r.remove("policy"));
    assert_eq!(policy_of(&gone), Err(ScanError::NoPolicy));
    // A policy without the vacuity fields: no endpoint shows enforcement and tls ...
    let mut bare = fixture();
    for rule in ["arc_tools", "arc_provider_fake_model"] {
        let e = &mut bare["revision"]["policy"]["networkPolicies"][rule]["endpoints"][0];
        e.as_object_mut().map(|o| o.remove("tls"));
    }
    assert_eq!(policy_of(&bare), Err(ScanError::NoPolicy));
    // ... or there is no middleware.
    let mut none = fixture();
    none["revision"]["policy"]["networkMiddlewares"] = json!({});
    assert_eq!(policy_of(&none), Err(ScanError::NoPolicy));
}

#[test]
fn scan_reads_only_the_active_loaded_revision() {
    // A newer pending revision (the older, active one still enforces), a failed one, and a
    // response without an active version: none is certified.
    for (pointer, value) in [
        ("/revision/version", json!(4)),
        ("/revision/status", json!("POLICY_STATUS_PENDING")),
        ("/revision/status", json!("POLICY_STATUS_FAILED")),
        ("/activeVersion", json!(0)),
    ] {
        let mut status = fixture();
        *status.pointer_mut(pointer).expect("the field") = value.clone();
        assert_eq!(
            policy_of(&status),
            Err(ScanError::NotActive),
            "{pointer}={value}"
        );
    }
}

/// One forbidden value: (what, JSON pointer under the policy, the value, or `None` to remove it).
type Case = (&'static str, String, Option<Value>);

/// Values the allow-lists refuse that a deny-list would let through (Fable at 8c0a291): a TLS
/// mode other than UNSPECIFIED, an absent mode, and an `onError` that is not `fail_closed`.
fn allow_list_cases() -> Vec<Case> {
    let tls = "/networkPolicies/arc_tools/endpoints/0/tls".to_owned();
    let on_error = "/networkMiddlewares/fort/onError".to_owned();
    vec![
        (
            "TERMINATE",
            tls.clone(),
            Some(json!("NETWORK_TLS_MODE_TERMINATE")),
        ),
        ("tls absent", tls, None),
        ("onError misspelt", on_error, Some(json!("FAIL_CLOSED"))),
    ]
}

fn cases() -> Vec<Case> {
    let tools = "/networkPolicies/arc_tools/endpoints/0";
    let at = |p: &str| format!("{tools}{p}");
    vec![
        (
            "AUDIT",
            at("/enforcement"),
            Some(json!("NETWORK_ENFORCEMENT_MODE_AUDIT")),
        ),
        (
            "UNSPECIFIED",
            at("/enforcement"),
            Some(json!("NETWORK_ENFORCEMENT_MODE_UNSPECIFIED")),
        ),
        ("SKIP", at("/tls"), Some(json!("NETWORK_TLS_MODE_SKIP"))),
        (
            "fail_open",
            "/networkMiddlewares/fort/onError".to_owned(),
            Some(json!("fail_open")),
        ),
        (
            "uninspected",
            at("/allowUninspectedCredentials"),
            Some(json!(true)),
        ),
        ("host *", at("/host"), Some(json!("*"))),
        ("host **", at("/host"), Some(json!("**"))),
        (
            "strict false",
            at("/mcp/strictToolNames"),
            Some(json!(false)),
        ),
        ("strict absent", at("/mcp/strictToolNames"), None),
        (
            "all methods true",
            at("/mcp/allowAllKnownMcpMethods"),
            Some(json!(true)),
        ),
        (
            "all methods absent",
            at("/mcp/allowAllKnownMcpMethods"),
            None,
        ),
        (
            "allow glob",
            at("/rules/0/allow/params/name/any/0"),
            Some(json!("echo_*")),
        ),
        (
            "deny glob",
            at("/denyRules/0/params/name/glob"),
            Some(json!("echo_*")),
        ),
    ]
}

fn with(case: &Case) -> Value {
    let mut status = fixture();
    let policy = &mut status["revision"]["policy"];
    let (parent, key) = case.1.rsplit_once('/').expect("a pointer");
    let at = policy.pointer_mut(parent).expect("the case's parent");
    match (&case.2, at) {
        (Some(v), Value::Array(a)) => a[key.parse::<usize>().expect("index")] = v.clone(),
        (Some(v), Value::Object(o)) => {
            o.insert(key.to_owned(), v.clone());
        }
        (None, Value::Object(o)) => {
            o.remove(key);
        }
        other => panic!("{}: {other:?}", case.0),
    }
    status
}

// contract: SEC-003
// contract: POL-019
#[test]
fn scan_passes_a_healthy_policy() {
    let path = fixture_path();
    let r = stub(&format!("cat '{}'", path.display()));
    let policy = read(&r).expect("the healthy fixture reads");
    assert_eq!(normalise(&policy), Vec::<String>::new());
    assert!(mcp_outside_relay(&policy, RELAY_HOST).is_empty());
    for case in cases().into_iter().chain(allow_list_cases()) {
        let policy = policy_of(&with(&case)).expect("still a policy");
        assert!(
            !normalise(&policy).is_empty(),
            "{}: the scan passed it",
            case.0
        );
    }
}

// contract: SEC-006
#[test]
fn sec_006_scanner_finds_mcp_outside_the_relay() {
    let mut status = fixture();
    status["revision"]["policy"]["networkPolicies"]["arc_tools"]["endpoints"][0]["host"] =
        json!("mcp.example.com");
    let policy = policy_of(&status).expect("a policy");
    assert_eq!(mcp_outside_relay(&policy, RELAY_HOST).len(), 1);
}

#[test]
fn reader_calls_only_the_status_method() {
    let marker = std::env::temp_dir().join(format!("fort-e2e-scan-ran-{}", std::process::id()));
    let r = stub(&format!("touch '{}'", marker.display()));
    let args = r.args("sec-driver-a", "fort-sec").expect("valid names");
    let methods: Vec<&String> = args
        .iter()
        .filter(|a| a.contains("openshell.v1."))
        .collect();
    assert_eq!(methods, vec![&STATUS_METHOD.to_owned()]);
    assert_eq!(args.last().map(String::as_str), Some(STATUS_METHOD));
    assert_eq!(args.first().map(String::as_str), Some("-emit-defaults"));
    let body: Value = serde_json::from_str(&args[args.len() - 3]).expect("the -d body");
    assert_eq!(
        body,
        json!({"sandbox": "sec-driver-a", "workspace_scope": {"workspace": "fort-sec"}})
    );
    for (sandbox, ws) in [
        ("a\"b", "ws"),
        ("ok", "x y"),
        ("", "ws"),
        ("ok", &"w".repeat(129)),
    ] {
        assert!(matches!(r.status(sandbox, ws), Err(ScanError::BadName(_))));
    }
    assert!(!marker.exists(), "a refused name started grpcurl");
    let toml =
        "[api]\nendpoint = \"x\"\n[openshell]\nendpoint        = \"https://127.0.0.1:17670\"\n";
    assert_eq!(gateway_of(toml).as_deref(), Some("127.0.0.1:17670"));
    assert_eq!(gateway_of("[api]\nendpoint = \"x\"\n"), None);
}

// contract: SEC-009
#[test]
fn sec_009_scanner_finds_images_without_digest() {
    let pin = format!("@sha256:{}", "a".repeat(64));
    let toml = |default: &str| {
        format!(
            "[openshell.drivers.docker]\ndefault_image           = \"{default}\"\n\
             sandbox_runtime_image   = \"ghcr.io/o/r{pin}\"\nsupervisor_image        = \"ghcr.io/o/s{pin}\"\n"
        )
    };
    let good = gateway_images(&toml(&format!("ghcr.io/o/d{pin}"))).expect("three keys");
    assert_eq!(good.len(), 3);
    assert!(good.iter().all(|(_, r)| !unpinned(r)), "{good:?}");
    // Each field unpinned, truncated, tagged or empty is found; a missing or doubled key fails.
    for bad in [
        "ghcr.io/o/d:latest",
        "ghcr.io/o/d@sha256:abc",
        "ghcr.io/o/d",
        "",
    ] {
        let found = gateway_images(&toml(bad)).expect("three keys");
        assert!(unpinned(&found[0].1), "{bad}");
    }
    let missing = toml("x").replace("supervisor_image", "supervisor");
    assert!(gateway_images(&missing).is_err());
    assert!(gateway_images(&format!("{0}{0}", toml("x"))).is_err());
    let list =
        json!({"agents": [{"name": "a", "imageDigest": format!("r/a{pin}")}, {"name": "b"}]});
    let refs = listed_images(&list, "agents");
    let bad: Vec<_> = refs
        .iter()
        .filter(|(_, r)| unpinned(r))
        .map(|(n, _)| n.as_str())
        .collect();
    assert_eq!(bad, ["b"], "an agent without imageDigest is unpinned");
}
