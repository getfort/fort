//! grpcurl's two error forms, a streamed `ExecSandbox` answer, base64, and the raw writes that
//! must reach the interceptor's intent check.

use serde_json::{Value, json};

use crate::grpc::{
    admissible_spec, create_sandbox_body, exec_out, parse_status, parse_stream, policy_update_body,
    random_uuid, uuid_v4,
};
use crate::util::b64decode;

/// What grpcurl v1.9.4 writes to stderr for a refused unary call with `-format-error`:
/// `google.rpc.Status` through its JSON formatter, indented by two spaces.
const UNARY_STDERR: &str = "{\n  \"code\": 7,\n  \"message\": \"gateway interceptor 'fort' failed closed: unavailable\",\n  \"details\": [\n    {\n      \"@type\": \"type.googleapis.com/google.rpc.ErrorInfo\",\n      \"reason\": \"no_write_intent\"\n    }\n  ]\n}\n";

#[test]
fn the_formatted_status_is_read_from_stderr() {
    let s = parse_status("", UNARY_STDERR).unwrap();
    assert_eq!(s.code, "PermissionDenied");
    assert!(
        s.message
            .starts_with("gateway interceptor 'fort' failed closed")
    );
    // A stream refused after two events: they are on stdout, the status on stderr. The events
    // are never read as a status, and the stdout layout is the success one.
    let events = "{\n  \"stdout\": {\n    \"data\": \"aGk=\"\n  }\n}\n{\n  \"stderr\": {\n    \"data\": \"eA==\"\n  }\n}\n";
    let stream_err = "{\n  \"code\": 4,\n  \"message\": \"execution timed out\"\n}\n";
    let s = parse_status(events, stream_err).unwrap();
    assert_eq!(
        (s.code.as_str(), s.message.as_str()),
        ("DeadlineExceeded", "execution timed out")
    );
    assert_eq!(parse_stream(events).unwrap().len(), 2);
    // Stdout alone never yields a status, even one shaped like it.
    assert!(parse_status("{\"code\": 7, \"message\": \"x\"}", "").is_none());
    // A line of text before the JSON, and a code by name, are both read.
    let named =
        "Warning: something\n{\n  \"code\": \"PERMISSION_DENIED\",\n  \"message\": \"m\"\n}\n";
    assert_eq!(parse_status("", named).unwrap().code, "PermissionDenied");
}

#[test]
fn the_text_error_form_is_read_from_stderr() {
    let err = "ERROR:\n  Code: InvalidArgument\n  Message: policy middleware validation failed: ValidateConfig failed\n";
    let s = parse_status("", err).unwrap();
    assert_eq!(
        (s.code.as_str(), s.message.as_str()),
        (
            "InvalidArgument",
            "policy middleware validation failed: ValidateConfig failed"
        )
    );
    // A transport failure carries no status: never mistaken for a refusal.
    assert!(
        parse_status(
            "",
            "Failed to dial target host \"127.0.0.1:17670\": connection refused"
        )
        .is_none()
    );
}

#[test]
fn a_stream_is_several_json_values() {
    let out = "{\n  \"stdout\": {\n    \"data\": \"aGk=\"\n  }\n}\n{\n  \"stderr\": {\"data\": \"eA==\"}\n}\n{\n  \"exit\": {}\n}\n";
    let events = parse_stream(out).unwrap();
    assert_eq!(events.len(), 3);
    let e = exec_out(&events).unwrap();
    assert_eq!(
        (e.text().as_str(), e.stderr.as_slice(), e.code),
        ("hi", b"x".as_slice(), 0)
    );
    let failed = exec_out(&[json!({"exit": {"exitCode": 3}})]).unwrap();
    assert_eq!(failed.code, 3);
    assert_eq!(
        exec_out(&[]).unwrap().code,
        -1,
        "no exit event is not success"
    );
}

#[test]
fn base64_decodes_and_refuses_junk() {
    assert_eq!(b64decode("aGVsbG8gd29ybGQ=").unwrap(), b"hello world");
    assert_eq!(b64decode("AAEC/w").unwrap(), [0, 1, 2, 255]);
    assert!(b64decode("not*base64").is_err());
}

/// A live sandbox's `GetSandbox` answer, shortened (spike `getsandbox-e1c.json` shape).
fn live() -> Vec<Value> {
    vec![json!({"sandbox": {"metadata": {"name": "drv-1"}, "spec": {
        "template": {"image": "fort-e2e/driver@sha256:cc"},
        "policy": {"version": 1, "networkMiddlewares": {"fort": {
            "name": "fort", "middleware": "fort", "onError": "fail_closed",
            "config": {"agent_id": "a", "generation": 1.0, "bundle_hash": "b", "kind": "mcp"},
            "endpoints": {"include": ["host.openshell.internal"]}}}},
        "providers": ["claude"], "environment": {"K": "v"}, "restartPolicy": "SANDBOX_RESTART_POLICY_NEVER"}}})]
}

fn live_spec() -> Value {
    admissible_spec(&live()).unwrap()
}

/// The UUIDs the guard accepts (`fort_core::runtime::OpId`): lowercase, hyphenated, version 4,
/// RFC 9562 variant.
fn is_op_id(s: &str) -> bool {
    let b = s.as_bytes();
    s.len() == 36
        && b.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(c)
            }
        })
        && b[14] == b'4'
        && matches!(b[19], b'8' | b'9' | b'a' | b'b')
}

#[test]
fn request_ids_are_version_4_uuids() {
    // contract: ICP-004
    assert_eq!(uuid_v4([0xff; 16]), "ffffffff-ffff-4fff-bfff-ffffffffffff");
    assert_eq!(uuid_v4([0; 16]), "00000000-0000-4000-8000-000000000000");
    let (a, b) = (random_uuid().unwrap(), random_uuid().unwrap());
    assert!(is_op_id(&a) && is_op_id(&b), "{a} {b}");
    assert_ne!(a, b, "a fresh id per request");
}

#[test]
fn only_the_template_and_policy_of_a_live_spec_are_copied() {
    // contract: ICP-004
    let spec = live_spec();
    // Sorted: with serde_json's `preserve_order` (a workspace build turns it on through
    // cedar-policy-core) the keys come in insertion order, not alphabetical.
    let mut keys: Vec<&String> = spec.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["policy", "template"]);
    assert_eq!(
        spec["policy"]["networkMiddlewares"]["fort"]["onError"],
        "fail_closed"
    );
    let mut no_policy = live();
    no_policy[0]["sandbox"]["spec"]["policy"] = Value::Null;
    assert!(admissible_spec(&no_policy).is_err());
    assert!(admissible_spec(&[]).is_err());
}

#[test]
fn the_create_passes_every_check_before_the_intent() {
    // contract: ICP-004
    let spec = live_spec();
    let id = random_uuid().unwrap();
    let b = create_sandbox_body("e2e", "e2e-copied-1", &spec, &id);
    // The guard's order (design/07 §3.4): request id, managed label, one fail-closed Fort entry
    // and no other middleware, no template, exposure or attachment wait; then the intent.
    assert!(is_op_id(b["requestId"].as_str().unwrap()));
    assert_eq!(b["labels"]["fort.io/managed-by"], "fortd");
    let mws = b["spec"]["policy"]["networkMiddlewares"]
        .as_object()
        .unwrap();
    assert_eq!(mws.len(), 1);
    assert_eq!(mws["fort"]["middleware"], "fort");
    assert_eq!(mws["fort"]["onError"], "fail_closed");
    for absent in [
        "workloadTemplate",
        "serviceExposures",
        "awaitMainProcessAttachment",
        "annotations",
    ] {
        assert!(b.get(absent).is_none(), "{absent}");
    }
    assert_eq!(b["spec"]["template"]["image"], "fort-e2e/driver@sha256:cc");
    assert!(b["spec"].get("providers").is_none() && b["spec"].get("environment").is_none());
    assert_eq!(
        (
            b["workspaceScope"]["workspace"].as_str(),
            b["name"].as_str()
        ),
        (Some("e2e"), Some("e2e-copied-1"))
    );
}

#[test]
fn the_update_is_a_sandbox_policy_write_not_a_setting() {
    // contract: ICP-006
    let spec = live_spec();
    let b = policy_update_body("e2e", "prov-1", &spec["policy"], &random_uuid().unwrap());
    assert!(is_op_id(b["requestId"].as_str().unwrap()));
    assert_eq!(b["sandbox"], "prov-1");
    assert_eq!(b["policy"], spec["policy"]);
    // Any of these would be refused before the intent (settings_forbidden, global_…, merge_…).
    for absent in [
        "settingKey",
        "settingValue",
        "deleteSetting",
        "global",
        "mergeOperations",
    ] {
        assert!(b.get(absent).is_none(), "{absent}");
    }
}
