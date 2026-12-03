//! Every captured gateway shape (`tests/fixtures/interceptor/`, copied from
//! `spike/fixtures/interceptor/`) and every bound method, through the translators.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;

use fort_core::control_plane::{
    CommittedOp, ConfigWriteShape, ControlPlaneOp, ForbiddenMethod, PolicyShape, RuntimePrincipal,
};
use fort_core::write_intent::WriteKind;
use prost_types::value::Kind;
use serde_json::{Value, json};

use super::{committed, op, principal};
use crate::interceptor::routes::{AUDITED, INTERCEPTABLE, Route, route, service_of};

pub(super) fn to_struct(v: &Value) -> prost_types::Struct {
    let Value::Object(m) = v else {
        panic!("not an object")
    };
    prost_types::Struct {
        fields: m.iter().map(|(k, v)| (k.clone(), to_value(v))).collect(),
    }
}

fn to_value(v: &Value) -> prost_types::Value {
    let kind = match v {
        Value::Null => Kind::NullValue(0),
        Value::Bool(b) => Kind::BoolValue(*b),
        Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap()),
        Value::String(s) => Kind::StringValue(s.clone()),
        Value::Array(a) => Kind::ListValue(prost_types::ListValue {
            values: a.iter().map(to_value).collect(),
        }),
        Value::Object(_) => Kind::StructValue(to_struct(v)),
    };
    prost_types::Value { kind: Some(kind) }
}

fn fixtures() -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/interceptor");
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let path = e.unwrap().path();
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            let v = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            (name, v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn validate(method: &str, body: &Value) -> ControlPlaneOp {
    op(
        route(service_of(method), method).unwrap(),
        method,
        Some(&to_struct(body)),
        "fort-mcp",
    )
}

fn principal_of(v: &Value) -> HashMap<String, String> {
    serde_json::from_value(v.clone()).unwrap()
}

/// The intent target each validate fixture names (design/07 §3.4).
fn target(op: &ControlPlaneOp) -> (Option<WriteKind>, String, String) {
    match op {
        ControlPlaneOp::CreateSandbox(v) => (None, v.workspace.clone(), v.name.clone()),
        ControlPlaneOp::DeleteSandbox {
            workspace, name, ..
        } => (None, workspace.clone(), name.clone()),
        ControlPlaneOp::UpdateConfig(v) => (None, v.workspace.clone(), v.sandbox.clone()),
        ControlPlaneOp::ProviderWrite {
            kind,
            workspace,
            target,
            ..
        } => (Some(*kind), workspace.clone(), target.clone()),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn every_fixture_translates() {
    let all = fixtures();
    assert_eq!(all.len(), 23, "21 M0 shapes and the two M09b captures");
    for (name, f) in &all {
        let method = f["method"].as_str().unwrap();
        let caller = principal(&principal_of(&f["principal"]));
        assert!(
            matches!(caller, RuntimePrincipal::Operator { .. }),
            "{name}"
        );
        if name.starts_with("validate-") {
            let op = validate(method, &f["proposed_operation"]);
            let (_, ws, target) = target(&op);
            let expected = match method {
                "ImportProviderProfiles" => ("", "user-x"),
                "UpdateProviderProfiles" | "DeleteProviderProfile" => ("", "arc-anthropic"),
                "CreateSandbox" | "UpdateConfig" | "DeleteSandbox" => ("default", "f3"),
                "ConfigureProviderRefresh" => ("default", "probe"),
                _ => ("default", "anth"),
            };
            assert_eq!((ws.as_str(), target.as_str()), expected, "{name}");
        } else {
            let op = committed(method, Some(&to_struct(&f["committed_response"]))).unwrap();
            assert!(!matches!(op, CommittedOp::Unknown { .. }), "{name}");
        }
    }
}

#[test]
fn committed_shapes_match_the_fixtures() {
    let all: BTreeMap<_, _> = fixtures().into_iter().collect();
    let commit = |m: &str| {
        let f = &all[&format!("post_commit-{m}")];
        committed(m, Some(&to_struct(&f["committed_response"]))).unwrap()
    };
    let CommittedOp::SandboxCreated {
        sandbox_id, name, ..
    } = commit("CreateSandbox")
    else {
        panic!()
    };
    assert_eq!(
        (sandbox_id.as_str(), name.as_str()),
        ("649c9875-99d8-451e-9f3f-fc9357312843", "f3")
    );
    let CommittedOp::PolicyCommitted {
        version,
        settings_revision,
        ..
    } = commit("UpdateConfig")
    else {
        panic!()
    };
    assert_eq!((version, settings_revision), (2, 0));
    for (m, kind, name) in [
        (
            "ConfigureProviderRefresh",
            WriteKind::ConfigureProviderRefresh,
            "probe",
        ),
        (
            "RotateProviderCredential",
            WriteKind::RotateProviderCredential,
            "probe",
        ),
        ("UpdateProvider", WriteKind::UpdateProvider, "anth"),
    ] {
        let CommittedOp::ProviderCommitted {
            kind: k, name: n, ..
        } = commit(m)
        else {
            panic!("{m}")
        };
        assert_eq!((k, n.as_str()), (kind, name), "{m}");
    }
    assert_eq!(
        commit("ImportProviderProfiles"),
        CommittedOp::ProfilesCommitted {
            kind: WriteKind::ImportProviderProfiles,
            ids: vec!["user-x".into()]
        }
    );
}

#[test]
fn every_bound_method_translates() {
    for m in INTERCEPTABLE {
        let op = validate(m, &json!({}));
        match route(service_of(m), m).unwrap() {
            Route::Forbidden(f) => assert_eq!(op, ControlPlaneOp::Forbidden { method: f }),
            _ => assert!(
                !matches!(op, ControlPlaneOp::Malformed { .. }),
                "{m}: {op:?}"
            ),
        }
    }
    for m in AUDITED {
        let op = committed(m, Some(&to_struct(&json!({}))));
        if m == "CreateSandbox" {
            // A created sandbox without metadata is unreadable: counted, not recorded.
            assert!(op.is_err());
            continue;
        }
        let op = op.unwrap_or_else(|e| panic!("{m}: {e:?}"));
        assert!(!matches!(op, CommittedOp::Unknown { .. }), "{m}");
    }
    assert_eq!(
        committed("ExposeService", None).unwrap(),
        CommittedOp::Unknown {
            method: "ExposeService".into()
        }
    );
    assert!(committed("CreateSandbox", None).is_err());
    assert_eq!(
        op(
            Route::Forbidden(ForbiddenMethod::CreateSshSession),
            "CreateSshSession",
            None,
            "fort-mcp"
        ),
        ControlPlaneOp::Forbidden {
            method: ForbiddenMethod::CreateSshSession
        }
    );
}

fn detail(op: &ControlPlaneOp) -> &'static str {
    match op {
        ControlPlaneOp::Malformed { method, detail } => {
            assert!(!method.is_empty());
            detail
        }
        other => panic!("not malformed: {other:?}"),
    }
}

// contract: ICP-006 (decode errors are malformed, which the guard and the shell deny)
#[test]
fn icp_006_decode_errors_are_malformed() {
    let cases = [
        (
            "CreateSandbox",
            json!({"workspaceScope": {"allWorkspaces": {}}}),
            "workspace_scope",
        ),
        (
            "DeleteSandbox",
            json!({"requestId": "not-a-uuid"}),
            "request_id",
        ),
        (
            "DeleteSandbox",
            json!({"requestId": "a", "request_id": "b"}),
            "duplicate_field",
        ),
        (
            "UpdateConfig",
            json!({"policy": {}, "mergeOperations": [{}]}),
            "update_config_shape",
        ),
        (
            "ImportProviderProfiles",
            json!({"profiles": [{"profile": {}}]}),
            "profile_id",
        ),
        ("CreateSandbox", json!({"labels": {"a": 1}}), "field_type"),
    ];
    for (m, body, want) in cases {
        assert_eq!(detail(&validate(m, &body)), want, "{m} {body}");
    }
    assert_eq!(
        detail(&op(Route::DeleteSandbox, "DeleteSandbox", None, "fort-mcp")),
        "proposed_operation_missing"
    );
}

#[test]
fn update_config_shapes() {
    let shape = |body: Value| match validate("UpdateConfig", &body) {
        ControlPlaneOp::UpdateConfig(v) => v.shape,
        other => panic!("{other:?}"),
    };
    // I12, I14: global wins over whatever else is set.
    assert_eq!(
        shape(json!({"global": true, "policy": {}, "settingKey": "x"})),
        ConfigWriteShape::Global
    );
    let auto =
        json!({"settingKey": "proposal_approval_mode", "settingValue": {"stringValue": " Auto "}});
    assert_eq!(
        shape(auto),
        ConfigWriteShape::Setting {
            key: "proposal_approval_mode".into(),
            auto_approval: true
        }
    );
    assert_eq!(
        shape(json!({"deleteSetting": true})),
        ConfigWriteShape::DeleteSetting
    );
    assert_eq!(
        shape(json!({"mergeOperations": [{"addRule": {}}]})),
        ConfigWriteShape::MergeOperations
    );
    assert_eq!(shape(json!({})), ConfigWriteShape::Empty);
}

#[test]
fn policy_middleware_shapes() {
    let shape = |mw: Value| match validate(
        "CreateSandbox",
        &json!({"spec": {"policy": {"networkMiddlewares": mw}}}),
    ) {
        ControlPlaneOp::CreateSandbox(v) => v.policy.unwrap(),
        other => panic!("{other:?}"),
    };
    let fort = |on_error: &str| json!({"middleware": "fort-mcp", "onError": on_error});
    assert_eq!(
        shape(json!({"a": fort("")})),
        PolicyShape {
            fort_middleware_entries: 1,
            other_middleware_entries: 0,
            fort_entry_fail_open: false
        }
    );
    assert!(shape(json!({"a": fort("fail_open")})).fort_entry_fail_open);
    // An unknown value counts as fail-open, so it is denied.
    assert!(shape(json!({"a": fort("FAIL_CLOSED")})).fort_entry_fail_open);
    let two = shape(json!({"a": fort("fail_closed"), "b": {"middleware": "other"}}));
    assert_eq!(
        (two.fort_middleware_entries, two.other_middleware_entries),
        (1, 1)
    );
    let ControlPlaneOp::CreateSandbox(v) = validate(
        "CreateSandbox",
        &json!({"workloadTemplate": "t", "serviceExposures": [{}], "awaitMainProcessAttachment": true}),
    ) else {
        panic!()
    };
    assert!(v.policy.is_none() && v.uses_workload_template && v.await_main_process_attachment);
    assert_eq!(v.service_exposures, 1);
}

#[test]
fn principals() {
    let p = |pairs: &[(&str, &str)]| {
        principal(
            &pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    };
    assert_eq!(
        p(&[
            ("kind", "operator"),
            ("provider", "oidc"),
            ("certificate_sha256", "ab")
        ]),
        RuntimePrincipal::Unknown
    );
    assert_eq!(
        p(&[("kind", "operator"), ("provider", "mtls")]),
        RuntimePrincipal::Unknown
    );
    assert_eq!(
        p(&[("kind", "sandbox"), ("sandbox_id", "s1")]),
        RuntimePrincipal::Sandbox {
            sandbox_id: "s1".into()
        }
    );
    assert_eq!(
        p(&[
            ("kind", "user"),
            ("subject", "a"),
            ("provider", "local_dev")
        ]),
        RuntimePrincipal::User {
            subject: "a".into(),
            provider: "local_dev".into()
        }
    );
    assert_eq!(
        p(&[("kind", "peer"), ("replica_id", "r")]),
        RuntimePrincipal::Peer {
            replica_id: "r".into()
        }
    );
    assert_eq!(p(&[("kind", "anonymous")]), RuntimePrincipal::Anonymous);
    assert_eq!(p(&[]), RuntimePrincipal::Unknown);
}
