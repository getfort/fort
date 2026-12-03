//! design/07 §7.2 I1–I23 from `MockGateway` through the shell to the real guard, with every log
//! line captured: I23's credential appears in none.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use fort_core::write_intent::WriteKind;
use fort_testkit::gateway::{MockGateway, Verdict, principal, proto_json};
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::support::{Harness, PINNED, Real, op_id, real};

const WS: &str = "sre";
const NAME: &str = "aabc";
const HASH: &str = "sha256:00";
const SECRET: &str = "marker-credential-7f3a";

/// Every event's fields, as text.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

struct Text<'a>(&'a mut String);

impl Visit for Text<'_> {
    fn record_debug(&mut self, f: &Field, v: &dyn std::fmt::Debug) {
        let _ = write!(self.0, "{}={v:?} ", f.name());
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &Attributes<'_>) -> Id {
        let mut line = String::new();
        span.record(&mut Text(&mut line));
        self.0.lock().unwrap().push(line);
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, values: &Record<'_>) {
        let mut line = String::new();
        values.record(&mut Text(&mut line));
        self.0.lock().unwrap().push(line);
    }
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut line = String::new();
        event.record(&mut Text(&mut line));
        self.0.lock().unwrap().push(line);
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

fn create(id: Option<&str>) -> Value {
    let mut v = json!({
        "workspaceScope": {"workspace": WS},
        "name": NAME,
        "labels": {"fort.io/managed-by": "fortd"},
        "annotations": {"fort.io/intent-hash": HASH},
        "spec": {"policy": {"networkMiddlewares": {
            "fort": {"middleware": "fort-mcp", "onError": "fail_closed"}
        }}},
    });
    if let Some(id) = id {
        v["requestId"] = json!(id);
    }
    v
}

fn update(id: &str, extra: &Value) -> Value {
    let mut v = json!({
        "workspaceScope": {"workspace": WS},
        "sandbox": NAME,
        "requestId": id,
        "annotations": {"fort.io/intent-hash": HASH},
    });
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

fn policy() -> Value {
    json!({"networkMiddlewares": {"fort": {"middleware": "fort-mcp"}}})
}

fn expect(v: &Verdict, code: Option<&str>, case: &str) {
    match code {
        None => {
            assert!(v.allowed, "{case}: {v:?}");
            assert_eq!(v.log_annotations["fort.decision"], "allow", "{case}");
        }
        Some(c) => {
            assert!(!v.allowed, "{case}: allowed");
            assert_eq!(v.reason, format!("fort: {c}"), "{case}");
        }
    }
}

async fn check(
    gw: &MockGateway,
    case: &str,
    method: &str,
    who: BTreeMap<String, String>,
    body: Value,
    code: Option<&str>,
) {
    let v = gw.validate(method, who, body).await.unwrap();
    expect(&v, code, case);
}

async fn create_vectors(gw: &MockGateway, g: &Real) {
    let op = || principal::operator(PINNED);
    let id = op_id(1).to_string();
    g.intent(WriteKind::CreateSandbox, op_id(1), WS, NAME, HASH);
    let v = gw
        .validate("CreateSandbox", op(), create(Some(&id)))
        .await
        .unwrap();
    expect(&v, None, "I1");
    assert_eq!(v.log_annotations["fort.op_id"], id);
    assert!(g.intents.is_empty(), "I1 consumed the intent");
    check(
        gw,
        "I2",
        "CreateSandbox",
        op(),
        create(Some(&id)),
        Some("no_write_intent"),
    )
    .await;
    g.intent(WriteKind::CreateSandbox, op_id(3), WS, NAME, HASH);
    let id3 = op_id(3).to_string();
    let other = principal::operator(&"0".repeat(64));
    check(
        gw,
        "I3",
        "CreateSandbox",
        other,
        create(Some(&id3)),
        Some("operator_not_pinned"),
    )
    .await;
    let admin = principal::user("alice", "oidc");
    check(
        gw,
        "I4",
        "CreateSandbox",
        admin,
        create(Some(&id3)),
        Some("caller_not_fortd"),
    )
    .await;
    let dev = principal::user("alice", "local_dev");
    check(
        gw,
        "I5",
        "CreateSandbox",
        dev,
        create(Some(&id3)),
        Some("caller_not_fortd"),
    )
    .await;
    check(
        gw,
        "I6",
        "CreateSandbox",
        op(),
        create(None),
        Some("request_id_required"),
    )
    .await;
    g.intent(WriteKind::CreateSandbox, op_id(7), WS, NAME, "sha256:other");
    let id7 = op_id(7).to_string();
    check(
        gw,
        "I7",
        "CreateSandbox",
        op(),
        create(Some(&id7)),
        Some("no_write_intent"),
    )
    .await;
    let bent = |k: &str, v: Value| {
        let mut b = create(Some(&id3));
        b[k] = v;
        b
    };
    let i8 = bent("workloadTemplate", json!("t"));
    check(
        gw,
        "I8",
        "CreateSandbox",
        op(),
        i8,
        Some("workload_template_forbidden"),
    )
    .await;
    let i9 = bent(
        "serviceExposures",
        json!([{"service": "web", "targetPort": 80}]),
    );
    check(
        gw,
        "I9",
        "CreateSandbox",
        op(),
        i9,
        Some("service_exposure_forbidden"),
    )
    .await;
    let two = json!({"policy": {"networkMiddlewares": {
        "fort": {"middleware": "fort-mcp"}, "x": {"middleware": "other"}}}});
    let i10 = bent("spec", two);
    check(
        gw,
        "I10",
        "CreateSandbox",
        op(),
        i10,
        Some("middleware_binding_invalid"),
    )
    .await;
    let open = json!({"policy": {"networkMiddlewares": {
        "fort": {"middleware": "fort-mcp", "onError": "fail_open"}}}});
    let i10b = bent("spec", open);
    check(
        gw,
        "I10",
        "CreateSandbox",
        op(),
        i10b,
        Some("middleware_binding_invalid"),
    )
    .await;
    let i11 = bent("spec", json!({}));
    check(
        gw,
        "I11",
        "CreateSandbox",
        op(),
        i11,
        Some("policy_missing"),
    )
    .await;
}

async fn config_vectors(gw: &MockGateway, g: &Real) {
    let op = || principal::operator(PINNED);
    let id = op_id(12).to_string();
    g.intent(WriteKind::UpdatePolicy, op_id(12), WS, NAME, HASH);
    let auto =
        json!({"settingKey": "proposal_approval_mode", "settingValue": {"stringValue": "auto"}});
    let cases = [
        (
            "I12",
            json!({"global": true, "policy": policy()}),
            "global_policy_forbidden",
        ),
        ("I13", auto.clone(), "auto_approval_forbidden"),
        (
            "I14",
            json!({"global": true, "settingKey": "proposal_approval_mode", "settingValue": {"stringValue": "auto"}}),
            "global_policy_forbidden",
        ),
        (
            "I15",
            json!({"mergeOperations": [{"addRule": {"ruleName": "r"}}]}),
            "merge_operations_forbidden",
        ),
    ];
    for (case, extra, code) in cases {
        check(
            gw,
            case,
            "UpdateConfig",
            op(),
            update(&id, &extra),
            Some(code),
        )
        .await;
    }
    let sbx = principal::sandbox("sb-1");
    let with_policy = update(&id, &json!({"policy": policy()}));
    check(
        gw,
        "I16",
        "UpdateConfig",
        sbx,
        with_policy.clone(),
        Some("sandbox_policy_sync_forbidden"),
    )
    .await;
    check(gw, "I17", "UpdateConfig", op(), with_policy, None).await;
}

async fn analysis_and_forbidden(gw: &MockGateway) {
    let sbx = || principal::sandbox("sb-1");
    let summaries = json!({"summaries": [{"sandboxId": "sb-1", "host": "example.com"}]});
    check(gw, "I18", "SubmitPolicyAnalysis", sbx(), summaries, None).await;
    let chunks = json!({"proposedChunks": [{"id": "c1"}]});
    check(
        gw,
        "I19",
        "SubmitPolicyAnalysis",
        sbx(),
        chunks,
        Some("policy_proposals_forbidden"),
    )
    .await;
    let op = || principal::operator(PINNED);
    check(
        gw,
        "I20",
        "SubmitPolicyAnalysis",
        op(),
        json!({}),
        Some("analysis_requires_sandbox"),
    )
    .await;
    let forbidden = [
        ("I21", "ApproveDraftChunk", "approve_draft_chunk"),
        ("I21", "RejectDraftChunk", "reject_draft_chunk"),
        ("I21", "ApproveAllDraftChunks", "approve_all_draft_chunks"),
        ("I21", "EditDraftChunk", "edit_draft_chunk"),
        ("I21", "UndoDraftChunk", "undo_draft_chunk"),
        ("I21", "ClearDraftChunks", "clear_draft_chunks"),
        ("I22", "ExposeService", "expose_service"),
        ("I22", "CreateSshSession", "create_ssh_session"),
        ("I22", "AttachSandboxProvider", "attach_sandbox_provider"),
        ("I22", "DetachSandboxProvider", "detach_sandbox_provider"),
    ];
    for (case, method, code) in forbidden {
        check(
            gw,
            case,
            method,
            op(),
            json!({}),
            Some(&format!("forbidden_{code}")),
        )
        .await;
    }
}

// contract: ICP-001, ICP-002, ICP-004, ICP-009 (I1–I22 through the shell), SEC-002 (I23)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vectors_i1_i23_through_shell() {
    let capture = Capture::default();
    tracing::subscriber::set_global_default(capture.clone()).unwrap();
    let (g, _rx) = real();
    let h = Harness::start(g.clone(), g.clock.clone(), |_| {}).await;
    create_vectors(&h.gw, &g).await;
    config_vectors(&h.gw, &g).await;
    analysis_and_forbidden(&h.gw).await;

    // I23: the credential is a secret field, so the gateway's JSON never carries it.
    let id = op_id(23).to_string();
    let provider = json!({
        "workspaceScope": {"workspace": WS},
        "requestId": id,
        "provider": {"metadata": {"name": "anth"}, "type": "arc-anthropic", "credentials": {"API_KEY": SECRET}},
    });
    let sent = proto_json("CreateProvider", true, provider.clone()).unwrap();
    assert!(!sent.to_string().contains(SECRET));
    g.intent(WriteKind::CreateProvider, op_id(23), WS, "anth", "");
    check(
        &h.gw,
        "I23",
        "CreateProvider",
        principal::operator(PINNED),
        provider,
        None,
    )
    .await;
    h.gw.shell.stop().await;
    let lines = capture.0.lock().unwrap();
    assert!(!lines.is_empty(), "the shell logged");
    assert!(lines.iter().all(|l| !l.contains(SECRET)));
}
