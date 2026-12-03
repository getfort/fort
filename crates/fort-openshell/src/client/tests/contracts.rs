//! One test per contract of M08b: RTM-001, RTM-003, RTM-005, RTM-006 and ICP-004.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use fort_core::provider::ProviderRotation;
use fort_core::runtime::{Runtime, RuntimeError};
use fort_core::{AgentId, Generation};
use tonic::Code;

use super::providers::{KEY, P, reconfigure, registration, rotate_static};
use super::support::*;
use crate::client::sandbox::create_request;
use crate::client::workspace::rejected;
use crate::client::{ClientConfig, OpenShellRuntime};
use crate::pb::openshell::v1;

const AGENT2: &str = "01JB2K6Y8Q9V3W4X5Y6Z7A8B9F";

fn pairs(p: &[(&str, &str)]) -> BTreeMap<String, String> {
    p.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[tokio::test]
async fn rtm_001_labels() {
    // contract: RTM-001
    let t = harness(Opts::default()).await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    let d = deployment(AGENT, 1);
    let o = t.rt.create_agent(&d, &ws(), op(2)).await.unwrap();
    let project_id = project().id.to_string();
    let labels = pairs(&[
        ("fort.io/managed-by", "fortd"),
        ("fort.io/agent", AGENT),
        ("fort.io/generation", "1"),
        ("fort.io/project", &project_id),
        // The OpenShell version the sandbox is created under (M26a's upgrade rule).
        ("fort.io/openshell", "0.1.9"),
    ]);
    let op_id = op(2).to_string();
    let annotations = pairs(&[
        ("fort.io/agent-id", AGENT),
        ("fort.io/agent-name", "sre-agent"),
        ("fort.io/project-name", "sre"),
        ("fort.io/bundle-hash", &format!("sha256:{}", "0".repeat(64))),
        (
            "fort.io/intent-hash",
            &format!("sha256:{}", "ab".repeat(32)),
        ),
        ("fort.io/apply-id", "01JB2K6Y8Q9V3W4X5Y6Z7A8B9E"),
        ("fort.io/applied-by", "system"),
        ("fort.io/op-id", &op_id),
    ]);
    assert_eq!(o.labels, labels);
    let stored = t.fake.sandboxes();
    assert_eq!((stored.len(), &stored[0].labels), (1, &labels));
    assert_eq!(stored[0].annotations, annotations);
    let sent: Vec<_> = t
        .fake
        .requests()
        .into_iter()
        .filter(|r| r.rpc == "CreateSandbox")
        .collect();
    assert_eq!(
        (&sent[0].labels, &sent[0].annotations),
        (&labels, &annotations)
    );
    let d19 = create_request(&t.rt, &d, &ws(), op(2)).await.unwrap().name;
    assert_eq!(
        (o.sandbox.name.as_str(), d19.len()),
        (d19.as_str(), 19),
        "the D19 name"
    );
}

/// A sandbox the adapter would never create, made with the raw client.
async fn add_raw(t: &T, ws: &str, name: &str, labels: &[(&str, &str)]) {
    let req = v1::CreateSandboxRequest {
        workspace_scope: crate::client::sandbox::scope(ws),
        name: name.to_owned(),
        labels: labels
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        ..Default::default()
    };
    raw(&t.fake).await.create_sandbox(req).await.unwrap();
}

#[tokio::test]
async fn rtm_003_adopt_by_label() {
    // contract: RTM-003
    let t = harness(Opts::default()).await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    let mut ops = project();
    ops.name = n("ops");
    t.rt.ensure_project(&ops, op(2)).await.unwrap();
    let a =
        t.rt.create_agent(&deployment(AGENT, 1), &ws(), op(3))
            .await
            .unwrap();
    let ops_ws = fort_core::runtime::WorkspaceRef::new("ops").unwrap();
    let b =
        t.rt.create_agent(&deployment(AGENT2, 2), &ops_ws, op(4))
            .await
            .unwrap();
    add_raw(&t, WS, "plain", &[]).await;
    let bad = [
        ("fort.io/managed-by", "fortd"),
        ("fort.io/agent", "not-a-ulid"),
        ("fort.io/generation", "01"),
    ];
    add_raw(&t, "ops", "bad", &bad).await;
    let plain_before = t.fake.sandboxes().into_iter().find(|s| s.name == "plain");
    let writes = t.fake.requests().len();

    let paged = ClientConfig {
        list_page_size: 1,
        ..t.cfg.clone()
    };
    let rt = OpenShellRuntime::new(paged, Arc::new(Inputs), Arc::clone(&t.intents)).unwrap();
    let adopted = rt.adopt().await.unwrap();
    let got: HashMap<String, (Option<AgentId>, Option<Generation>)> = adopted
        .iter()
        .map(|x| {
            (
                x.observation.sandbox.name.to_string(),
                (x.agent, x.generation),
            )
        })
        .collect();
    let gen_of = |g: u64| Some(Generation::new(g).unwrap());
    let want = HashMap::from([
        (a.sandbox.name.to_string(), (Some(n(AGENT)), gen_of(1))),
        (b.sandbox.name.to_string(), (Some(n(AGENT2)), gen_of(2))),
        ("bad".to_owned(), (None, None)),
    ]);
    assert_eq!(got, want, "labelled only, across workspaces and pages");
    assert_eq!(t.fake.requests().len(), writes, "adopt only reads");
    let plain_after = t.fake.sandboxes().into_iter().find(|s| s.name == "plain");
    assert_eq!(
        plain_after, plain_before,
        "the unlabelled sandbox is untouched"
    );
}

#[tokio::test]
async fn rtm_005_secret_passthrough() {
    // contract: RTM-005
    const MARKER: &str = "MARKER-5f1c9e7a2b";
    const MATERIAL: &str = "MARKER-pk-8d3e4f61";
    let (logs, _guard) = capture_logs();
    let t = harness(Opts::default()).await;
    let w = ws();
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    t.fake
        .fail_next("CreateProvider", Code::Unavailable, "transient blip", 1);
    let reg = registration(P, MARKER, op(2));
    let created = t.rt.register_provider(&w, reg, op(2)).await.unwrap();
    let stored = t.fake.provider_credentials(WS, P).unwrap();
    assert_eq!(stored.get(KEY).map(String::as_str), Some(MARKER), "sent");
    let refresh = reconfigure(P, MATERIAL, op(3));
    let refreshed = t.rt.rotate_provider(&w, refresh, op(3)).await.unwrap();

    let echo = format!("bad credential {MARKER}");
    t.fake
        .fail_next("CreateProvider", Code::InvalidArgument, &echo, 1);
    let reg = registration("openai", MARKER, op(4));
    let echoed = t.rt.register_provider(&w, reg, op(4)).await.unwrap_err();
    assert_eq!(echoed, rejected("INVALID_ARGUMENT", "[redacted]"));

    t.fake.fail_next(
        "CreateProvider",
        Code::InvalidArgument,
        "key k9Z rejected",
        1,
    );
    let reg = registration("openai", "k9Z", op(5));
    let short = t.rt.register_provider(&w, reg, op(5)).await.unwrap_err();
    assert_eq!(short, rejected("INVALID_ARGUMENT", "[redacted]"));

    let text = logs.text();
    assert!(text.contains("transient blip"), "the capture works: {text}");
    let shown = format!("{created:?} {refreshed:?} {echoed:?} {short:?}");
    for secret in [MARKER, MATERIAL, "k9Z"] {
        assert!(!text.contains(secret), "logged: {secret}");
        assert!(!shown.contains(secret), "returned: {secret}");
    }
}

#[tokio::test]
async fn rtm_006_request_id_resume() {
    // contract: RTM-006
    let t = harness(Opts {
        interceptor: true,
        ..Opts::default()
    })
    .await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    let d = deployment(AGENT, 1);
    t.fake
        .fail_next("CreateSandbox", Code::Unavailable, "down", 5);
    let counted = t.clock.0.load(Ordering::Relaxed);
    let r = t.rt.create_agent(&d, &ws(), op(2)).await;
    assert!(matches!(r, Err(RuntimeError::Unavailable { .. })), "{r:?}");
    let creates = || -> Vec<_> {
        let all = t.fake.requests();
        all.into_iter()
            .filter(|r| r.rpc == "CreateSandbox")
            .collect()
    };
    let ids: Vec<_> = creates().into_iter().map(|r| r.request_id).collect();
    assert_eq!(
        ids,
        vec![op(2).to_string(); 5],
        "every attempt carries the op's id"
    );
    let registered = t.clock.0.load(Ordering::Relaxed) - counted;
    assert_eq!(registered, 5, "one intent before each attempt");

    let first = t.rt.create_agent(&d, &ws(), op(2)).await.unwrap();
    assert_eq!(
        t.seen.lock().unwrap().last().cloned(),
        Some(("CreateSandbox".into(), true))
    );
    let again = t.rt.create_agent(&d, &ws(), op(2)).await.unwrap();
    assert_eq!(again, first, "the same answer");
    assert!(
        creates().last().unwrap().replayed,
        "answered from the replay table"
    );

    let by_name = t.rt.create_agent(&d, &ws(), op(3)).await.unwrap();
    assert_eq!(by_name.sandbox.id, first.sandbox.id, "resolved by name");
    assert_eq!(
        t.fake.sandboxes().len(),
        1,
        "one sandbox per (agent, generation)"
    );
}

/// Every interceptable write of a lifecycle, in order.
const WRITES: [&str; 8] = [
    "CreateSandbox",
    "UpdateConfig",
    "CreateProvider",
    "ConfigureProviderRefresh",
    "UpdateProvider",
    "RotateProviderCredential",
    "DeleteProvider",
    "DeleteSandbox",
];

#[tokio::test]
async fn icp_004_intent_before_every_write() {
    // contract: ICP-004
    let t = harness(Opts {
        interceptor: true,
        ..Opts::default()
    })
    .await;
    let rt = &t.rt;
    rt.ensure_project(&project(), op(1)).await.unwrap();
    let dep = deployment(AGENT, 1);
    let obs = rt.create_agent(&dep, &ws(), op(2)).await.unwrap();
    let sbx = obs.sandbox.clone();
    rt.update_policy(&sbx, &dep, obs.resource_version, op(3))
        .await
        .unwrap();
    let w = ws();
    let reg = registration(P, "sk-0123456789", op(4));
    rt.register_provider(&w, reg, op(4)).await.unwrap();
    let refresh = reconfigure(P, "pk-0123456789", op(5));
    rt.rotate_provider(&w, refresh, op(5)).await.unwrap();
    let rotation = rotate_static(P, "sk-new-0123456789", op(6));
    rt.rotate_provider(&w, rotation, op(6)).await.unwrap();
    let remint = ProviderRotation::RefreshRotate {
        name: n(P),
        credential_key: n("GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN"),
        request_id: op(7),
    };
    rt.rotate_provider(&w, remint, op(7)).await.unwrap();
    rt.delete_provider(&w, &n(P), op(8)).await.unwrap();
    rt.delete(&sbx, op(9)).await.unwrap();
    let seen = t.seen.lock().unwrap().clone();
    let want = WRITES.map(|m| (m.to_owned(), true));
    assert_eq!(seen, want, "every write matched one intent");
    assert!(t.intents.is_empty(), "each intent consumed");

    let replay = create_request(rt, &dep, &ws(), op(2)).await.unwrap();
    let denied = raw(&t.fake).await.create_sandbox(replay).await.unwrap_err();
    assert_eq!(
        denied.code(),
        Code::PermissionDenied,
        "a consumed intent admits nothing"
    );

    let full = harness(Opts {
        interceptor: true,
        capacity: 0,
        ..Opts::default()
    })
    .await;
    full.rt.ensure_project(&project(), op(1)).await.unwrap();
    let res = full.rt.create_agent(&dep, &ws(), op(2)).await;
    assert!(
        matches!(res, Err(RuntimeError::Unavailable { .. })),
        "{res:?}"
    );
    let sent = full.fake.requests();
    assert!(
        sent.iter().all(|r| r.rpc != "CreateSandbox"),
        "not attempted"
    );
}
