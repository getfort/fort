//! `RegisterProvider`: the stream's limits, the checks before any write, the request record, the
//! compensation, the lint gate and the per-provider lock.

use std::time::Duration;

use fort_core::ProjectId;
use fort_core::ledger::payload::{EntryBody, RegistrationStage};
use fort_core::provider::{
    CredentialMode, ProviderEnv, ProviderId, ProviderKind, ProviderName, ProviderParams,
    ProviderRecord, ProviderStatus,
};
use fort_core::runtime::RuntimeError;
use fort_proto::v1::{
    CredentialMode as PbMode, ProviderKind as PbKind, SecretField, ValidateBundleRequest,
    ValidateBundleResponse,
};
use fort_store::repos::{ApiRequestRepo, LedgerOutboxRepo, ProviderRepo};
use fort_store::types::TimestampMs;
use fort_testkit::runtime::RuntimeMethod;
use tonic::Code;

use super::super::super::agent_keyed;
use super::super::super::provider_register::REGISTER as METHOD;
use super::super::super::test_world::{projects, source, with_agent};
use super::*;

/// A record to render the sentinel from.
pub fn record() -> ProviderRecord {
    ProviderRecord {
        id: ProviderId::from_ulid(ulid::Ulid(1)),
        project_id: ProjectId::from_ulid(ulid::Ulid(1)),
        name: ProviderName::new("sentinel").unwrap(),
        kind: ProviderKind::OpenaiCompatible,
        mode: CredentialMode::None,
        params: ProviderParams::Openai {},
        template_version: 1,
        profile_id: String::new(),
        profile_sha256: [0; 32],
        env: ProviderEnv::default(),
        status: ProviderStatus::Ready {},
    }
}

async fn row(f: &Fx, name: &str) -> Option<fort_store::types::ProviderRow> {
    let p = ProjectRepo::resolve(&*f.w.store, &OrgId::default(), "sre")
        .await
        .unwrap()
        .unwrap();
    let n = ProviderName::new(name).unwrap();
    f.w.store.get_by_name(&p.id, &n).await.unwrap()
}

async fn outbox(f: &Fx) -> Vec<EntryBody> {
    let items = f.w.store.pending(500).await.unwrap();
    items.into_iter().map(|i| i.draft.body().clone()).collect()
}

fn methods(f: &Fx) -> Vec<RuntimeMethod> {
    f.w.runtime.calls().methods()
}

// contract: PRV-004
#[tokio::test]
async fn prv_004_stream_only() {
    let f = fx().await;
    let refused = |r: Result<RegisterProviderResponse, Status>| {
        let s = r.unwrap_err();
        assert_eq!(s.code(), Code::InvalidArgument, "{s:?}");
    };
    // A secret in the parameters is an unknown field.
    let mut p = params("anthropic");
    p["api_key"] = json!(MARKER);
    let h = header("anthropic", PbKind::Anthropic, PbMode::ApiKey, p, &rid());
    refused(register(&f.w, &[head(h), part(SecretField::ApiKey, b"k")]).await);
    let h = || {
        header(
            "anthropic",
            PbKind::Anthropic,
            PbMode::ApiKey,
            params("anthropic"),
            &rid(),
        )
    };
    // A secret before the header, a second header, and no secret at all.
    refused(register(&f.w, &[part(SecretField::ApiKey, b"k"), head(h())]).await);
    refused(register(&f.w, &[head(h()), head(h())]).await);
    refused(register(&f.w, &[head(h())]).await);
    // Above the field's 4 KiB, in one part or across two.
    refused(register(&f.w, &[head(h()), part(SecretField::ApiKey, &[b'a'; 4097])]).await);
    let half = [b'a'; 2049];
    let two = [
        head(h()),
        part(SecretField::ApiKey, &half),
        part(SecretField::ApiKey, &half),
    ];
    refused(register(&f.w, &two).await);
    // 65 messages, a non-UTF-8 key and a field the mode does not take.
    let mut many = vec![head(h())];
    many.extend((0..64).map(|_| part(SecretField::ApiKey, b"k")));
    refused(register(&f.w, &many).await);
    refused(register(&f.w, &[head(h()), part(SecretField::ApiKey, &[0xff, 0xfe])]).await);
    let gcp = part(SecretField::GcpPrivateKey, b"k");
    refused(register(&f.w, &[head(h()), part(SecretField::ApiKey, b"k"), gcp]).await);
    assert!(row(&f, "anthropic").await.is_none());
    assert!(
        f.w.runtime.calls().writes().len() <= 2,
        "only the workspaces"
    );
    // The limits fit: 4 KiB exactly registers.
    register(&f.w, &[head(h()), part(SecretField::ApiKey, &[b'a'; 4096])])
        .await
        .unwrap();
}

// contract: PRV-010
#[tokio::test]
async fn prv_010_forbidden_implicit() {
    let f = fx().await;
    let cases = [
        compat("https://172.30.0.5/v1", &[]),
        compat("https://10.0.1.12/v1", &[]),
        compat("https://llm.example.com/v1", &["127.0.0.0/8"]),
        compat("https://127.0.0.1/v1", &[]),
    ];
    for p in cases {
        let h = header(
            "compat",
            PbKind::OpenaiCompatible,
            PbMode::ApiKey,
            p,
            &rid(),
        );
        let s = register(&f.w, &[head(h), part(SecretField::ApiKey, b"k")])
            .await
            .unwrap_err();
        assert_eq!(s.code(), Code::InvalidArgument);
        assert_eq!(reason(&s), "provider_endpoint_forbidden");
    }
    assert!(row(&f, "compat").await.is_none());
    assert!(!methods(&f).contains(&RuntimeMethod::RegisterProvider));
}

// contract: PRV-005 (C2: a private address of a host name needs allowed_ips; no lookup, no pass)
#[tokio::test]
async fn prv_compat_dns_checked() {
    let f = fx().await;
    let ip = "192.168.1.9".parse().unwrap();
    f.w.dns
        .0
        .lock()
        .unwrap()
        .insert("llm.example.com".into(), vec![ip]);
    let try_with = |allowed: &'static [&'static str], name: &'static str| {
        let h = header(
            name,
            PbKind::OpenaiCompatible,
            PbMode::ApiKey,
            compat("https://llm.example.com/v1", allowed),
            &rid(),
        );
        vec![head(h), part(SecretField::ApiKey, b"k")]
    };
    let s = register(&f.w, &try_with(&[], "a")).await.unwrap_err();
    assert_eq!(reason(&s), "provider_address_private");
    register(&f.w, &try_with(&["192.168.1.0/24"], "b"))
        .await
        .unwrap();
    f.w.dns.0.lock().unwrap().clear();
    let s = register(&f.w, &try_with(&["192.168.1.0/24"], "c"))
        .await
        .unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::Unavailable, "dns_unavailable")
    );
}

// contract: RTM-005
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one registration per kind and mode")]
async fn rtm_005_store_scan() {
    let logs = Logs::default();
    let sink = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let f = fx().await;
    f.w.dns
        .0
        .lock()
        .unwrap()
        .insert("llm.example.com".into(), vec!["8.8.8.8".parse().unwrap()]);
    let m = MARKER.as_bytes();
    let aws = || {
        vec![
            part(SecretField::AwsAccessKeyId, m),
            part(SecretField::AwsSecretAccessKey, m),
            part(SecretField::AwsSessionToken, m),
        ]
    };
    let cases: Vec<(&str, PbKind, PbMode, Value, Vec<RegisterProviderRequest>)> = vec![
        (
            "anthropic",
            PbKind::Anthropic,
            PbMode::ApiKey,
            params("anthropic"),
            vec![part(SecretField::ApiKey, m)],
        ),
        (
            "openai",
            PbKind::Openai,
            PbMode::ApiKey,
            params("openai"),
            vec![part(SecretField::ApiKey, m)],
        ),
        (
            "azure",
            PbKind::AzureOpenai,
            PbMode::ApiKey,
            params("azure-openai"),
            vec![part(SecretField::ApiKey, m)],
        ),
        (
            "compat",
            PbKind::OpenaiCompatible,
            PbMode::ApiKey,
            params("openai-compatible"),
            vec![part(SecretField::ApiKey, m)],
        ),
        (
            "bedrock-a",
            PbKind::Bedrock,
            PbMode::AwsAssumeRole,
            params("bedrock"),
            vec![],
        ),
        (
            "bedrock-s",
            PbKind::Bedrock,
            PbMode::AwsAssumeRoleSourceKeys,
            params("bedrock"),
            aws(),
        ),
        (
            "bedrock-k",
            PbKind::Bedrock,
            PbMode::AwsStaticKeys,
            params("bedrock-static"),
            aws(),
        ),
        (
            "vertex",
            PbKind::Vertex,
            PbMode::GcpServiceAccount,
            params("vertex"),
            vec![part(SecretField::GcpPrivateKey, m)],
        ),
    ];
    let mut ids = Vec::new();
    for (name, kind, mode, p, secrets) in cases {
        let id = rid();
        let mut msgs = vec![head(header(name, kind, mode, p, &id))];
        msgs.extend(secrets);
        let got = register(&f.w, &msgs).await.unwrap();
        assert!(
            !String::from_utf8_lossy(&got.encode_to_vec()).contains(MARKER),
            "{name}"
        );
        assert_eq!(got.provider.unwrap().status, "ready", "{name}");
        ids.push(id);
    }
    assert!(
        !format!("{:?}", f.w.store).contains(MARKER),
        "the store holds the marker"
    );
    let out = f.w.store.pending(500).await.unwrap();
    assert!(!format!("{out:?}").contains(MARKER));
    for id in ids {
        let row = ApiRequestRepo::get(
            &*f.w.store,
            &id.parse().unwrap(),
            TimestampMs::from_millis(0),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!row.result_json.contains(MARKER));
    }
    let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    assert!(!logged.contains(MARKER));
}

// contract: RTM-005 (the record keeps the header-only digest and a secret-free response)
#[tokio::test]
async fn prv_request_record_has_no_secret() {
    let f = fx().await;
    let id = rid();
    let msgs = anthropic("anthropic", &id);
    register(&f.w, &msgs).await.unwrap();
    let rid: OpId = id.parse().unwrap();
    let row = ApiRequestRepo::get(&*f.w.store, &rid, TimestampMs::from_millis(0))
        .await
        .unwrap()
        .unwrap();
    let h = header(
        "anthropic",
        PbKind::Anthropic,
        PbMode::ApiKey,
        params("anthropic"),
        &id,
    );
    let want = agent_keyed::key(rid, METHOD, &h, |h| h.request_id.clear());
    assert_eq!(
        (row.method.as_str(), row.fingerprint),
        (METHOD, want.fingerprint)
    );
    assert!(!row.result_json.contains(MARKER) && !row.is_pending());
    let digest: [u8; 32] = Sha256::digest(MARKER.as_bytes()).into();
    assert_ne!(row.fingerprint, digest);
}

// The refresh fails after the create: the provider is deleted and the row removed; a delete that
// fails too leaves it orphaned, its profile still served.
#[tokio::test]
async fn prv_register_compensation() {
    let f = fx().await;
    let down = || RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    let vertex = |name: &str| {
        let h = header(
            name,
            PbKind::Vertex,
            PbMode::GcpServiceAccount,
            params("vertex"),
            &rid(),
        );
        vec![head(h), part(SecretField::GcpPrivateKey, b"key")]
    };
    f.w.runtime
        .fail_next(RuntimeMethod::RotateProvider, down(), 1);
    let s = register(&f.w, &vertex("vertex")).await.unwrap_err();
    assert_eq!(s.code(), Code::Unavailable);
    assert!(methods(&f).contains(&RuntimeMethod::DeleteProvider));
    assert!(row(&f, "vertex").await.is_none());
    let failed = outbox(&f).await.into_iter().any(|b| {
        matches!(b, EntryBody::ProviderRegistrationFailed(x) if x.stage == RegistrationStage::Refresh)
    });
    assert!(failed);
    assert!(!f.catalog.ids().contains(&"arc-sre-vertex".to_owned()));
    f.w.runtime
        .fail_next(RuntimeMethod::RotateProvider, down(), 1);
    f.w.runtime
        .fail_next(RuntimeMethod::DeleteProvider, down(), 1);
    register(&f.w, &vertex("vertex2")).await.unwrap_err();
    let r = row(&f, "vertex2").await.unwrap();
    assert_eq!(r.record.status, ProviderStatus::Orphaned {});
    assert!(f.catalog.ids().contains(&"arc-sre-vertex2".to_owned()));
}

#[tokio::test]
async fn prv_stable_placeholder_gate() {
    let f = fx().await;
    let vertex = || {
        let h = header(
            "vertex",
            PbKind::Vertex,
            PbMode::GcpServiceAccount,
            params("vertex"),
            &rid(),
        );
        vec![head(h), part(SecretField::GcpPrivateKey, b"key")]
    };
    f.lint.send_replace(LintState::Unknown);
    let s = register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap_err();
    assert_eq!(s.code(), Code::Unavailable);
    f.lint.send_replace(LintState::Ready {
        stable_placeholder: false,
    });
    let s = register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap_err();
    assert_eq!(s.code(), Code::FailedPrecondition);
    register(&f.w, &vertex()).await.unwrap();
    f.lint.send_replace(LintState::Rejected {
        ids: vec!["arc-x".into()],
    });
    let s = register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap_err();
    assert_eq!(s.code(), Code::FailedPrecondition);
    assert!(row(&f, "anthropic").await.is_none());
}

#[tokio::test]
async fn prv_sentinel_id_reserved() {
    let f = fx().await;
    let before = f.catalog.ids();
    let mut h = header(
        "probe-sentinel",
        PbKind::Anthropic,
        PbMode::ApiKey,
        params("anthropic"),
        &rid(),
    );
    "fort".clone_into(&mut h.project);
    let s = register(&f.w, &[head(h), part(SecretField::ApiKey, b"k")])
        .await
        .unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::InvalidArgument, "provider_name_reserved")
    );
    assert_eq!(f.catalog.ids(), before);
    assert!(!methods(&f).contains(&RuntimeMethod::RegisterProvider));
}

#[tokio::test]
async fn prv_register_then_apply() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    let files = with_agent(
        projects(&["sre", "fort"]),
        "sre",
        "a1",
        "providers: [anthropic]\n",
    );
    let validate = || async {
        let req = ValidateBundleRequest {
            project: String::new(),
            bundle: source(&files),
        };
        f.w.unary::<ValidateBundleResponse>("/fort.v1.PolicyService/ValidateBundle", &req)
            .await
            .unwrap()
    };
    let v = validate().await;
    assert!(v.ok, "{:?}", v.diagnostics);
    apply(&f.w, &files, "").await.unwrap();
    let r = row(&f, "anthropic").await.unwrap();
    f.w.store
        .set_status(&r.record.id, ProviderStatus::Deleting {}, None)
        .await
        .unwrap();
    let v = validate().await;
    assert!(!v.ok, "a provider being deleted is not registered");
}

#[tokio::test]
async fn prv_concurrent_writes_serialized() {
    let f = fx().await;
    f.w.runtime.set_latency(Duration::from_millis(300));
    let deps = f.w.deps.clone();
    let first = anthropic("anthropic", &rid());
    let held = tokio::spawn(async move {
        let body = first.iter().flat_map(frame).collect();
        let resp = router(&deps)
            .oneshot(raw(REGISTER, body, Some("Bearer 1")))
            .await
            .unwrap();
        messages::<RegisterProviderResponse>(resp).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let second = rid();
    let s = register(&f.w, &anthropic("anthropic", &second))
        .await
        .unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::Aborted, "provider_busy")
    );
    let second: OpId = second.parse().unwrap();
    let none = ApiRequestRepo::get(&*f.w.store, &second, TimestampMs::from_millis(0));
    assert!(none.await.unwrap().is_none());
    held.await.unwrap().unwrap();
    // Once the first ends, the name is taken.
    f.w.runtime.set_latency(Duration::ZERO);
    let s = register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap_err();
    assert_eq!(s.code(), Code::AlreadyExists);
}

#[tokio::test]
async fn register_refused_once_draining() {
    // Gate 3 round 3: admission comes before the request id is reserved, so a registration
    // refused by shutdown's drain leaves no pending id to block its retry.
    let f = fx().await;
    assert_eq!(f.w.deps.drain.drain(Duration::from_secs(1)).await, 0);
    let id = rid();
    let s = register(&f.w, &anthropic("anthropic", &id))
        .await
        .unwrap_err();
    assert_eq!(s.code(), Code::Unavailable);
    let op = id.parse().unwrap();
    let row = ApiRequestRepo::get(&*f.w.store, &op, TimestampMs::from_millis(0)).await;
    assert!(row.unwrap().is_none(), "the request id was reserved");
}
