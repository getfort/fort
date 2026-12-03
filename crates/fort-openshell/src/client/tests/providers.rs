//! Providers against the fake (design/08 §2.4, §3.1, §3.3; D2, D5, D12–D14, E4 (b)).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use fort_core::SandboxId;
use fort_core::provider::{
    ProviderRegistration, ProviderRotation, ProviderRuntimeStatus, RefreshConfig, RefreshRecovery,
    RefreshStrategy, RotationReport, SandboxCredentialState as State, SecretString,
};
use fort_core::runtime::{DeleteOutcome, OpId, Runtime, RuntimeError};
use tonic::Code;

use super::support::*;
use crate::client::providers::worst;
use crate::client::workspace::rejected;
use crate::client::{ClientConfig, OpenShellRuntime};
use crate::fake_server::{ProviderReadiness, RefreshRecovery as Fr, RefreshScript};
use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::v1;

/// The provider most tests use.
pub(super) const P: &str = "anthropic";
/// Its credential's variable.
pub(super) const KEY: &str = "ANTHROPIC_API_KEY";

pub(super) fn creds(value: &str) -> BTreeMap<fort_core::policy_ir::EnvName, SecretString> {
    BTreeMap::from([(n(KEY), SecretString::new(value.to_owned()))])
}

/// Provider `name` with `KEY = value`, under `op`.
pub(super) fn registration(name: &str, value: &str, op: OpId) -> ProviderRegistration {
    ProviderRegistration {
        name: n(name),
        profile_id: "arc-sre-anthropic".to_owned(),
        labels: BTreeMap::from([("fort.io/managed".to_owned(), "true".to_owned())]),
        credentials: creds(value),
        refresh: None,
        request_id: op,
    }
}

/// A GCP refresh whose private key is `secret`.
pub(super) fn refresh(secret: &str) -> RefreshConfig {
    RefreshConfig {
        credential_key: n("GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN"),
        strategy: RefreshStrategy::GoogleServiceAccountJwt,
        material: BTreeMap::from([("client_email".to_owned(), "a@b.iam".to_owned())]),
        secret_material: BTreeMap::from([(
            "private_key".to_owned(),
            SecretString::new(secret.to_owned()),
        )]),
    }
}

pub(super) fn reconfigure(name: &str, secret: &str, op: OpId) -> ProviderRotation {
    ProviderRotation::RefreshReconfigure {
        name: n(name),
        refresh: refresh(secret),
        request_id: op,
    }
}

pub(super) fn rotate_static(name: &str, value: &str, op: OpId) -> ProviderRotation {
    ProviderRotation::Static {
        name: n(name),
        credentials: creds(value),
        request_id: op,
    }
}

pub(super) async fn rotate(
    rt: &OpenShellRuntime,
    r: ProviderRotation,
    op: OpId,
) -> Result<RotationReport, RuntimeError> {
    rt.rotate_provider(&ws(), r, op).await
}

fn sent(t: &T, rpc: &str) -> Vec<crate::fake_server::RecordedRequest> {
    t.fake
        .requests()
        .into_iter()
        .filter(|r| r.rpc == rpc)
        .collect()
}

/// The project and provider `P`.
pub(super) async fn registered(t: &T) {
    t.rt.ensure_project(&project(), op(80)).await.unwrap();
    let reg = registration(P, "sk-old-0123456789", op(81));
    t.rt.register_provider(&ws(), reg, op(81)).await.unwrap();
}

/// A raw sandbox `name` attaching `P`; its id.
async fn attached(t: &T, name: &str) -> SandboxId {
    let req = v1::CreateSandboxRequest {
        workspace_scope: crate::client::sandbox::scope(WS),
        name: name.to_owned(),
        spec: Some(v1::SandboxSpec {
            providers: vec![P.to_owned()],
            ..Default::default()
        }),
        ..Default::default()
    };
    let resp = raw(&t.fake).await.create_sandbox(req).await.unwrap();
    n(&resp.into_inner().sandbox.unwrap().metadata.unwrap().id)
}

pub(super) fn script<'a>(
    status: &'a str,
    recovery: Fr,
    failure_code: &'a str,
) -> RefreshScript<'a> {
    RefreshScript {
        status,
        recovery,
        failure_code,
    }
}

fn delete_a1() -> v1::DeleteSandboxRequest {
    v1::DeleteSandboxRequest {
        workspace_scope: crate::client::sandbox::scope(WS),
        name: "a1".to_owned(),
        ..Default::default()
    }
}

/// `P` as the gateway stores it (without credentials).
async fn stored(t: &T) -> dm::Provider {
    let get = v1::GetProviderRequest {
        workspace_scope: crate::client::sandbox::scope(WS),
        name: P.to_owned(),
    };
    let resp = raw(&t.fake).await.get_provider(get).await.unwrap();
    resp.into_inner().provider.unwrap()
}

/// A second runtime over `t`'s fake with `f` applied to its config.
pub(super) fn runtime(t: &T, f: impl FnOnce(&mut ClientConfig)) -> OpenShellRuntime {
    let mut cfg = t.cfg.clone();
    f(&mut cfg);
    OpenShellRuntime::new(cfg, Arc::new(Inputs), Arc::clone(&t.intents)).unwrap()
}

fn states(r: &RotationReport) -> HashMap<SandboxId, State> {
    r.sandboxes.iter().cloned().collect()
}

#[tokio::test]
async fn register_static() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let create = &sent(&t, "CreateProvider")[0];
    let labels = BTreeMap::from([("fort.io/managed".to_owned(), "true".to_owned())]);
    assert_eq!(
        (&create.labels, create.request_id.as_str()),
        (&labels, op(81).to_string().as_str())
    );
    assert_eq!(stored(&t).await.r#type, "arc-sre-anthropic");
}

// `provider_labels` reads the labels the provider was created with, and is `None` for a name
// the workspace does not hold (recovery's ownership check, design/08 §3.1).
#[tokio::test]
async fn provider_labels_read_back() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let got = t.rt.provider_labels(&ws(), &n(P)).await.unwrap();
    let labels = BTreeMap::from([("fort.io/managed".to_owned(), "true".to_owned())]);
    assert_eq!(got, Some(labels));
    assert_eq!(t.rt.provider_labels(&ws(), &n("nope")).await.unwrap(), None);
}

#[tokio::test]
async fn register_refuses_refresh() {
    let t = harness(Opts::default()).await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    let mut reg = registration(P, "sk-0123456789", op(2));
    reg.refresh = Some(refresh("pk-0123456789"));
    let r = t.rt.register_provider(&ws(), reg, op(2)).await;
    assert!(
        matches!(r, Err(RuntimeError::Rejected { reason }) if reason.code == "INVALID_ARGUMENT")
    );
    assert!(sent(&t, "CreateProvider").is_empty(), "nothing sent");
    assert!(t.intents.is_empty(), "no intent registered");
}

#[tokio::test]
async fn reconfigure_after_register_polls() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let pending = script("refreshing", Fr::None, "");
    t.fake.set_refresh_status(WS, P, pending);
    let flip = async {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let done = script("refreshed", Fr::None, "");
        t.fake.set_refresh_status(WS, P, done);
    };
    let started = std::time::Instant::now();
    let r = rotate(&t.rt, reconfigure(P, "pk-0123456789", op(2)), op(2));
    let (r, ()) = tokio::join!(r, flip);
    assert_eq!(r.unwrap(), RotationReport::default());
    assert!(
        started.elapsed() >= Duration::from_millis(50),
        "waited for refreshed"
    );
    let configured = sent(&t, "ConfigureProviderRefresh");
    let ids: Vec<_> = configured.iter().map(|r| r.request_id.clone()).collect();
    assert_eq!(ids, [op(2).to_string()], "one write, the second op's id");
    assert_eq!(t.fake.provider_epoch(WS, P), Some(1));
}

// SPA-625: OpenShell v0.1.5 reports `configured` until its next 60 s refresh sweep. That is
// not an answer: the wait goes on until `refreshed`, however late the sweep comes within it.
#[tokio::test]
async fn reconfigure_waits_while_configured() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    t.fake
        .set_refresh_status(WS, P, script("configured", Fr::None, ""));
    let sweep = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        t.fake
            .set_refresh_status(WS, P, script("refreshed", Fr::None, ""));
    };
    let started = std::time::Instant::now();
    // Timed on its own: the join below waits for the sweep whatever the rotation does.
    let r = async {
        let r = rotate(&t.rt, reconfigure(P, "pk-0123456789", op(2)), op(2)).await;
        (r, started.elapsed())
    };
    let ((r, took), ()) = tokio::join!(r, sweep);
    assert_eq!(r.unwrap(), RotationReport::default());
    assert!(
        took >= Duration::from_millis(300),
        "waited for the sweep: {took:?}"
    );
}

#[tokio::test]
async fn rotate_static_keeps_profile_and_labels() {
    let t = harness(Opts::default()).await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    let labels = HashMap::from([
        (
            "fort.io/provider-id".to_owned(),
            "01JB2K6Y8Q9V3W4X5Y6Z7A8B9G".to_owned(),
        ),
        ("fort.io/managed".to_owned(), "true".to_owned()),
    ]);
    let config = HashMap::from([("region".to_owned(), "us-east-1".to_owned())]);
    let provider = dm::Provider {
        metadata: Some(dm::ObjectMeta {
            name: P.to_owned(),
            labels: labels.clone(),
            ..Default::default()
        }),
        r#type: "arc-sre-anthropic".to_owned(),
        credentials: HashMap::from([(KEY.to_owned(), "sk-old".to_owned())]),
        config: config.clone(),
        ..Default::default()
    };
    let create = v1::CreateProviderRequest {
        workspace_scope: crate::client::sandbox::scope(WS),
        provider: Some(provider),
        ..Default::default()
    };
    raw(&t.fake).await.create_provider(create).await.unwrap();
    let rotation = rotate_static(P, "sk-new-0123456789", op(2));
    rotate(&t.rt, rotation, op(2)).await.unwrap();
    let p = stored(&t).await;
    let meta = p.metadata.unwrap();
    assert_eq!(
        (p.r#type.as_str(), &meta.labels, &p.config),
        ("arc-sre-anthropic", &labels, &config),
        "every user-authored field kept"
    );
    let stored = t.fake.provider_credentials(WS, P).unwrap();
    let want = BTreeMap::from([(KEY.to_owned(), "sk-new-0123456789".to_owned())]);
    assert_eq!(stored, want, "only the credentials replaced");
}

#[tokio::test]
async fn rotate_static_resume_replays() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    attached(&t, "a1").await;
    let first = rotate(&t.rt, rotate_static(P, "sk-new-0123456789", op(2)), op(2));
    let first = first.await.unwrap();
    let again = rotate(&t.rt, rotate_static(P, "sk-new-0123456789", op(2)), op(2));
    assert_eq!(again.await.unwrap(), first, "the same receipts");
    let updates = sent(&t, "UpdateProvider");
    assert_eq!(updates.len(), 2);
    assert!(updates[1].replayed, "answered from the replay table");
}

#[tokio::test]
async fn register_refresh_degraded_rejected() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let failed = script("failed", Fr::Reauthorize, "sts_access_denied");
    t.fake.set_refresh_status(WS, P, failed);
    let r = rotate(&t.rt, reconfigure(P, "pk-0123456789", op(2)), op(2));
    let want = rejected(
        "FAILED_PRECONDITION",
        "credential refresh failed: sts_access_denied",
    );
    assert_eq!(r.await.unwrap_err(), want);
}

#[tokio::test]
async fn register_refresh_timeout() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let retrying = script("refreshing", Fr::Retry, "throttled");
    t.fake.set_refresh_status(WS, P, retrying);
    let rt = runtime(&t, |c| c.refresh_ready_timeout = Duration::from_millis(100));
    let r = rotate(&rt, reconfigure(P, "pk-0123456789", op(2)), op(2));
    assert_eq!(r.await.unwrap_err(), RuntimeError::Timeout);
}

#[tokio::test]
async fn rotate_static_receipts() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let (a, b, c) = (
        attached(&t, "a1").await,
        attached(&t, "b1").await,
        attached(&t, "c1").await,
    );
    t.fake
        .set_provider_receipt(WS, "b1", P, ProviderReadiness::Withheld);
    t.fake
        .set_provider_receipt(WS, "c1", P, ProviderReadiness::Pending);
    let rt = runtime(&t, |c| c.rotation_wait = Duration::from_millis(100));
    let report = rotate(&rt, rotate_static(P, "sk-new-0123456789", op(2)), op(2));
    let want = HashMap::from([(a, State::Ready), (b, State::Withheld), (c, State::Pending)]);
    assert_eq!(states(&report.await.unwrap()), want);
}

#[tokio::test]
async fn rotate_receipt_not_found_live_sandbox_fails() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let (a, b) = (attached(&t, "a1").await, attached(&t, "b1").await);
    t.fake.fail_next(
        "GetSandboxProviderStatus",
        Code::NotFound,
        "unknown receipt",
        1,
    );
    let r = rotate(&t.rt, rotate_static(P, "sk-new-0123456789", op(2)), op(2));
    let want = HashMap::from([(a, State::Failed), (b, State::Ready)]);
    assert_eq!(
        states(&r.await.unwrap()),
        want,
        "a live sandbox is never left out"
    );
}

#[tokio::test]
async fn rotate_receipt_sandbox_deleted_dropped() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let (_, b) = (attached(&t, "a1").await, attached(&t, "b1").await);
    t.fake
        .set_provider_receipt(WS, "a1", P, ProviderReadiness::Pending);
    let mut c = raw(&t.fake).await;
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let del = delete_a1();
        c.delete_sandbox(del).await.unwrap();
    });
    let r = rotate(&t.rt, rotate_static(P, "sk-new-0123456789", op(2)), op(2));
    let want = HashMap::from([(b, State::Ready)]);
    assert_eq!(
        states(&r.await.unwrap()),
        want,
        "the gone sandbox is left out"
    );
}

#[tokio::test]
async fn rotate_refresh_rotate() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let rotation = ProviderRotation::RefreshRotate {
        name: n(P),
        credential_key: n(KEY),
        request_id: op(2),
    };
    let r = rotate(&t.rt, rotation, op(2)).await.unwrap();
    assert_eq!(
        r,
        RotationReport::default(),
        "a stable handle: no sandboxes"
    );
    let ids: Vec<_> = sent(&t, "RotateProviderCredential")
        .into_iter()
        .map(|r| r.request_id)
        .collect();
    assert_eq!(ids, [op(2).to_string()]);
    assert_eq!(t.fake.provider_epoch(WS, P), Some(0), "same epoch");
}

#[tokio::test]
async fn rotate_reconfigure_bumps_epoch() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    for i in [2, 3] {
        let r = rotate(&t.rt, reconfigure(P, "pk-0123456789", op(i)), op(i));
        r.await.unwrap();
    }
    assert_eq!(t.fake.provider_epoch(WS, P), Some(2));
    let mut both = refresh("pk-0123456789");
    both.material
        .insert("private_key".to_owned(), "x".to_owned());
    let rotation = ProviderRotation::RefreshReconfigure {
        name: n(P),
        refresh: both,
        request_id: op(4),
    };
    let r = rotate(&t.rt, rotation, op(4)).await;
    assert!(matches!(r, Err(RuntimeError::Rejected { .. })), "{r:?}");
    assert_eq!(
        sent(&t, "ConfigureProviderRefresh").len(),
        2,
        "refused locally"
    );
}

#[tokio::test]
async fn provider_request_id_mismatch_refused() {
    let t = harness(Opts::default()).await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    let want = rejected("INVALID_ARGUMENT", "request_id differs from op");
    let reg = registration(P, "sk-0123456789", op(2));
    assert_eq!(
        t.rt.register_provider(&ws(), reg, op(3)).await.unwrap_err(),
        want
    );
    let r = rotate(&t.rt, rotate_static(P, "sk-0123456789", op(4)), op(5));
    assert_eq!(r.await.unwrap_err(), want);
    assert_eq!(t.fake.requests().len(), 1, "only the workspace was written");
    assert!(t.intents.is_empty());
}

#[tokio::test]
async fn delete_provider_cases() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    attached(&t, "a1").await;
    let r = t.rt.delete_provider(&ws(), &n(P), op(2)).await;
    assert!(
        matches!(r, Err(RuntimeError::Rejected { reason }) if reason.code == "FAILED_PRECONDITION"),
        "still attached"
    );
    let del = delete_a1();
    raw(&t.fake).await.delete_sandbox(del).await.unwrap();
    let gone = t.rt.delete_provider(&ws(), &n(P), op(3)).await.unwrap();
    assert_eq!(gone, DeleteOutcome::Completed);
    let again = t.rt.delete_provider(&ws(), &n(P), op(4)).await.unwrap();
    assert_eq!(again, DeleteOutcome::AlreadyAbsent);
}

#[tokio::test]
async fn provider_status_worst_wins() {
    use v1::ProviderCredentialRefreshRecoveryAction as A;
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let healthy = t.rt.provider_status(&ws(), &n(P)).await.unwrap();
    assert_eq!(healthy, ProviderRuntimeStatus::default());
    let script = script("failed", Fr::Investigate, "token_endpoint_error");
    t.fake.set_refresh_status(WS, P, script);
    let degraded = t.rt.provider_status(&ws(), &n(P)).await.unwrap();
    assert_eq!(
        (degraded.recovery, degraded.failure_code.as_deref()),
        (
            Some(RefreshRecovery::Investigate),
            Some("token_endpoint_error")
        )
    );
    let entry = |a: A, code: &str| v1::ProviderCredentialRefreshStatus {
        recovery_action: a.into(),
        failure_code: code.to_owned(),
        last_error: "free text".to_owned(),
        ..Default::default()
    };
    let many = [
        entry(A::Retry, "r"),
        entry(A::FixConfiguration, "fix"),
        entry(A::Reauthorize, "re"),
        entry(A::Unspecified, ""),
    ];
    let w = worst(&many);
    assert_eq!(
        (w.recovery, w.failure_code.as_deref()),
        (Some(RefreshRecovery::FixConfiguration), Some("fix"))
    );
    let unknown = v1::ProviderCredentialRefreshStatus {
        recovery_action: 99,
        ..Default::default()
    };
    assert_eq!(
        worst(&[unknown]).recovery,
        Some(RefreshRecovery::Investigate),
        "fail closed"
    );
}
