//! `RotateProvider`: the three kinds, the durable restarts of a reconfigure, the sticky
//! interrupted marker, the stored response and the per-provider lock.

use std::time::Duration;

use fort_core::ledger::payload::EntryBody;
use fort_core::provider::ProviderName;
use fort_core::runtime::RuntimeError;
use fort_proto::v1::{RotateProviderResponse, RotationKind};
use fort_store::repos::{AgentRepo, ApiRequestRepo, LedgerOutboxRepo, ProviderRepo, RuntimeOpRepo};
use fort_store::types::{AgentRecord, AgentTransition, RestartMode, TimestampMs};
use fort_testkit::runtime::RuntimeMethod;

use super::super::super::provider_ops::{referencing, restart_all, restart_key};
use super::super::super::provider_upkeep::Upkeep;
use super::super::super::test_world::with_agent;
use super::*;

pub fn bedrock_with(arn: &str) -> Value {
    let mut p = params("bedrock");
    p["role_arn"] = json!(arn);
    p
}

/// Bedrock `bedrock` in `sre`, assume-role (no secret).
pub async fn bedrock(f: &Fx) {
    let p = params("bedrock");
    let h = header("bedrock", PbKind::Bedrock, PbMode::AwsAssumeRole, p, &rid());
    register(&f.w, &[head(h)]).await.unwrap();
}

/// A rotate of `name` with `p` (none: unchanged) and these secret parts.
pub fn rot(
    name: &str,
    p: Option<Value>,
    id: &str,
    parts: &[(SecretField, &[u8])],
) -> Vec<RotateProviderRequest> {
    let h = RotateHeader {
        project: "sre".into(),
        name: name.into(),
        params: p.and_then(json_struct),
        request_id: id.into(),
    };
    let mut out = vec![RotateProviderRequest {
        msg: Some(rotate_provider_request::Msg::Header(h)),
    }];
    for (field, chunk) in parts {
        out.push(RotateProviderRequest {
            msg: Some(rotate_provider_request::Msg::Secret(SecretPart {
                field: (*field).into(),
                chunk: chunk.to_vec().into(),
            })),
        });
    }
    out
}

pub async fn rotate(
    w: &World,
    msgs: &[RotateProviderRequest],
) -> Result<RotateProviderResponse, Status> {
    stream(w, ROTATE, msgs).await
}

/// Applies agents `names` in `sre`, each declaring `provider`.
pub async fn users(f: &Fx, provider: &str, names: &[&str]) {
    let line = format!("providers: [{provider}]\n");
    let files = names.iter().fold(projects(&["sre", "fort"]), |f, a| {
        with_agent(f, "sre", a, &line)
    });
    apply(&f.w, &files, "").await.unwrap();
}

pub async fn agent(f: &Fx, name: &str) -> AgentRecord {
    let all = f.w.store.desired_all().await.unwrap();
    all.into_iter()
        .find(|a| a.agent.name.as_str() == name)
        .unwrap()
}

pub async fn shown(f: &Fx, name: &str) -> fort_proto::v1::Provider {
    let get = GetProviderRequest {
        project: "sre".into(),
        name: name.into(),
    };
    let got: GetProviderResponse = f.w.unary(GET, &get).await.unwrap();
    got.provider.unwrap()
}

fn role_of(p: &fort_proto::v1::Provider) -> String {
    let fields = &p.params.as_ref().unwrap().fields;
    match &fields["role_arn"].kind {
        Some(prost_types::value::Kind::StringValue(s)) => s.clone(),
        other => panic!("{other:?}"),
    }
}

pub fn upkeep(f: &Fx) -> Upkeep {
    Upkeep::new(
        f.w.deps.providers.clone().unwrap(),
        &f.w.deps.services_handle().unwrap(),
    )
}

const NEW_ROLE: &str = "arn:aws:iam::123456789012:role/fort-new";

#[tokio::test]
async fn prv_rotation_reconfigure_restarts() {
    let f = fx().await;
    bedrock(&f).await;
    users(&f, "bedrock", &["a1", "a2"]).await;
    let triggers = f.w.trigger.calls.load(std::sync::atomic::Ordering::SeqCst);
    let got = rotate(
        &f.w,
        &rot("bedrock", Some(bedrock_with(NEW_ROLE)), &rid(), &[]),
    )
    .await
    .unwrap();
    assert_eq!(got.kind, i32::from(RotationKind::RefreshReconfigure));
    assert_eq!(got.restarted_agents, ["sre/a1", "sre/a2"]);
    for a in ["a1", "a2"] {
        let r = agent(&f, a).await.restart_request.unwrap();
        assert_eq!(r.mode, RestartMode::Recreate);
    }
    assert!(f.w.trigger.calls.load(std::sync::atomic::Ordering::SeqCst) > triggers);
    let rotated =
        f.w.store
            .pending(500)
            .await
            .unwrap()
            .into_iter()
            .find_map(|i| match i.draft.body() {
                EntryBody::ProviderRotated(r) => Some(r.restarted_agents.len()),
                _ => None,
            });
    assert_eq!(rotated, Some(2));
    assert_eq!(shown(&f, "bedrock").await.status, "ready");
}

// The gateway committed the reconfigure, then the answer was lost: possibly applied.
#[tokio::test]
async fn prv_reconfigure_ambiguous_failure() {
    let f = fx().await;
    bedrock(&f).await;
    users(&f, "bedrock", &["a1"]).await;
    let down = RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    f.w.runtime
        .fail_after_apply(RuntimeMethod::RotateProvider, down, 1);
    let same = rid();
    let s = rotate(
        &f.w,
        &rot("bedrock", Some(bedrock_with(NEW_ROLE)), &same, &[]),
    )
    .await
    .unwrap_err();
    assert_eq!(s.code(), Code::Unavailable);
    let asked = agent(&f, "a1").await.restart_request.unwrap();
    // The reservation stays: a retry of the same request_id neither reconfigures nor files
    // restarts again.
    rotate(
        &f.w,
        &rot("bedrock", Some(bedrock_with(NEW_ROLE)), &same, &[]),
    )
    .await
    .unwrap_err();
    assert_eq!(agent(&f, "a1").await.restart_request.unwrap(), asked);
    let p = shown(&f, "bedrock").await;
    assert_eq!(
        (p.status.as_str(), p.recovery.as_str()),
        ("degraded", "retry")
    );
    assert_eq!(role_of(&p), NEW_ROLE, "the new parameters stay");
    let open = f.w.store.open_ops().await.unwrap();
    assert!(open.is_empty(), "the op is closed");
}

// A restart the reconciler consumed is never requested again for the same op (RTM-006).
#[tokio::test]
async fn prv_restart_dedup_after_consume() {
    let f = fx().await;
    bedrock(&f).await;
    users(&f, "bedrock", &["a1"]).await;
    rotate(
        &f.w,
        &rot("bedrock", Some(bedrock_with(NEW_ROLE)), &rid(), &[]),
    )
    .await
    .unwrap();
    let a = agent(&f, "a1").await;
    let req = a.restart_request.unwrap();
    let consumed = AgentTransition {
        id: a.agent.id,
        expected_status: a.status,
        expected_generation: a.generation,
        status: a.status,
        status_reason: a.status_reason.clone(),
        failure_count: a.failure_count,
        failure_window_start: a.failure_window_start,
        next_attempt_at: a.next_attempt_at,
        restart_request: None,
        last_restart_count: a.last_restart_count,
        stable_restart_count: a.stable_restart_count,
        stable_since: a.stable_since,
        read_restart: Some(req.request_id),
        read_deployment: None,
        now: TimestampMs::from_millis(1_700_000_000_000),
    };
    f.w.store.transition(consumed).await.unwrap();
    let p = ProjectRepo::resolve(&*f.w.store, &OrgId::default(), "sre")
        .await
        .unwrap()
        .unwrap();
    let row =
        f.w.store
            .get_by_name(&p.id, &ProviderName::new("bedrock").unwrap())
            .await;
    let op = row.unwrap().unwrap().op;
    assert_eq!(restart_key(op, a.agent.id).request_id, req.request_id);
    let s = services(&f.w);
    let agents = referencing(&s, p.id, "bedrock").await.unwrap();
    restart_all(&s, op, &agents).await.unwrap();
    assert!(
        agent(&f, "a1").await.restart_request.is_none(),
        "no second request"
    );
}

#[tokio::test]
async fn prv_rotation_params_persisted() {
    let f = fx().await;
    bedrock(&f).await;
    let new = || Some(bedrock_with(NEW_ROLE));
    let first = rotate(&f.w, &rot("bedrock", new(), &rid(), &[]))
        .await
        .unwrap();
    assert_eq!(first.kind, i32::from(RotationKind::RefreshReconfigure));
    assert_eq!(role_of(&shown(&f, "bedrock").await), NEW_ROLE);
    let again = rotate(&f.w, &rot("bedrock", new(), &rid(), &[]))
        .await
        .unwrap();
    assert_eq!(again.kind, i32::from(RotationKind::RefreshRotate));
    assert!(shown(&f, "bedrock").await.rotated_at.is_some());
}

#[tokio::test]
async fn prv_rotate_replay_returns_original() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    let id = rid();
    let msgs = rot(
        "anthropic",
        None,
        &id,
        &[(SecretField::ApiKey, b"second-key")],
    );
    let first = rotate(&f.w, &msgs).await.unwrap();
    assert_eq!(first.kind, i32::from(RotationKind::StaticUpdate));
    let writes = f.w.runtime.calls().writes().len();
    let again = rotate(&f.w, &msgs).await.unwrap();
    assert_eq!(again, first);
    assert_eq!(
        f.w.runtime.calls().writes().len(),
        writes,
        "no second gateway write"
    );
}

#[tokio::test]
async fn prv_interrupted_reconfigure_survives_poll() {
    let f = fx().await;
    bedrock(&f).await;
    let down = RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    f.w.runtime
        .fail_next(RuntimeMethod::RotateProvider, down, 1);
    rotate(
        &f.w,
        &rot("bedrock", Some(bedrock_with(NEW_ROLE)), &rid(), &[]),
    )
    .await
    .unwrap_err();
    // The gateway's refresh status is healthy, yet the marker stays.
    upkeep(&f).status_pass().await;
    let p = shown(&f, "bedrock").await;
    assert_eq!(
        (p.status.as_str(), p.recovery.as_str()),
        ("degraded", "retry")
    );
    // A secretless retry with the stored parameters reconfigures, then the provider is ready.
    let got = rotate(&f.w, &rot("bedrock", None, &rid(), &[]))
        .await
        .unwrap();
    assert_eq!(got.kind, i32::from(RotationKind::RefreshReconfigure));
    let p = shown(&f, "bedrock").await;
    assert_eq!(
        (p.status.as_str(), role_of(&p).as_str()),
        ("ready", NEW_ROLE)
    );
}

#[tokio::test]
async fn prv_concurrent_rotations_serialized() {
    let f = fx().await;
    bedrock(&f).await;
    f.w.runtime.set_latency(Duration::from_millis(300));
    let deps = f.w.deps.clone();
    let a = rot("bedrock", Some(bedrock_with(NEW_ROLE)), &rid(), &[]);
    let held = tokio::spawn(async move {
        let body = a.iter().flat_map(frame).collect();
        let resp = router(&deps)
            .oneshot(raw(ROTATE, body, Some("Bearer 1")))
            .await
            .unwrap();
        messages::<RotateProviderResponse>(resp).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let other = rid();
    let b = rot(
        "bedrock",
        Some(bedrock_with("arn:aws:iam::123456789012:role/other")),
        &other,
        &[],
    );
    let s = rotate(&f.w, &b).await.unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::Aborted, "provider_busy")
    );
    let other: OpId = other.parse().unwrap();
    let none = ApiRequestRepo::get(&*f.w.store, &other, TimestampMs::from_millis(0));
    assert!(none.await.unwrap().is_none());
    held.await.unwrap().unwrap();
    f.w.runtime.set_latency(Duration::ZERO);
    assert_eq!(
        role_of(&shown(&f, "bedrock").await),
        NEW_ROLE,
        "A's parameters"
    );
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}
