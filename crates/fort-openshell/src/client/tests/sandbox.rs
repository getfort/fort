//! Workspaces, sandboxes and policy against the fake (design/06 §3.12.5).

use std::collections::BTreeMap;

use fort_core::runtime::{
    DeleteOutcome, PolicyLoadStatus, Runtime, RuntimeError, SandboxPhase, SandboxRef,
};
use fort_core::write_intent::WriteKind;
use tonic::Code;

use super::support::*;
use crate::client::sandbox::{annotations, create_request};
use crate::client::workspace::rejected;
use crate::pb::openshell::v1;

fn rpcs(t: &T, rpc: &str) -> usize {
    t.fake.requests().iter().filter(|r| r.rpc == rpc).count()
}

async fn created(t: &T) -> (SandboxRef, u64) {
    t.rt.ensure_project(&project(), op(90)).await.unwrap();
    let o =
        t.rt.create_agent(&deployment(AGENT, 1), &ws(), op(91))
            .await
            .unwrap();
    (o.sandbox, o.resource_version)
}

#[tokio::test]
async fn create_foreign_name_already_exists() {
    let t = harness(Opts::default()).await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    let d = deployment(AGENT, 1);
    let mut foreign = create_request(&t.rt, &d, &ws(), op(2)).await.unwrap();
    foreign
        .labels
        .insert("fort.io/agent".into(), "01JB2K6Y8Q9V3W4X5Y6Z7A8B9F".into());
    raw(&t.fake).await.create_sandbox(foreign).await.unwrap();
    let before = t.fake.sandboxes();
    let r = t.rt.create_agent(&d, &ws(), op(3)).await;
    assert_eq!(r.unwrap_err(), RuntimeError::AlreadyExists);
    assert_eq!(
        t.fake.sandboxes(),
        before,
        "never adopted, modified or deleted"
    );
    assert_eq!(rpcs(&t, "DeleteSandbox"), 0);
}

#[tokio::test]
async fn adapter_probe_label() {
    let t = harness(Opts::default()).await;
    // A probe agent's sandbox carries its run id, in `ApplyId`'s canonical (upper-case) text.
    let mut probe = deployment(AGENT, 1);
    probe.agent.project_name = n(fort_core::policy_ir::ProjectName::PROBE);
    probe.apply_id = n("01jb2k6y8q9v3w4x5y6z7a8b9f");
    let req = create_request(&t.rt, &probe, &ws(), op(1)).await.unwrap();
    assert_eq!(
        req.labels.get("fort.io/probe").map(String::as_str),
        Some("01JB2K6Y8Q9V3W4X5Y6Z7A8B9F"),
        "{:?}",
        req.labels
    );
    // Every other agent gets none.
    let plain = create_request(&t.rt, &deployment(AGENT, 1), &ws(), op(2))
        .await
        .unwrap();
    assert!(!plain.labels.contains_key("fort.io/probe"));
}

#[tokio::test]
async fn create_compile_error_writes_nothing() {
    let t = harness(Opts::default()).await;
    let mut d = deployment(AGENT, 1);
    d.intent.providers.insert(n("anthropic"));
    let r = t.rt.create_agent(&d, &ws(), op(1)).await;
    assert!(
        matches!(r, Err(RuntimeError::Rejected { reason }) if reason.code == "INVALID_ARGUMENT")
    );
    assert!(t.fake.requests().is_empty());
    assert!(t.intents.is_empty(), "no intent before compile");
}

#[tokio::test]
async fn update_policy_conflict() {
    let t = harness(Opts::default()).await;
    let (s, version) = created(&t).await;
    let d = deployment(AGENT, 1);
    let stale = t.rt.update_policy(&s, &d, version + 5, op(1)).await;
    assert_eq!(stale.unwrap_err(), RuntimeError::Conflict);
    assert_eq!(rpcs(&t, "UpdateConfig"), 1, "not retried");
    let rev = t.rt.update_policy(&s, &d, version, op(2)).await.unwrap();
    assert_eq!((rev.version, rev.status), (2, PolicyLoadStatus::Pending));
    let status = t.rt.policy_status(&s).await.unwrap();
    let mutable: BTreeMap<_, _> = annotations(&d, op(2), false).into_iter().collect();
    assert_eq!(status.provenance, mutable);
    assert!(!mutable.contains_key("fort.io/agent-name"));
}

#[tokio::test]
async fn update_policy_zero_version_refused() {
    let t = harness(Opts::default()).await;
    let (s, _) = created(&t).await;
    let sent = t.fake.requests().len();
    let registered = t.clock.0.load(std::sync::atomic::Ordering::Relaxed);
    let r =
        t.rt.update_policy(&s, &deployment(AGENT, 1), 0, op(1))
            .await;
    let want = rejected("INVALID_ARGUMENT", "expected_resource_version must be set");
    assert_eq!(r.unwrap_err(), want);
    assert_eq!(t.fake.requests().len(), sent, "nothing sent");
    let after = t.clock.0.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(after, registered, "nothing registered");
}

#[tokio::test]
async fn policy_status_reads_status_and_config() {
    let t = harness(Opts::default()).await;
    let (s, _) = created(&t).await;
    t.fake
        .load_policy(crate::client::tests::support::WS, s.name.as_str(), 1)
        .unwrap();
    let p = t.rt.policy_status(&s).await.unwrap();
    assert_eq!(
        (p.latest.version, p.latest.status),
        (1, PolicyLoadStatus::Loaded)
    );
    assert_eq!((p.active_version, p.source_global), (1, false));
    assert!(
        p.provenance.is_empty(),
        "revision 1 has no provenance (L-G1)"
    );
    t.fake
        .fail_next("GetSandboxConfig", Code::NotFound, "gone", 1);
    assert_eq!(
        t.rt.policy_status(&s).await.unwrap_err(),
        RuntimeError::NotFound
    );
}

/// The provenance belongs to the revision the status describes: it is read from that same
/// response, never from a second listing a newer revision could have changed in between.
#[tokio::test]
async fn policy_status_provenance_from_status_revision() {
    let t = harness(Opts::default()).await;
    let (s, version) = created(&t).await;
    let d = deployment(AGENT, 1);
    t.rt.update_policy(&s, &d, version, op(1)).await.unwrap();
    t.fake
        .fail_next("ListSandboxPolicies", Code::Unavailable, "down", 10);
    let status = t.rt.policy_status(&s).await.unwrap();
    assert_eq!(status.latest.version, 2);
    let mutable: BTreeMap<_, _> = annotations(&d, op(1), false).into_iter().collect();
    assert_eq!(status.provenance, mutable);
}

#[tokio::test]
async fn get_agent_absent_is_none() {
    let t = harness(Opts::default()).await;
    let (s, _) = created(&t).await;
    let found = t.rt.get_agent(&s).await.unwrap().unwrap();
    assert_eq!(found.sandbox, s);
    let absent = SandboxRef {
        name: n("anothername"),
        ..s
    };
    assert_eq!(t.rt.get_agent(&absent).await.unwrap(), None);
}

#[tokio::test]
async fn stop_start_phases() {
    let t = harness(Opts::default()).await;
    let (s, _) = created(&t).await;
    let phase = |o: Option<fort_core::runtime::SandboxObservation>| o.unwrap().phase;
    t.rt.stop(&s, op(1)).await.unwrap();
    assert_eq!(
        phase(t.rt.get_agent(&s).await.unwrap()),
        SandboxPhase::Stopped
    );
    t.rt.start(&s, op(2)).await.unwrap();
    assert_eq!(
        phase(t.rt.get_agent(&s).await.unwrap()),
        SandboxPhase::Ready
    );
    t.fake
        .fail_next("StopSandbox", Code::FailedPrecondition, "busy", 1);
    let r = t.rt.stop(&s, op(3)).await;
    assert!(
        matches!(r, Err(RuntimeError::Rejected { .. })),
        "Ok only on the gateway's OK"
    );
}

#[tokio::test]
async fn delete_outcomes() {
    let t = harness(Opts::default()).await;
    let (s, _) = created(&t).await;
    assert_eq!(
        t.rt.delete(&s, op(1)).await.unwrap(),
        DeleteOutcome::Accepted
    );
    assert_eq!(
        t.rt.delete(&s, op(2)).await.unwrap(),
        DeleteOutcome::AlreadyAbsent
    );
    assert_eq!(t.rt.get_agent(&s).await.unwrap(), None);
}

// contract: ICP-008 (the delete's write intent names the sandbox it is for, when the caller knows
// its id: the post-commit carries only that id)
#[tokio::test]
async fn delete_registers_the_sandbox_id_in_its_intent() {
    // No interceptor, so the intents stay in the registry for the test to take.
    let t = harness(Opts::default()).await;
    let (s, _) = created(&t).await;
    let id =
        s.id.as_ref()
            .expect("the created sandbox has an id")
            .as_str()
            .to_owned();
    t.rt.delete(&s, op(1)).await.unwrap();
    let name = s.name.as_str();
    let kind = WriteKind::DeleteSandbox;
    let got = t.intents.consume_intent(kind, op(1), WS, name, "").unwrap();
    assert_eq!(got.sandbox_id, id);
    // A caller that has only the name (`id: None`) registers none.
    let nameless = SandboxRef {
        id: None,
        ..s.clone()
    };
    t.rt.delete(&nameless, op(2)).await.unwrap();
    let got = t.intents.consume_intent(kind, op(2), WS, name, "").unwrap();
    assert_eq!(got.sandbox_id, "");
}

#[tokio::test]
async fn ensure_project_cases() {
    let t = harness(Opts::default()).await;
    assert_eq!(t.rt.ensure_project(&project(), op(1)).await.unwrap(), ws());
    let create = t.fake.requests();
    assert_eq!(create.len(), 1);
    let labels: Vec<_> = create[0]
        .labels
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let id = project().id.to_string();
    assert_eq!(
        labels,
        [
            ("fort.io/managed-by", "fortd"),
            ("fort.io/project", id.as_str())
        ]
    );
    assert_eq!(t.rt.ensure_project(&project(), op(2)).await.unwrap(), ws());
    assert_eq!(t.fake.requests().len(), 1, "ours: no write");
    let other = v1::CreateWorkspaceRequest {
        name: "other".to_owned(),
        ..Default::default()
    };
    raw(&t.fake).await.create_workspace(other).await.unwrap();
    let mut foreign = project();
    foreign.name = n("other");
    let r = t.rt.ensure_project(&foreign, op(3)).await;
    assert_eq!(
        r.unwrap_err(),
        rejected("FAILED_PRECONDITION", "workspace_name_taken")
    );
}

#[tokio::test]
async fn delete_project_cases() {
    let t = harness(Opts::default()).await;
    let (s, _) = created(&t).await;
    let busy = t.rt.delete_project(&ws(), op(1)).await;
    assert!(
        matches!(busy, Err(RuntimeError::Rejected { reason }) if reason.code == "FAILED_PRECONDITION")
    );
    t.rt.delete(&s, op(2)).await.unwrap();
    assert_eq!(
        t.rt.delete_project(&ws(), op(3)).await.unwrap(),
        DeleteOutcome::Completed
    );
    assert_eq!(
        t.rt.delete_project(&ws(), op(4)).await.unwrap(),
        DeleteOutcome::AlreadyAbsent
    );
}

#[tokio::test]
async fn denied_write_counted() {
    let t = harness(Opts::default()).await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    let message = crate::client::errors_tests::l_i11_message();
    t.fake
        .fail_next("CreateSandbox", Code::PermissionDenied, &message, 1);
    let (logs, guard) = capture_logs();
    let r = t.rt.create_agent(&deployment(AGENT, 1), &ws(), op(2)).await;
    drop(guard);
    let logged = logs.text();
    assert!(
        logged.contains("ERROR") && logged.contains("CreateSandbox"),
        "{logged}"
    );
    assert!(logged.contains("gateway_extension_auth") && logged.contains(&op(2).to_string()));
    let error = logged.lines().filter(|l| l.contains("ERROR"));
    assert!(
        error.clone().all(|l| !l.contains("bearer token")),
        "no gateway message at error"
    );
    let want = RuntimeError::Denied {
        reason: "gateway_extension_auth".to_owned(),
    };
    assert_eq!(r.unwrap_err(), want);
    assert_eq!(rpcs(&t, "CreateSandbox"), 1, "one attempt");
    let counted = t.rt.counters().write_denied();
    assert_eq!(counted[0], ("gateway_extension_auth", 1));
    assert_eq!(counted.iter().map(|(_, c)| c).sum::<u64>(), 1);
}

#[tokio::test]
async fn unavailable_after_retries() {
    let t = harness(Opts {
        attempts: 3,
        ..Opts::default()
    })
    .await;
    let (s, _) = created(&t).await;
    t.fake.fail_next("GetSandbox", Code::Unavailable, "down", 3);
    let r = t.rt.get_agent(&s).await;
    let want = RuntimeError::Unavailable {
        retry_after: t.cfg.retry_max_backoff,
    };
    assert_eq!(r.unwrap_err(), want);
    t.fake.fail_next("GetSandbox", Code::Unavailable, "down", 2);
    assert!(
        t.rt.get_agent(&s).await.unwrap().is_some(),
        "the third attempt succeeds"
    );
}
