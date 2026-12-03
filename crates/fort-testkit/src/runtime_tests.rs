use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fort_core::policy_ir::{
    AgentKey, AgentName, AgentResources, EnvName, ProjectName, RestartPolicy, RuntimeIntent,
};
use fort_core::provider::{ProviderName, ProviderRegistration, ProviderRotation, SecretString};
use fort_core::runtime::{
    AgentDeployment, ApplyId, DeleteOutcome, IntentHashes, OpId, ProjectRuntimeSpec, Runtime,
    RuntimeError, RuntimeEvent, SandboxPhase, SandboxRef,
};
use fort_core::{ActorRef, AgentId, AgentRef, BundleHash, Generation, ProjectId, TimestampMs};
use ulid::Ulid;

use super::RuntimeMethod::{CreateAgent, EnsureProject, GetAgent, PolicyStatus, Stop};
use super::{FakeRuntime, RuntimeMethod, sandbox_name};
use crate::TestClock;

fn op(n: u8) -> OpId {
    OpId::from_random([n; 16])
}

fn deployment(generation: u64) -> AgentDeployment {
    let project = ProjectName::new("proj").unwrap();
    let name = AgentName::new("worker").unwrap();
    let image = format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32));
    AgentDeployment {
        agent: AgentRef {
            id: AgentId::from_ulid(Ulid::from_parts(1, 1)),
            project_id: ProjectId::from_ulid(Ulid::from_parts(1, 2)),
            project_name: project.clone(),
            name: name.clone(),
        },
        generation: Generation::new(generation).unwrap(),
        bundle_hash: BundleHash::from_bytes([1; 32]),
        intent: RuntimeIntent {
            agent: AgentKey {
                project,
                agent: name,
            },
            image: image.parse().unwrap(),
            argv: vec!["/app/run".to_owned()],
            env: BTreeMap::new(),
            resources: AgentResources {
                cpus_milli: 1000,
                memory_mb: 512,
            },
            restart: RestartPolicy::OnFailure,
            binaries: vec![],
            providers: BTreeSet::from([ProviderName::new("anthropic").unwrap()]),
            egress: vec![],
            tool_endpoints: vec![],
        },
        hashes: IntentHashes {
            static_hash: [2; 32],
            network_hash: [3; 32],
            intent_hash: [4; 32],
        },
        applied_by: ActorRef::system(),
        apply_id: ApplyId::from_ulid(Ulid::from_parts(1, 3)),
    }
}

async fn running() -> (FakeRuntime, TestClock, SandboxRef) {
    let clock = TestClock::new(TimestampMs::from_millis(1_000));
    let rt = FakeRuntime::new(Arc::new(clock.clone()));
    let spec = ProjectRuntimeSpec {
        id: ProjectId::from_ulid(Ulid::from_parts(1, 2)),
        name: ProjectName::new("proj").unwrap(),
    };
    let w = rt.ensure_project(&spec, op(1)).await.unwrap();
    let obs = rt.create_agent(&deployment(1), &w, op(2)).await.unwrap();
    (rt, clock, obs.sandbox)
}

#[tokio::test]
async fn create_labels_the_sandbox_and_records_the_calls() {
    // contract: RTM-001
    let (rt, _, s) = running().await;
    let obs = rt.get_agent(&s).await.unwrap().unwrap();
    assert_eq!(
        obs.labels.get("fort.io/managed-by").map(String::as_str),
        Some("fortd")
    );
    assert_eq!(
        obs.labels.get("fort.io/generation").map(String::as_str),
        Some("1")
    );
    assert_eq!(obs.phase, SandboxPhase::Ready);
    assert_eq!(
        Some(s.name.clone()),
        sandbox_name(deployment(1).agent.id, Generation::FIRST)
    );
    let methods = rt.calls().methods();
    assert_eq!(methods, vec![EnsureProject, CreateAgent, GetAgent]);
    assert_eq!(rt.calls().writes().len(), 2);
    let adopted = rt.adopt().await.unwrap();
    assert_eq!(
        adopted.first().and_then(|a| a.generation),
        Some(Generation::FIRST)
    );
}

#[tokio::test]
async fn a_replayed_op_is_admitted_once() {
    // contract: RTM-006
    let (rt, _, s) = running().await;
    let w = s.workspace.clone();
    let again = rt.create_agent(&deployment(1), &w, op(2)).await.unwrap();
    assert_eq!(again.sandbox, s);
    let fresh = rt.create_agent(&deployment(1), &w, op(9)).await;
    assert_eq!(fresh.err(), Some(RuntimeError::AlreadyExists));
    assert_eq!(rt.sandboxes().len(), 1);
}

#[tokio::test]
async fn fail_then_scripts_two_different_failures_in_a_row() {
    let (rt, _, s) = running().await;
    let down = RuntimeError::Unavailable {
        retry_after: std::time::Duration::ZERO,
    };
    let garbled = RuntimeError::Protocol {
        detail: "garbled".to_owned(),
    };
    rt.fail_then(RuntimeMethod::GetAgent, down.clone(), garbled.clone());
    assert_eq!(rt.get_agent(&s).await.err(), Some(down));
    assert_eq!(rt.get_agent(&s).await.err(), Some(garbled));
    assert!(rt.get_agent(&s).await.is_ok());
}

#[tokio::test]
async fn fail_next_scripts_n_failures_of_one_method() {
    let (rt, _, s) = running().await;
    let down = RuntimeError::Unavailable {
        retry_after: std::time::Duration::from_secs(1),
    };
    rt.fail_next(RuntimeMethod::GetAgent, down.clone(), 2);
    assert_eq!(rt.get_agent(&s).await.err(), Some(down.clone()));
    assert!(rt.policy_status(&s).await.is_ok());
    assert_eq!(rt.get_agent(&s).await.err(), Some(down));
    assert!(rt.get_agent(&s).await.is_ok());
}

#[tokio::test]
async fn update_policy_is_optimistic() {
    let (rt, _, s) = running().await;
    let rv = rt.get_agent(&s).await.unwrap().unwrap().resource_version;
    let stale = rt.update_policy(&s, &deployment(1), rv + 1, op(3)).await;
    assert_eq!(stale.err(), Some(RuntimeError::Conflict));
    let rev = rt
        .update_policy(&s, &deployment(1), rv, op(4))
        .await
        .unwrap();
    assert_eq!(rt.policy_status(&s).await.unwrap().latest, rev);
}

#[tokio::test]
async fn out_of_band_changes_are_not_calls() {
    let (rt, _, s) = running().await;
    let before = rt.calls();
    rt.oob_update_policy(&s, "drifted").unwrap();
    rt.stop(&s, op(5)).await.unwrap();
    rt.oob_start(&s).unwrap();
    rt.oob_set_global_policy(true);
    let policy = rt.policy_status(&s).await.unwrap();
    assert_eq!(
        (policy.latest.policy_hash.as_str(), policy.source_global),
        ("drifted", true)
    );
    assert_eq!(
        rt.get_agent(&s).await.unwrap().unwrap().phase,
        SandboxPhase::Ready
    );
    rt.oob_delete(&s).unwrap();
    assert_eq!(rt.get_agent(&s).await.unwrap(), None);
    let methods = rt.calls().methods();
    let added: Vec<_> = methods.iter().skip(before.0.len()).copied().collect();
    assert_eq!(added, vec![Stop, PolicyStatus, GetAgent, GetAgent]);
}

#[tokio::test]
async fn sandboxes_become_ready_after_n_ticks() {
    let clock = TestClock::new(TimestampMs::from_millis(0));
    let rt = FakeRuntime::new(Arc::new(clock));
    rt.set_ready_after(2);
    let spec = ProjectRuntimeSpec {
        id: ProjectId::from_ulid(Ulid::from_parts(1, 2)),
        name: ProjectName::new("proj").unwrap(),
    };
    let w = rt.ensure_project(&spec, op(1)).await.unwrap();
    let s = rt
        .create_agent(&deployment(1), &w, op(2))
        .await
        .unwrap()
        .sandbox;
    let phase = async || rt.get_agent(&s).await.unwrap().unwrap().phase;
    assert_eq!(phase().await, SandboxPhase::Provisioning);
    rt.tick();
    assert_eq!(phase().await, SandboxPhase::Provisioning);
    rt.tick();
    assert_eq!(phase().await, SandboxPhase::Ready);
}

#[tokio::test]
async fn providers_keep_names_never_values() {
    // contract: RTM-005
    let (rt, _, s) = running().await;
    let w = s.workspace.clone();
    let name = ProviderName::new("anthropic").unwrap();
    let key = EnvName::new("ANTHROPIC_API_KEY").unwrap();
    let reg = ProviderRegistration {
        name: name.clone(),
        profile_id: "fort-proj-anthropic".to_owned(),
        labels: BTreeMap::new(),
        credentials: BTreeMap::from([(key.clone(), SecretString::new("sk-secret".to_owned()))]),
        refresh: None,
        request_id: op(6),
    };
    rt.register_provider(&w, reg, op(6)).await.unwrap();
    assert_eq!(
        rt.credential_names(&w, &name),
        vec!["ANTHROPIC_API_KEY".to_owned()]
    );
    let rot = ProviderRotation::Static {
        name: name.clone(),
        credentials: BTreeMap::new(),
        request_id: op(7),
    };
    let report = rt.rotate_provider(&w, rot, op(7)).await.unwrap();
    assert_eq!(report.sandboxes.len(), 1);
    assert!(rt.provider_status(&w, &name).await.is_ok());
    assert_eq!(
        rt.delete_provider(&w, &name, op(8)).await.unwrap(),
        DeleteOutcome::Completed
    );
    assert!(format!("{:?}", rt.calls()).find("sk-secret").is_none());
}

#[tokio::test]
async fn watch_and_delete() {
    let (rt, clock, s) = running().await;
    clock.advance(std::time::Duration::from_secs(1));
    let mut events = rt.watch(&s);
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let first = events.as_mut().poll_next(&mut cx);
    assert!(matches!(
        first,
        std::task::Poll::Ready(Some(RuntimeEvent::Snapshot(_)))
    ));
    assert_eq!(
        rt.calls().0.last().map(|c| c.at),
        Some(TimestampMs::from_millis(2_000))
    );
    assert_eq!(
        rt.delete(&s, op(10)).await.unwrap(),
        DeleteOutcome::Completed
    );
    assert_eq!(
        rt.delete(&s, op(11)).await.unwrap(),
        DeleteOutcome::AlreadyAbsent
    );
    assert_eq!(
        rt.delete_project(&s.workspace, op(12)).await.unwrap(),
        DeleteOutcome::Completed
    );
    assert!(rt.info().await.unwrap().governed);
}

#[tokio::test]
async fn a_replay_answers_as_the_first_did_and_changes_nothing() {
    // contract: RTM-006
    let (rt, _, s) = running().await;
    assert_eq!(
        rt.delete(&s, op(20)).await.unwrap(),
        DeleteOutcome::Completed
    );
    let w = s.workspace.clone();
    // The create's op id again, after the sandbox is gone: the first answer, no new sandbox.
    let again = rt.create_agent(&deployment(1), &w, op(2)).await.unwrap();
    assert_eq!(again.sandbox, s);
    assert!(rt.sandboxes().is_empty());
    assert_eq!(
        rt.delete(&s, op(20)).await.unwrap(),
        DeleteOutcome::Completed
    );
    let reused = rt.stop(&s, op(20)).await;
    assert!(matches!(reused, Err(RuntimeError::Protocol { .. })));
}

#[tokio::test]
async fn update_policy_replays_its_own_revision_not_the_latest() {
    let (rt, _, s) = running().await;
    let rv = rt.get_agent(&s).await.unwrap().unwrap().resource_version;
    let first = rt
        .update_policy(&s, &deployment(1), rv, op(30))
        .await
        .unwrap();
    rt.oob_update_policy(&s, "drifted").unwrap();
    let replay = rt
        .update_policy(&s, &deployment(1), rv, op(30))
        .await
        .unwrap();
    assert_eq!(replay, first);
}

#[tokio::test]
async fn fail_after_apply_loses_the_answer_but_keeps_the_change() {
    let (rt, _, s) = running().await;
    let lost = RuntimeError::Timeout;
    rt.fail_after_apply(RuntimeMethod::Stop, lost.clone(), 1);
    assert_eq!(rt.stop(&s, op(40)).await, Err(lost));
    let phase = rt.get_agent(&s).await.unwrap().unwrap().phase;
    assert_eq!(phase, SandboxPhase::Stopped);
    assert_eq!(rt.stop(&s, op(40)).await, Ok(()));
}

#[tokio::test]
async fn adopted_sandboxes_have_a_policy_and_busy_workspaces_stay() {
    let (rt, _, s) = running().await;
    let mut found = rt.get_agent(&s).await.unwrap().unwrap();
    rt.oob_delete(&s).unwrap();
    found.labels.clear();
    rt.oob_add(found);
    assert!(rt.policy_status(&s).await.is_ok());
    let busy = rt.delete_project(&s.workspace, op(50)).await;
    assert!(matches!(busy, Err(RuntimeError::Rejected { .. })));
    assert!(rt.adopt().await.unwrap().is_empty());
}

/// The next event already queued on a watch stream.
fn queued(
    events: &mut fort_core::runtime::BoxStream<'static, RuntimeEvent>,
) -> Option<RuntimeEvent> {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match events.as_mut().poll_next(&mut cx) {
        std::task::Poll::Ready(e) => e,
        std::task::Poll::Pending => None,
    }
}

fn snapshot(e: Option<RuntimeEvent>) -> fort_core::runtime::SandboxObservation {
    match e {
        Some(RuntimeEvent::Snapshot(o)) => o,
        other => panic!("expected a snapshot, got {other:?}"),
    }
}

#[tokio::test]
async fn runtime_watch_streams_changes() {
    let (rt, _, s) = running().await;
    let mut events = rt.watch(&s);
    snapshot(queued(&mut events));
    assert!(queued(&mut events).is_none(), "nothing until a change");
    rt.oob_crash(&s, 137).unwrap();
    assert_eq!(snapshot(queued(&mut events)).restart_count, 1);
    rt.emit_platform(&s, "Pulled", "image pulled").unwrap();
    assert!(
        matches!(queued(&mut events), Some(RuntimeEvent::Platform { reason, .. }) if reason == "Pulled")
    );
    rt.inject_lagged(&s).unwrap();
    assert!(matches!(queued(&mut events), Some(RuntimeEvent::Lagged)));
    rt.oob_delete(&s).unwrap();
    assert!(matches!(
        queued(&mut events),
        Some(RuntimeEvent::Ended {
            error: Some(RuntimeError::NotFound)
        })
    ));
    let mut again = rt.watch(&s);
    assert!(
        matches!(queued(&mut again), Some(RuntimeEvent::Ended { .. })),
        "unknown sandbox"
    );
}

#[tokio::test]
async fn runtime_script_phases() {
    let (rt, _, s) = running().await;
    let steps = vec![(SandboxPhase::Stopping, 1), (SandboxPhase::Error, 2)];
    rt.script_phases(&s, steps).unwrap();
    let phase = |rt: &FakeRuntime| rt.sandboxes()[0].phase;
    rt.tick();
    assert_eq!(phase(&rt), SandboxPhase::Stopping);
    rt.tick();
    assert_eq!(phase(&rt), SandboxPhase::Stopping);
    rt.tick();
    assert_eq!(phase(&rt), SandboxPhase::Error);
}

#[tokio::test]
async fn runtime_crash_counts_restarts() {
    // R11 / RTM-015: in-place restarts count up and never change the generation label.
    let (rt, _, s) = running().await;
    for _ in 0..3 {
        rt.oob_crash(&s, 1).unwrap();
        assert_eq!(rt.sandboxes()[0].phase, SandboxPhase::Starting);
        rt.tick();
    }
    let obs = rt.get_agent(&s).await.unwrap().unwrap();
    assert_eq!(
        (obs.restart_count, obs.exit_code, obs.phase),
        (3, Some(1), SandboxPhase::Ready)
    );
    assert_eq!(
        obs.labels.get("fort.io/generation").map(String::as_str),
        Some("1")
    );
}

#[tokio::test]
async fn runtime_drift_helpers() {
    let (rt, _, s) = running().await;
    rt.oob_set_image(&s, "registry.example/other@sha256:00")
        .unwrap();
    rt.oob_set_providers(&s, &["github"]).unwrap();
    let pending = fort_core::runtime::Condition {
        kind: "ConfigurationReady".to_owned(),
        status: "False".to_owned(),
        reason: "ConfigurationPending".to_owned(),
        message: "Waiting for effective configuration validation".to_owned(),
    };
    rt.oob_error(&s, pending.clone()).unwrap();
    let obs = rt.get_agent(&s).await.unwrap().unwrap();
    assert_eq!(obs.image, "registry.example/other@sha256:00");
    assert_eq!(
        (obs.providers, obs.phase, obs.conditions),
        (
            vec!["github".to_owned()],
            SandboxPhase::Error,
            vec![pending]
        )
    );
    let failed = fort_core::runtime::PolicyLoadStatus::Failed {
        error: "bad".to_owned(),
    };
    rt.set_policy_status(&s, failed.clone()).unwrap();
    assert_eq!(rt.policy_status(&s).await.unwrap().latest.status, failed);
}

#[tokio::test]
async fn runtime_stop_cancels_crash_recovery() {
    let (rt, _, s) = running().await;
    rt.oob_crash(&s, 1).unwrap();
    rt.stop(&s, op(30)).await.unwrap();
    rt.tick();
    assert_eq!(rt.sandboxes()[0].phase, SandboxPhase::Stopped);
}

#[tokio::test]
async fn runtime_failed_update_keeps_the_last_loaded_policy() {
    let (rt, _, s) = running().await;
    let before = rt.policy_status(&s).await.unwrap().active_version;
    rt.oob_update_policy(&s, "sha256:new").unwrap();
    let failed = fort_core::runtime::PolicyLoadStatus::Failed {
        error: "bad".to_owned(),
    };
    rt.set_policy_status(&s, failed.clone()).unwrap();
    let now = rt.policy_status(&s).await.unwrap();
    assert_eq!((now.latest.status, now.active_version), (failed, before));
    rt.set_policy_status(&s, fort_core::runtime::PolicyLoadStatus::Pending)
        .unwrap();
    assert_eq!(rt.policy_status(&s).await.unwrap().active_version, before);
}

#[tokio::test]
async fn runtime_revision_after_a_failed_update_is_new() {
    let (rt, _, s) = running().await;
    let first = rt.oob_update_policy(&s, "sha256:two").unwrap();
    let failed = fort_core::runtime::PolicyLoadStatus::Failed {
        error: "bad".to_owned(),
    };
    rt.set_policy_status(&s, failed).unwrap();
    let next = rt.oob_update_policy(&s, "sha256:three").unwrap();
    assert_eq!(
        next.version,
        first.version + 1,
        "never a second revision {}",
        first.version
    );
}

#[tokio::test]
async fn create_labels_a_probe_sandbox_with_its_run() {
    // contract: RTM-001
    let (rt, _, s) = running().await;
    let plain = rt.get_agent(&s).await.unwrap().unwrap();
    assert!(!plain.labels.contains_key("fort.io/probe"));
    let mut d = deployment(1);
    d.agent.id = AgentId::from_ulid(Ulid::from_parts(1, 9));
    d.agent.project_name = ProjectName::new("fort-probe").unwrap();
    let obs = rt.create_agent(&d, &s.workspace, op(3)).await.unwrap();
    let label = obs.labels.get("fort.io/probe").cloned().unwrap();
    assert_eq!(label, d.apply_id.to_string());
    assert_eq!(label, label.to_uppercase(), "the canonical text");
}
