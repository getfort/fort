//! Unit tests of drift detection.

#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::collections::BTreeMap;

use fort_core::policy_ir::{AgentName, ProjectName};
use fort_core::runtime::{
    IntentHashes, OpId, PolicyLoadStatus, PolicyObservation, PolicyRevision, SandboxName,
    SandboxObservation, SandboxPhase, SandboxRef, WorkspaceRef,
};
use fort_core::{
    AgentId, AgentRef, BundleHash, Generation, OrgId, ProjectId, SandboxId, TimestampMs,
};
use fort_store::types::{AgentRecord, AgentStatus, Desired, SandboxRecord};

use fort_core::ledger::payload::DriftKind;

use super::*;
use crate::exec::permit::active_ours;
use crate::model::{DesiredAgent, ObservedAgent};

fn agent() -> AgentId {
    AgentId::from_ulid(ulid::Ulid::from_parts(7, 1))
}

pub(crate) fn record(status: AgentStatus) -> AgentRecord {
    let image = format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32));
    let hashes = IntentHashes {
        static_hash: [1; 32],
        network_hash: [2; 32],
        intent_hash: [3; 32],
    };
    AgentRecord {
        agent: AgentRef {
            id: agent(),
            project_id: ProjectId::from_ulid(ulid::Ulid::from_parts(2, 1)),
            project_name: ProjectName::new("proj").unwrap(),
            name: AgentName::new("worker").unwrap(),
        },
        org_id: OrgId::default(),
        image: image.parse().unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        policy_apply_id: None,
        widening_apply_id: None,
        generation: Generation::new(1).ok(),
        desired: Desired::Present,
        status,
        status_reason: String::new(),
        stopped: false,
        restart_request: None,
        last_restart_count: 0,
        stable_restart_count: None,
        stable_since: None,
        failure_count: 0,
        failure_window_start: None,
        next_attempt_at: None,
        created_at: TimestampMs::from_millis(1),
        updated_at: TimestampMs::from_millis(1),
        deleted_at: None,
    }
}

/// A sandbox recorded at revision 1 whose latest revision is 2, with `provenance`.
pub(crate) fn observed(r: &AgentRecord, provenance: BTreeMap<String, String>) -> ObservedAgent {
    let sbx = SandboxRecord {
        sandbox_id: SandboxId::new("sbx-1").unwrap(),
        org_id: OrgId::default(),
        agent_id: r.agent.id,
        generation: Generation::FIRST,
        name: SandboxName::new("a1").unwrap(),
        workspace: WorkspaceRef::new("proj").unwrap(),
        policy_version: 1,
        policy_hash: "ours".to_owned(),
        bundle_hash: r.bundle_hash,
        hashes: r.hashes,
        last_op_id: OpId::from_random([7; 16]),
        adopted: false,
        created_at: TimestampMs::from_millis(1),
        ended_at: None,
    };
    let rt = SandboxObservation {
        sandbox: SandboxRef {
            workspace: sbx.workspace.clone(),
            name: sbx.name.clone(),
            id: Some(sbx.sandbox_id.clone()),
        },
        phase: SandboxPhase::Ready,
        labels: BTreeMap::new(),
        annotations: BTreeMap::new(),
        image: String::new(),
        providers: vec![],
        current_policy_version: 2,
        restart_count: 0,
        exit_code: None,
        conditions: vec![],
        resource_version: 4,
    };
    let policy = PolicyObservation {
        latest: PolicyRevision {
            version: 2,
            policy_hash: "theirs".to_owned(),
            status: PolicyLoadStatus::Loaded,
        },
        active_version: 2,
        source_global: false,
        provenance,
    };
    ObservedAgent {
        sandbox: Some(sbx),
        runtime: Some(rt),
        policy: Some(policy),
        ..ObservedAgent::default()
    }
}

/// Revisions as given, the latest made by the row's last op (its create annotation too).
fn with(r: &AgentRecord, recorded: u64, active: u32, latest: u32) -> ObservedAgent {
    let mut o = observed(r, BTreeMap::new());
    if let Some(s) = o.sandbox.as_mut() {
        s.policy_version = recorded;
    }
    let made = OpId::from_random([7; 16]).to_string();
    if let Some(rt) = o.runtime.as_mut() {
        rt.annotations.insert(OP_ID.to_owned(), made.clone());
    }
    if let Some(p) = o.policy.as_mut() {
        p.active_version = active;
        p.latest.version = latest;
        p.latest.policy_hash = "ours".to_owned();
        p.provenance.insert(OP_ID.to_owned(), made);
        if latest != active {
            p.latest.status = PolicyLoadStatus::Pending;
        }
    }
    o
}

// contract: RTM-010 (gate 3 rounds 6 and 7: during a policy update a newer revision is the
// update's only when its op is the agent's own update in the journal; one naming no op, or an
// op that is not the agent's update, is drift, recorded before any remedy)
#[test]
fn rtm_010_drift_detected_while_updating() {
    let r = record(AgentStatus::Updating);
    let d = DesiredAgent::new(r.clone(), None, |_| None);
    let kinds = |o: &ObservedAgent, ours: bool| -> Vec<DriftKind> {
        detect(&d, o, ours).iter().map(|x| x.kind).collect()
    };
    let none = observed(&r, BTreeMap::new());
    assert_eq!(kinds(&none, false), [DriftKind::PolicyChanged]);
    let op = OpId::from_random([9; 16]).to_string();
    let named = observed(&r, BTreeMap::from([(OP_ID.to_owned(), op)]));
    assert_eq!(
        kinds(&named, false),
        [DriftKind::PolicyChanged],
        "a stale or other op id"
    );
    assert!(kinds(&named, true).is_empty(), "the update's own revision");
}

// contract: RTM-010 (the coordinator's sweep: a Start goes out only while the revision in
// force is verified as Fort's own: an external active one fails, even with a pending revision of
// ours above it; before any record only the create's own revision 1 passes)
#[test]
fn rtm_010_start_needs_our_active_revision() {
    let r = record(AgentStatus::Updating);
    assert!(active_ours(&with(&r, 1, 1, 1)), "the recorded revision");
    assert!(
        !active_ours(&with(&r, 1, 2, 3)),
        "an external one, ours pending"
    );
    assert!(
        !active_ours(&with(&r, 0, 2, 2)),
        "creating, an external one"
    );
    assert!(
        active_ours(&with(&r, 0, 1, 1)),
        "creating, its own revision 1"
    );
    let mut unread = with(&r, 1, 1, 1);
    unread.policy = None;
    assert!(!active_ours(&unread), "unreadable is not ours");
    // Gate 3 round 17: an adopted revision recorded as the sandbox's, made by another op.
    let mut adopted = with(&r, 2, 2, 2);
    assert!(active_ours(&adopted), "made by the row's last op");
    if let Some(p) = adopted.policy.as_mut() {
        p.provenance.clear();
    }
    assert!(!active_ours(&adopted), "recorded, but not ours");
    let mut unobserved = with(&r, 2, 2, 2);
    unobserved.runtime = None;
    assert!(!active_ours(&unobserved), "unobserved is not ours");
    // Gate 3 round 18: under a pending correction, a revision past 1 recorded under the create
    // op is adoption's, never ours; one our own update recorded stays ours.
    let mut pending = with(&r, 2, 2, 3);
    assert!(!active_ours(&pending), "adopted, a correction pending");
    if let Some(rt) = pending.runtime.as_mut() {
        let create = OpId::from_random([8; 16]).to_string();
        rt.annotations.insert(OP_ID.to_owned(), create);
    }
    assert!(active_ours(&pending), "our update's, a newer one pending");
}

// contract: RTM-010 (gate 3 round 12: while creating, another's revision is drift; the create's
// own revision 1 is not)
#[test]
fn rtm_010_drift_detected_while_creating() {
    let r = record(AgentStatus::Creating);
    let d = DesiredAgent::new(r.clone(), None, |_| None);
    let kinds = |o: &ObservedAgent| -> Vec<DriftKind> {
        detect(&d, o, false).iter().map(|x| x.kind).collect()
    };
    assert_eq!(kinds(&with(&r, 0, 2, 2)), [DriftKind::PolicyChanged]);
    assert!(kinds(&with(&r, 0, 1, 1)).is_empty(), "its own revision 1");
    let mut unrecorded = with(&r, 0, 1, 1);
    if let Some(s) = unrecorded.sandbox.as_mut() {
        s.policy_hash = String::new();
    }
    assert!(kinds(&unrecorded).is_empty(), "nothing recorded yet");
    assert!(kinds(&with(&r, 1, 1, 1)).is_empty(), "recorded");
    // Gate 3 round 17: an adopted revision 2 recorded as the sandbox's, made by another op.
    let mut adopted = with(&r, 2, 2, 2);
    assert!(kinds(&adopted).is_empty(), "made by the row's last op");
    if let Some(p) = adopted.policy.as_mut() {
        p.provenance.clear();
    }
    assert_eq!(kinds(&adopted), [DriftKind::PolicyUnattributed]);
}

// contract: RTM-010 (a pass that could not read the runtime or the policy never ends a drift
// episode: the same drift on the next good read is not recorded a second time)
#[tokio::test]
async fn rtm_010_an_unread_pass_never_ends_a_drift_episode() {
    use fort_core::ledger::payload::EntryBody;
    let x = crate::support::exec::ExecWorld::new();
    let r = record(AgentStatus::Running);
    let d = DesiredAgent::new(r.clone(), None, |_| None);
    let drifts = Drifts::default();
    let count = || {
        x.ledger
            .records()
            .iter()
            .filter(|r| matches!(r.body(), EntryBody::DriftDetected(_)))
            .count()
    };
    let mut read = observed(&r, BTreeMap::new());
    read.readiness = crate::model::Readiness::Known;
    while super::record(&drifts, &x.w.deps, &d, &read).await.is_err() {}
    assert_eq!(count(), 1, "one episode");
    // The policy read failed this pass: unknown, and nothing detected.
    let mut unread = read.clone();
    unread.policy = None;
    unread.readiness = crate::model::Readiness::Unknown;
    let _ = super::record(&drifts, &x.w.deps, &d, &unread).await;
    while super::record(&drifts, &x.w.deps, &d, &read).await.is_err() {}
    assert_eq!(count(), 1, "the same drift, still one episode");
}
