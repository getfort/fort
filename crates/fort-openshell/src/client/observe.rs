//! OpenShell sandboxes, policy revisions, deletion outcomes and watch events → the neutral core
//! types. Fail closed: nothing is reported about a sandbox we cannot name, an unknown phase is
//! `Unknown` (never `Ready`), an unknown revision status `Pending` (never `Loaded`), and an
//! unspecified deletion outcome is a protocol error (never "deleted").

use std::collections::{BTreeMap, HashMap};

use fort_core::SandboxId;
use fort_core::runtime::{
    Condition, DeleteOutcome, PolicyLoadStatus, PolicyRevision, RuntimeError, RuntimeEvent,
    SandboxName, SandboxObservation, SandboxPhase, SandboxRef, WorkspaceRef,
};
use fort_core::time::TimestampMs;

use super::errors::{TEXT_MAX, truncate};
use crate::pb::openshell::v1;
use v1::sandbox_stream_event::Payload;

/// The condition the adapter synthesises from `SandboxStatus.configuration_admission`; the
/// reconciler waits on `ConfigurationAdmission`/`Rejected`.
pub(super) const ADMISSION: &str = "ConfigurationAdmission";

pub(super) fn protocol(detail: &str) -> RuntimeError {
    RuntimeError::Protocol {
        detail: detail.to_owned(),
    }
}

/// The neutral view of `s`; a missing metadata or an id, name or workspace that is not valid
/// is `Protocol`.
pub(super) fn sandbox(s: &v1::Sandbox) -> Result<SandboxObservation, RuntimeError> {
    let meta = s
        .metadata
        .as_ref()
        .ok_or_else(|| protocol("sandbox without metadata"))?;
    let sandbox = SandboxRef {
        workspace: WorkspaceRef::new(meta.workspace.clone())
            .map_err(|_| protocol("sandbox workspace is not valid"))?,
        name: SandboxName::new(meta.name.clone())
            .map_err(|_| protocol("sandbox name is not valid"))?,
        id: Some(SandboxId::new(meta.id.clone()).map_err(|_| protocol("sandbox id is not valid"))?),
    };
    let status = s.status.clone().unwrap_or_default();
    let spec = s.spec.as_ref();
    let mut conditions: Vec<Condition> = status.conditions.iter().map(condition).collect();
    conditions.extend(admission(status.configuration_admission.as_ref()));
    Ok(SandboxObservation {
        sandbox,
        phase: phase(status.phase),
        labels: sorted(&meta.labels),
        annotations: sorted(&meta.annotations),
        image: spec
            .and_then(|s| s.template.as_ref())
            .map(|t| t.image.clone())
            .unwrap_or_default(),
        providers: spec.map(|s| s.providers.clone()).unwrap_or_default(),
        current_policy_version: status.current_policy_version,
        restart_count: status.restart_count,
        exit_code: status.exit_code,
        conditions,
        resource_version: meta.resource_version,
    })
}

fn sorted(m: &HashMap<String, String>) -> BTreeMap<String, String> {
    m.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn phase(p: i32) -> SandboxPhase {
    match v1::SandboxPhase::try_from(p) {
        Ok(v1::SandboxPhase::Provisioning) => SandboxPhase::Provisioning,
        Ok(v1::SandboxPhase::Starting) => SandboxPhase::Starting,
        Ok(v1::SandboxPhase::Ready) => SandboxPhase::Ready,
        Ok(v1::SandboxPhase::Stopping) => SandboxPhase::Stopping,
        Ok(v1::SandboxPhase::Stopped) => SandboxPhase::Stopped,
        Ok(v1::SandboxPhase::Completed) => SandboxPhase::Completed,
        Ok(v1::SandboxPhase::Error) => SandboxPhase::Error,
        Ok(v1::SandboxPhase::Deleting) => SandboxPhase::Deleting,
        // Fort never suspends a sandbox (`SuspendSandbox` is always denied, ICP-002), so a
        // suspending or suspended one is not in a state Fort knows: `Unknown`, never running.
        Ok(
            v1::SandboxPhase::Unknown
            | v1::SandboxPhase::Unspecified
            | v1::SandboxPhase::Suspending
            | v1::SandboxPhase::Suspended,
        )
        | Err(_) => SandboxPhase::Unknown,
    }
}

fn condition(c: &v1::SandboxCondition) -> Condition {
    Condition {
        kind: truncate(&c.r#type, TEXT_MAX),
        status: truncate(&c.status, TEXT_MAX),
        reason: truncate(&c.reason, TEXT_MAX),
        message: truncate(&c.message, TEXT_MAX),
    }
}

/// `ConfigurationAdmission` with reason `Pending`, `Accepted` or `Rejected`, when the state is set.
fn admission(a: Option<&v1::SandboxConfigurationAdmission>) -> Option<Condition> {
    let a = a?;
    let reason = match v1::ConfigurationAdmissionState::try_from(a.state) {
        Ok(v1::ConfigurationAdmissionState::Pending) => "Pending",
        Ok(v1::ConfigurationAdmissionState::Accepted) => "Accepted",
        Ok(v1::ConfigurationAdmissionState::Rejected) => "Rejected",
        Ok(v1::ConfigurationAdmissionState::Unspecified) | Err(_) => return None,
    };
    Some(Condition {
        kind: ADMISSION.to_owned(),
        status: "True".to_owned(),
        reason: reason.to_owned(),
        message: truncate(&a.error, TEXT_MAX),
    })
}

/// A policy revision; only `LOADED` is loaded.
pub(super) fn revision(r: &v1::SandboxPolicyRevision) -> PolicyRevision {
    let status = match v1::PolicyStatus::try_from(r.status) {
        Ok(v1::PolicyStatus::Loaded) => PolicyLoadStatus::Loaded,
        Ok(v1::PolicyStatus::Failed) => PolicyLoadStatus::Failed {
            error: truncate(&r.load_error, TEXT_MAX),
        },
        Ok(v1::PolicyStatus::Superseded) => PolicyLoadStatus::Superseded,
        _ => PolicyLoadStatus::Pending,
    };
    PolicyRevision {
        version: r.version,
        policy_hash: r.policy_hash.clone(),
        status,
    }
}

/// A `DeletionOutcome`; `UNSPECIFIED` (or unknown) is `Protocol`.
pub(super) fn deletion(outcome: i32) -> Result<DeleteOutcome, RuntimeError> {
    match v1::DeletionOutcome::try_from(outcome) {
        Ok(v1::DeletionOutcome::Completed) => Ok(DeleteOutcome::Completed),
        Ok(v1::DeletionOutcome::Accepted) => Ok(DeleteOutcome::Accepted),
        Ok(v1::DeletionOutcome::AlreadyAbsent) => Ok(DeleteOutcome::AlreadyAbsent),
        _ => Err(protocol("deletion outcome unspecified")),
    }
}

/// One watch message: a snapshot (or `Lagged` when it cannot be named), a platform event, a
/// warning as `Lagged`; logs and draft-policy notices are not events of ours.
pub(super) fn event(e: &v1::SandboxStreamEvent) -> Option<RuntimeEvent> {
    match e.payload.as_ref()? {
        Payload::Sandbox(s) => {
            Some(sandbox(s).map_or(RuntimeEvent::Lagged, RuntimeEvent::Snapshot))
        }
        Payload::Event(p) => Some(RuntimeEvent::Platform {
            reason: p.reason.clone(),
            message: truncate(&p.message, TEXT_MAX),
            at: TimestampMs::from_millis(p.event_time.as_ref().map_or(0, millis)),
        }),
        Payload::Warning(_) => Some(RuntimeEvent::Lagged),
        Payload::Log(_) | Payload::DraftPolicyUpdate(_) => None,
    }
}

fn millis(t: &prost_types::Timestamp) -> i64 {
    t.seconds
        .saturating_mul(1000)
        .saturating_add(i64::from(t.nanos / 1_000_000))
}

#[cfg(test)]
mod phase_tests {
    use super::*;

    // Unknown stays fail-closed (coordinator condition on #442): the v0.1.9 suspend phases
    // never read as a phase Fort acts on.
    #[test]
    fn suspended_phases_read_unknown() {
        for p in [v1::SandboxPhase::Suspending, v1::SandboxPhase::Suspended] {
            assert_eq!(phase(p as i32), SandboxPhase::Unknown, "{p:?}");
        }
        assert_eq!(phase(v1::SandboxPhase::Ready as i32), SandboxPhase::Ready);
        assert_eq!(phase(99), SandboxPhase::Unknown);
    }
}
