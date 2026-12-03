//! OpenShell observations → core types: unknown phases, the admission condition, bad names,
//! revision statuses and truncation.

use std::collections::HashMap;

use fort_core::runtime::{Condition, PolicyLoadStatus, RuntimeError, RuntimeEvent, SandboxPhase};

use super::observe::{deletion, event, revision, sandbox};
use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::v1;
use v1::sandbox_stream_event::Payload;

fn sbx(id: &str, name: &str, status: v1::SandboxStatus) -> v1::Sandbox {
    v1::Sandbox {
        metadata: Some(dm::ObjectMeta {
            id: id.to_owned(),
            name: name.to_owned(),
            workspace: "sre".to_owned(),
            labels: HashMap::from([("fort.io/managed-by".to_owned(), "fortd".to_owned())]),
            resource_version: 7,
            ..Default::default()
        }),
        spec: Some(v1::SandboxSpec {
            template: Some(v1::SandboxTemplate {
                image: "ghcr.io/acme/a@sha256:00".to_owned(),
                ..Default::default()
            }),
            providers: vec!["anthropic".to_owned()],
            ..Default::default()
        }),
        status: Some(status),
        ..Default::default()
    }
}

#[test]
fn observe_phase_unspecified_is_unknown() {
    for (pb, want) in [
        (v1::SandboxPhase::Unspecified as i32, SandboxPhase::Unknown),
        (99, SandboxPhase::Unknown),
        (v1::SandboxPhase::Ready as i32, SandboxPhase::Ready),
    ] {
        let status = v1::SandboxStatus {
            phase: pb,
            ..Default::default()
        };
        let o = sandbox(&sbx("id-1", "a1", status)).unwrap();
        assert_eq!(o.phase, want, "{pb}");
        assert_eq!(
            o.sandbox.id.as_ref().map(fort_core::SandboxId::as_str),
            Some("id-1")
        );
        assert_eq!(
            (o.image.as_str(), o.resource_version),
            ("ghcr.io/acme/a@sha256:00", 7)
        );
        assert_eq!(o.providers, ["anthropic"]);
    }
}

#[test]
fn observe_admission_condition() {
    let admission = |state: v1::ConfigurationAdmissionState| v1::SandboxStatus {
        configuration_admission: Some(v1::SandboxConfigurationAdmission {
            state: state.into(),
            error: "policy refused".to_owned(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let o = sandbox(&sbx(
        "i",
        "a1",
        admission(v1::ConfigurationAdmissionState::Rejected),
    ))
    .unwrap();
    assert_eq!(
        o.conditions,
        [Condition {
            kind: "ConfigurationAdmission".to_owned(),
            status: "True".to_owned(),
            reason: "Rejected".to_owned(),
            message: "policy refused".to_owned(),
        }]
    );
    let none = admission(v1::ConfigurationAdmissionState::Unspecified);
    assert!(
        sandbox(&sbx("i", "a1", none))
            .unwrap()
            .conditions
            .is_empty()
    );
}

#[test]
fn observe_bad_id_is_protocol() {
    let st = v1::SandboxStatus::default;
    for bad in [
        sbx("", "a1", st()),
        sbx("i d", "a1", st()),
        sbx("i", "Not-Valid", st()),
    ] {
        assert!(matches!(sandbox(&bad), Err(RuntimeError::Protocol { .. })));
    }
    let no_meta = v1::Sandbox::default();
    assert!(matches!(
        sandbox(&no_meta),
        Err(RuntimeError::Protocol { .. })
    ));
    let snapshot = v1::SandboxStreamEvent {
        payload: Some(Payload::Sandbox(no_meta)),
        cursor: String::new(),
    };
    assert!(
        matches!(event(&snapshot), Some(RuntimeEvent::Lagged)),
        "unnamed snapshot"
    );
    assert!(
        matches!(deletion(0), Err(RuntimeError::Protocol { .. })),
        "unspecified outcome"
    );
}

#[test]
fn observe_revision_status() {
    let rev = |status: i32| v1::SandboxPolicyRevision {
        version: 3,
        policy_hash: "h".to_owned(),
        status,
        load_error: "bad".to_owned(),
        ..Default::default()
    };
    let s = |p: v1::PolicyStatus| revision(&rev(p.into())).status;
    assert_eq!(s(v1::PolicyStatus::Loaded), PolicyLoadStatus::Loaded);
    let failed = PolicyLoadStatus::Failed {
        error: "bad".to_owned(),
    };
    assert_eq!(s(v1::PolicyStatus::Failed), failed);
    assert_eq!(
        s(v1::PolicyStatus::Superseded),
        PolicyLoadStatus::Superseded
    );
    assert_eq!(s(v1::PolicyStatus::Pending), PolicyLoadStatus::Pending);
    assert_eq!(
        revision(&rev(0)).status,
        PolicyLoadStatus::Pending,
        "never Loaded"
    );
    assert_eq!(revision(&rev(42)).status, PolicyLoadStatus::Pending);
    assert_eq!(
        (
            revision(&rev(0)).version,
            revision(&rev(0)).policy_hash.as_str()
        ),
        (3, "h")
    );
}

#[test]
fn observe_truncates_texts() {
    let long = "x".repeat(400);
    let status = v1::SandboxStatus {
        conditions: vec![v1::SandboxCondition {
            r#type: "Ready".to_owned(),
            message: long.clone(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let o = sandbox(&sbx("i", "a1", status)).unwrap();
    assert_eq!(o.conditions[0].message.len(), 256);
    let platform = v1::SandboxStreamEvent {
        payload: Some(Payload::Event(v1::PlatformEvent {
            reason: "Pulled".to_owned(),
            message: long,
            event_time: Some(prost_types::Timestamp {
                seconds: 2,
                nanos: 5_000_000,
            }),
            ..Default::default()
        })),
        cursor: "c".to_owned(),
    };
    let Some(RuntimeEvent::Platform {
        reason,
        message,
        at,
    }) = event(&platform)
    else {
        panic!("platform event")
    };
    assert_eq!(
        (reason.as_str(), message.len(), at.as_millis()),
        ("Pulled", 256, 2005)
    );
    let warning = v1::SandboxStreamEvent {
        payload: Some(Payload::Warning(v1::SandboxStreamWarning::default())),
        cursor: String::new(),
    };
    assert!(matches!(event(&warning), Some(RuntimeEvent::Lagged)));
}
