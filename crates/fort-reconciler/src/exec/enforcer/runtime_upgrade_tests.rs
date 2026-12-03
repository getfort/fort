//! The `RuntimeUpgrade` stop purpose is narrow (M26a): it stops only a sandbox that a fresh read
//! proves is the target and that carries another OpenShell's version label, or none.

use std::collections::BTreeMap;

use fort_core::runtime::{
    OPENSHELL_VERSION_LABEL, SandboxName, SandboxObservation, SandboxPhase, SandboxRef,
    WorkspaceRef,
};

use super::worker::obsolete;

fn observed(version: Option<&str>) -> SandboxObservation {
    let mut labels = BTreeMap::from([("fort.io/managed-by".to_owned(), "fortd".to_owned())]);
    if let Some(v) = version {
        labels.insert(OPENSHELL_VERSION_LABEL.to_owned(), v.to_owned());
    }
    SandboxObservation {
        sandbox: SandboxRef {
            workspace: WorkspaceRef::new("proj").unwrap(),
            name: SandboxName::new("a1").unwrap(),
            id: None,
        },
        phase: SandboxPhase::Ready,
        labels,
        annotations: BTreeMap::new(),
        image: "image".to_owned(),
        providers: vec![],
        current_policy_version: 1,
        restart_count: 0,
        exit_code: None,
        conditions: vec![],
        resource_version: 1,
    }
}

#[test]
fn runtime_upgrade_purpose_refused_unless_confirmed_old() {
    // A sandbox of the pinned version is never stopped by this purpose.
    assert!(!obsolete(true, &observed(Some("0.1.9")), "0.1.9"));
    // An unproven target (another sandbox under the name, or a failed identity check) neither.
    assert!(!obsolete(false, &observed(None), "0.1.9"));
    assert!(!obsolete(false, &observed(Some("0.1.5")), "0.1.9"));
    // Only a proven target of another OpenShell, or of none recorded (created by v0.0.0).
    assert!(obsolete(true, &observed(None), "0.1.9"));
    assert!(obsolete(true, &observed(Some("0.1.5")), "0.1.9"));
}
