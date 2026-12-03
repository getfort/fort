// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::{QueueKey, ReconcileError};

#[test]
fn queue_keys_order_projects_before_tool_servers_before_agents() {
    let p = QueueKey::Project(fort_core::ProjectId::from_ulid(ulid::Ulid::from_parts(
        1, 1,
    )));
    let t = QueueKey::ToolServer(fort_core::toolhost::ToolServerId::from_ulid(
        ulid::Ulid::from_parts(1, 1),
    ));
    let a = QueueKey::Agent(fort_core::AgentId::from_ulid(ulid::Ulid::from_parts(1, 1)));
    assert!(p < t && t < a);
}

#[test]
fn errors_name_the_step() {
    let e = ReconcileError::NotImplemented {
        what: "Handle::deploy_probe",
    };
    assert_eq!(e.to_string(), "not implemented: Handle::deploy_probe");
    assert_eq!(ReconcileError::Deadline.to_string(), "deadline exceeded");
}
