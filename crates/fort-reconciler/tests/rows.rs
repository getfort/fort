//! design/06 §3.5, row by row, and the §3.8 ordering of projects and tool servers.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

mod support;

use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use fort_core::toolhost::{ToolServerId, ToolServerState};
use fort_reconciler::model::{
    DesiredAgent, DesiredProject, DesiredToolServer, ObservedAgent, ObservedProject,
    ObservedToolServer, tool_server_references,
};
use fort_reconciler::plan::{Action, AgentPlan, plan, plan_project, plan_tool_server};
use fort_store::types::AgentStatus as S;
use support::*;

fn next(status: S, o: &ObservedAgent) -> (Option<S>, Vec<Action>) {
    let p: AgentPlan = plan(
        &desired(record(status, 1, hashes(1, 1))),
        o,
        at(1_000),
        &cfg(),
    );
    (p.next.map(|n| n.status), p.actions)
}

fn with(phase: SandboxPhase) -> ObservedAgent {
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = Some(runtime(phase));
    o
}

#[test]
fn state_rows_pending() {
    let mut o = ready();
    o.project_ready = false;
    let p = plan(
        &desired(record(S::Pending, 0, hashes(1, 1))),
        &o,
        at(1),
        &cfg(),
    );
    assert_eq!(
        p.next.map(|n| n.reason),
        Some("waiting_for_project"),
        "row 2"
    );
    o.project_ready = true;
    o.tools_ready = false;
    let p = plan(
        &desired(record(S::Pending, 0, hashes(1, 1))),
        &o,
        at(1),
        &cfg(),
    );
    assert!(
        p.actions.is_empty(),
        "never created while a tool server is not ready"
    );
    let (to, actions) = next(S::Pending, &ready());
    assert_eq!(to, Some(S::Creating), "row 3");
    assert!(matches!(actions.as_slice(), [Action::CreateAgent { .. }]));
}

#[test]
fn state_rows_creating() {
    assert_eq!(
        next(S::Creating, &with(SandboxPhase::Ready)).0,
        Some(S::Running),
        "row 6"
    );
    let mut o = with(SandboxPhase::Ready);
    o.policy = Some(policy(PolicyLoadStatus::Pending));
    assert_eq!(
        next(S::Creating, &o).0,
        None,
        "row 6 needs the policy loaded"
    );
    let (to, actions) = next(S::Creating, &with(SandboxPhase::Error));
    assert_eq!(
        (to, actions),
        (Some(S::Pending), vec![Action::Delete]),
        "row 9"
    );
}

#[test]
fn state_rows_running_and_restarting() {
    let mut rt = runtime(SandboxPhase::Starting);
    rt.restart_count = 1;
    let mut o = with(SandboxPhase::Ready);
    o.runtime = Some(rt);
    assert_eq!(next(S::Running, &o).0, Some(S::Restarting), "row 14");
    assert_eq!(
        next(S::Restarting, &with(SandboxPhase::Ready)).0,
        Some(S::Running),
        "row 15"
    );
    assert_eq!(
        next(S::Running, &with(SandboxPhase::Completed)).0,
        Some(S::Completed),
        "row 17"
    );
    let (to, actions) = next(S::Running, &with(SandboxPhase::Error));
    assert_eq!(to, Some(S::Pending), "row 18");
    assert!(actions.contains(&Action::Delete));
    let mut gone = with(SandboxPhase::Ready);
    gone.runtime = None;
    assert_eq!(
        next(S::Running, &gone).0,
        Some(S::Pending),
        "row 18, sandbox gone"
    );
}

#[test]
fn state_rows_updating() {
    let mut o = with(SandboxPhase::Ready);
    let mut requested = policy(PolicyLoadStatus::Loaded);
    requested.latest.version = 2;
    requested.active_version = 2;
    let mut requested = for_intent(requested, hashes(1, 1));
    o.policy = Some(requested.clone());
    assert_eq!(next(S::Updating, &o).0, Some(S::Running), "row 11");
    requested.latest.status = PolicyLoadStatus::Failed {
        error: "bad".to_owned(),
    };
    o.policy = Some(requested);
    let mut r = record(S::Updating, 1, hashes(1, 1));
    r.status_reason = "policy_update_retry_2".to_owned();
    let p = plan(&desired(r), &o, at(1), &cfg());
    assert_eq!(
        p.next.map(|n| n.status),
        Some(S::Failed),
        "row 12 after three tries"
    );
}

#[test]
fn state_rows_stopped_and_deleting() {
    assert_eq!(
        next(S::Stopping, &with(SandboxPhase::Stopped)).0,
        Some(S::Stopped),
        "row 20"
    );
    let (to, actions) = next(S::Stopped, &with(SandboxPhase::Stopped));
    assert_eq!(
        (to, actions.contains(&Action::Start)),
        (Some(S::Restarting), true),
        "row 21"
    );
    let mut held = with(SandboxPhase::Stopped);
    held.extension_auth.degraded = true;
    assert!(
        !next(S::Stopped, &held).1.contains(&Action::Start),
        "no start while degraded"
    );
    assert_eq!(next(S::Stopped, &ready()).0, Some(S::Pending), "row 22");
    assert_eq!(next(S::Deleting, &ready()).0, Some(S::Pending), "row 25");
}

fn project(present: bool) -> DesiredProject {
    use fort_store::types::{Desired, Project};
    let p = Project {
        id: fort_core::ProjectId::from_ulid(ulid::Ulid::from_parts(2, 1)),
        org_id: fort_core::OrgId::default(),
        name: fort_core::policy_ir::ProjectName::new("proj").unwrap(),
        workspace: fort_core::runtime::WorkspaceRef::new("proj").unwrap(),
        desired: if present {
            Desired::Present
        } else {
            Desired::Absent
        },
        state: fort_core::runtime::ProjectState::Ready,
        state_reason: String::new(),
        created_at: at(0),
        updated_at: at(0),
        deleted_at: None,
    };
    DesiredProject {
        project: p,
        present,
    }
}

#[test]
fn state_project_removal_order() {
    let d = project(false);
    let mut o = ObservedProject {
        workspace_ready: true,
        tool_servers_left: 1,
        ..ObservedProject::default()
    };
    o.providers_left = vec![fort_core::policy_ir::ProviderName::new("anthropic").unwrap()];
    assert!(plan_project(&d, &o, 1).actions.is_empty(), "agents first");
    assert!(
        plan_project(&d, &o, 0).actions.is_empty(),
        "then tool servers"
    );
    o.tool_servers_left = 0;
    assert!(matches!(
        plan_project(&d, &o, 0).actions.as_slice(),
        [Action::DeleteProvider(_)]
    ));
    o.providers_left.clear();
    assert!(matches!(
        plan_project(&d, &o, 0).actions.as_slice(),
        [Action::DeleteProject(_)]
    ));
    o.sandboxes_left = 1;
    assert!(
        plan_project(&d, &o, 0).actions.is_empty(),
        "not while a sandbox is left (L-B5)"
    );
}

fn server(present: bool, probe: bool) -> DesiredToolServer {
    use fort_store::types::{Desired, ToolServerRecord};
    let record = ToolServerRecord {
        id: ToolServerId::from_ulid(ulid::Ulid::from_parts(3, 1)),
        org_id: fort_core::OrgId::default(),
        project_id: fort_core::ProjectId::from_ulid(ulid::Ulid::from_parts(2, 1)),
        name: fort_core::toolhost::ToolServerName::new("ops").unwrap(),
        image: image().parse().unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        spec_hash: fort_core::toolhost::SpecHash::from_bytes([1; 32]),
        desired: if present {
            Desired::Present
        } else {
            Desired::Absent
        },
        rev: 1,
        container_id: None,
        state: ToolServerState::Healthy,
        last_error: None,
        restarts: 0,
        relay_token: None,
        created_at: at(0),
        updated_at: at(0),
        deleted_at: None,
    };
    DesiredToolServer {
        record,
        present,
        probe,
    }
}

#[test]
fn state_tool_server_waits_for_project() {
    let o = ObservedToolServer {
        project_ready: false,
        ..ObservedToolServer::default()
    };
    assert!(
        plan_tool_server(&server(true, false), &o, true)
            .actions
            .is_empty()
    );
    let o = ObservedToolServer {
        project_ready: true,
        ..o
    };
    assert!(matches!(
        plan_tool_server(&server(true, false), &o, true)
            .actions
            .as_slice(),
        [Action::EnsureToolServer(_)]
    ));
    assert!(
        plan_tool_server(&server(true, true), &o, true)
            .actions
            .is_empty(),
        "probe server ignored"
    );
}

#[test]
fn state_tool_server_removal_waits_for_agents() {
    let mut o = ObservedToolServer {
        state: Some(ToolServerState::Healthy),
        agents_removing: 1,
        ..ObservedToolServer::default()
    };
    assert!(
        plan_tool_server(&server(false, false), &o, false)
            .actions
            .is_empty()
    );
    o.agents_removing = 0;
    assert!(matches!(
        plan_tool_server(&server(false, false), &o, false)
            .actions
            .as_slice(),
        [Action::RemoveToolServer(_)]
    ));
    o.removed = true;
    assert!(
        plan_tool_server(&server(false, false), &o, false)
            .actions
            .is_empty(),
        "confirmed removed"
    );
}

#[test]
fn state_project_waits_for_tool_server_removal() {
    let d = project(false);
    let o = ObservedProject {
        workspace_ready: true,
        tool_servers_left: 1,
        ..ObservedProject::default()
    };
    assert!(
        plan_project(&d, &o, 0).actions.is_empty(),
        "a tool server not confirmed removed"
    );
    let o = ObservedProject {
        tool_servers_left: 0,
        ..o
    };
    assert!(matches!(
        plan_project(&d, &o, 0).actions.as_slice(),
        [Action::DeleteProject(_)]
    ));
}

#[test]
fn state_tool_server_spec_change_is_ensured() {
    let d = server(true, false);
    let o = ObservedToolServer {
        state: Some(ToolServerState::Healthy),
        spec_hash: Some(d.record.spec_hash),
        project_ready: true,
        ..ObservedToolServer::default()
    };
    assert!(
        plan_tool_server(&d, &o, true).actions.is_empty(),
        "healthy on the desired spec"
    );
    let changed = ObservedToolServer {
        spec_hash: Some(fort_core::toolhost::SpecHash::from_bytes([9; 32])),
        ..o
    };
    assert!(matches!(
        plan_tool_server(&d, &changed, true).actions.as_slice(),
        [Action::EnsureToolServer(_)]
    ));
}

#[test]
fn state_declared_tool_server_stays_without_references() {
    let d = server(true, false);
    let o = ObservedToolServer {
        state: Some(ToolServerState::Healthy),
        spec_hash: Some(d.record.spec_hash),
        project_ready: true,
        ..ObservedToolServer::default()
    };
    assert!(
        plan_tool_server(&d, &o, false).actions.is_empty(),
        "a healthy declared server is kept, though no agent uses it"
    );
    let new = ObservedToolServer {
        project_ready: true,
        ..ObservedToolServer::default()
    };
    assert!(
        matches!(
            plan_tool_server(&d, &new, false).actions.as_slice(),
            [Action::EnsureToolServer(_)]
        ),
        "a newly declared, unreferenced server is ensured"
    );
}

#[test]
fn state_undecodable_agent_holds_tool_server_removal() {
    let id = server(false, false).record.id;
    let mut absent = record(S::Stopping, 1, hashes(1, 1));
    absent.desired = fort_store::types::Desired::Absent;
    absent.spec_json = "not an agent".to_owned();
    let mut unrelated = record(S::Running, 1, hashes(1, 1));
    unrelated.agent.id = agent_ref(9, "p").id;
    let agents = [
        DesiredAgent::new(absent, None, |_| None),
        DesiredAgent::new(unrelated, None, |_| None),
    ];
    assert_eq!(
        tool_server_references(&agents, id),
        [(S::Stopping, false)],
        "an agent whose dependencies are unknown counts as referencing"
    );
}

#[test]
fn state_project_never_ready_is_still_removed() {
    let d = project(false);
    let o = ObservedProject {
        workspace_ready: false,
        ..ObservedProject::default()
    };
    assert!(
        matches!(
            plan_project(&d, &o, 0).actions.as_slice(),
            [Action::DeleteProject(_)]
        ),
        "an idempotent delete, though the workspace was never confirmed ready"
    );
}
