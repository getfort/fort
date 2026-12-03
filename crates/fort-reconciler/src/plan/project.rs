//! Projects and tool servers (design/06 §3.8). A tool server waits for its project's
//! workspace; removal goes agents, then tool servers, then providers, then the workspace (D15),
//! each step only once the one before it is confirmed done.

use fort_core::toolhost::ToolServerState;

use super::{Action, Plan};
use crate::model::{
    DesiredProject, DesiredToolServer, ObservedProject, ObservedToolServer, PROBE_PROJECT,
};

/// One project: its workspace, or its removal once its agents (`agents_left`) are gone.
pub fn plan_project(d: &DesiredProject, o: &ObservedProject, agents_left: u32) -> Plan {
    let id = d.project.id;
    if d.project.name.as_str() == PROBE_PROJECT {
        return Plan::default();
    }
    let actions = if d.present {
        if o.workspace_ready {
            vec![]
        } else {
            vec![Action::EnsureProject(id)]
        }
    } else if agents_left > 0 || o.tool_servers_left > 0 {
        vec![]
    } else if !o.providers_left.is_empty() {
        o.providers_left
            .iter()
            .cloned()
            .map(Action::DeleteProvider)
            .collect()
    } else if o.sandboxes_left == 0 {
        // Idempotent, so also for a workspace never confirmed ready (its create may have
        // succeeded with the answer lost; an absent one completes the removal). OpenShell
        // refuses a non-empty workspace (L-B5); a refusal is retried next pass.
        vec![Action::DeleteProject(id)]
    } else {
        vec![]
    };
    Plan { actions }
}

/// One tool server: while in the bundle, ensured once its project is ready (referenced by an
/// agent or not); once dropped from the bundle (design/10 §3.4), removed when no present agent
/// (`referenced`) uses it and no absent agent still referencing it is mid-removal (§3.8).
pub fn plan_tool_server(d: &DesiredToolServer, o: &ObservedToolServer, referenced: bool) -> Plan {
    if d.probe {
        return Plan::default();
    }
    let id = d.record.id;
    let actions = if d.present {
        // Converged only when healthy on the desired spec; a changed spec is re-ensured (the
        // tool host replaces the container, design/10).
        let current =
            o.state == Some(ToolServerState::Healthy) && o.spec_hash == Some(d.record.spec_hash);
        if o.project_ready && !current {
            vec![Action::EnsureToolServer(id)]
        } else {
            vec![]
        }
    } else if referenced || o.agents_removing > 0 || o.removed {
        vec![]
    } else {
        vec![Action::RemoveToolServer(id)]
    };
    Plan { actions }
}
