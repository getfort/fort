//! A stored tool server (and the host's live status) as `fort.v1.ToolServer` (design/10 §2.4).
//! The reason is the error kind's fixed name, never Docker's text, and nothing of the spec is
//! returned: no env, no credential, no relay token (API-002).

use fort_core::policy_ir::{PolicyIr, ProjectName, ServerName};
use fort_core::toolhost::{ToolHostErrorKind, ToolServerState as S, ToolServerStatus};
use fort_proto::v1 as pb;
use fort_store::types::ToolServerRecord;

use super::common::ts;

/// The proto state, and the internal state's name when several map to one.
fn state(s: S) -> (pb::ToolServerState, &'static str) {
    use pb::ToolServerState as P;
    match s {
        S::Pulling => (P::Pending, ""),
        S::Starting => (P::Starting, ""),
        S::Healthy => (P::Ready, ""),
        // The previous rev keeps serving.
        S::UpdateFailed => (P::Ready, "update_failed"),
        S::Unhealthy => (P::Failed, "unhealthy"),
        S::CrashLoop => (P::Failed, "crash_loop"),
        S::Failed => (P::Failed, ""),
        S::Stopping => (P::Stopping, ""),
        S::Stopped => (P::Removed, ""),
    }
}

/// The kind's `snake_case` name, as in the ledger's `tool_server_failed.kind`.
fn kind_name(k: ToolHostErrorKind) -> String {
    match serde_json::to_value(k) {
        Ok(serde_json::Value::String(s)) => s,
        _ => String::new(),
    }
}

/// The agents of `project` whose active-bundle `tool_access` names the server, sorted.
pub fn used_by(ir: Option<&PolicyIr>, project: &ProjectName, server: &str) -> Vec<String> {
    let (Some(ir), Ok(server)) = (ir, ServerName::new(server)) else {
        return Vec::new();
    };
    let Some(p) = ir.projects.get(project) else {
        return Vec::new();
    };
    // `agents` is a `BTreeMap`, so the names come out sorted.
    let granted = p
        .agents
        .iter()
        .filter(|(_, a)| a.tool_access.contains_key(&server));
    granted.map(|(name, _)| name.as_str().to_owned()).collect()
}

/// `r` as the API shows it. `live`, the host's own status, wins over the row's.
pub fn tool_server(
    r: &ToolServerRecord,
    live: Option<&ToolServerStatus>,
    used_by_agents: Vec<String>,
) -> pb::ToolServer {
    let (s, error) = live.map_or((r.state, r.last_error), |l| (l.state, l.last_error));
    let (proto, collapsed) = state(s);
    let state_reason = error.map_or_else(|| collapsed.to_owned(), kind_name);
    pb::ToolServer {
        id: r.id.to_string(),
        project_id: r.project_id.to_string(),
        name: r.name.as_str().to_owned(),
        image_digest: r.image.to_string(),
        state: proto.into(),
        state_reason,
        relay_path: format!("/tools/{}/mcp", r.name.as_str()),
        // Tool discovery is not built in v0 (plan decision 2).
        tools: Vec::new(),
        used_by_agents,
        state_time: Some(ts(r.updated_at)),
    }
}
