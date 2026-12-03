//! What the active bundle wants (design/06 §3.4), read from the store rows the apply wrote.

use fort_core::approval::StopScope;
use fort_core::policy_ir::{AgentIr, ProviderName, RuntimeIntent};
use fort_core::toolhost::ToolServerId;
use fort_store::types::{
    AgentRecord, AgentStatus, Desired, Project, RestartRequest, ToolServerRecord,
};

/// The reserved project of `fort doctor --probe`, never planned (design/06 §3.5.1, R74).
pub const PROBE_PROJECT: &str = "fort-probe";
/// The label of probe sandboxes and the probe tool server.
pub const PROBE_LABEL: &str = "fort.io/probe";

/// One agent as the bundle wants it.
#[derive(Clone, Debug)]
pub struct DesiredAgent {
    /// The row.
    pub record: AgentRecord,
    /// Its runtime intent; `None` when `spec_json` does not decode (then only restrictive
    /// rows run).
    pub intent: Option<RuntimeIntent>,
    /// In the active bundle.
    pub present: bool,
    /// The authoritative stop covering it (`StopSwitch::is_stopped`).
    pub stop: Option<StopScope>,
    /// A `RestartAgent` not yet planned.
    pub restart: Option<RestartRequest>,
    /// The tool servers it calls.
    pub tool_deps: Vec<ToolServerId>,
    /// The providers it attaches.
    pub provider_deps: Vec<ProviderName>,
}

impl DesiredAgent {
    /// From the row, the stop scope and the tool-server ids its intent names.
    pub fn new(
        record: AgentRecord,
        stop: Option<StopScope>,
        tool_id: impl Fn(&str) -> Option<ToolServerId>,
    ) -> Self {
        let intent = decode_intent(&record);
        let provider_deps = intent
            .iter()
            .flat_map(|i| i.providers.iter().cloned())
            .collect();
        let mut d = Self {
            present: record.desired == Desired::Present,
            restart: record.restart_request.clone(),
            record,
            intent,
            stop,
            tool_deps: Vec::new(),
            provider_deps,
        };
        d.resolve_tools(tool_id);
        d
    }

    /// Sets `tool_deps` to the ids `tool_id` gives the tool servers its intent names.
    pub fn resolve_tools(&mut self, tool_id: impl Fn(&str) -> Option<ToolServerId>) {
        self.tool_deps = self
            .intent
            .iter()
            .flat_map(|i| &i.tool_endpoints)
            .filter_map(|t| tool_id(t.server.as_str()))
            .collect();
    }

    /// In the reserved probe project.
    pub fn is_probe(&self) -> bool {
        self.record.agent.project_name.as_str() == PROBE_PROJECT
    }
}

/// `agents.spec_json` is the agent's `AgentIr`, JCS (owner decision 3 on PR #106); its
/// `runtime` is the intent. `None` when it does not decode.
pub fn decode_intent(record: &AgentRecord) -> Option<RuntimeIntent> {
    match serde_json::from_str::<AgentIr>(&record.spec_json) {
        Ok(ir) => Some(ir.runtime),
        Err(e) => {
            tracing::warn!(agent = %record.agent.id, error = %e, "agent spec does not decode");
            None
        }
    }
}

/// The agents that may reference tool server `id`, as (status, present): those whose intent
/// names it, and those whose spec does not decode, since their dependencies are unknown and
/// removal must not run ahead of them (§3.8).
pub fn tool_server_references(
    agents: &[DesiredAgent],
    id: ToolServerId,
) -> Vec<(AgentStatus, bool)> {
    agents
        .iter()
        .filter(|a| a.intent.is_none() || a.tool_deps.contains(&id))
        .map(|a| (a.record.status, a.present))
        .collect()
}

/// One project as the bundle wants it.
#[derive(Clone, Debug)]
pub struct DesiredProject {
    /// The row.
    pub project: Project,
    /// In the active bundle.
    pub present: bool,
}

/// One tool server as the bundle wants it.
#[derive(Clone, Debug)]
pub struct DesiredToolServer {
    /// The row.
    pub record: ToolServerRecord,
    /// In the active bundle.
    pub present: bool,
    /// In the reserved probe project (never planned, R74).
    pub probe: bool,
}

/// Whether a sandbox's labels mark it as a probe sandbox.
pub fn is_probe_sandbox(labels: &std::collections::BTreeMap<String, String>) -> bool {
    labels.contains_key(PROBE_LABEL)
}
