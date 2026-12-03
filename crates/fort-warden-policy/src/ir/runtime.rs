//! `RuntimeIntent` derivation from a compiled IR (design/01 §2.8, §3.3).

use std::collections::BTreeSet;

pub use fort_core::policy_ir::runtime::*;
use fort_core::policy_ir::{
    AgentIr, AgentKey, EnvName, Outcome, PolicyIr, ProjectIr, ServerName, TOOLS_CALL, ToolAccessIr,
    ToolName, ToolServerIr,
};

use super::build::IrBuildError;

/// Where an agent reaches the relay (design/10 §3.9): `host.openshell.internal:7450`.
pub const RELAY_BASE_URL: &str = "http://host.openshell.internal:7450";

/// Every agent's intent, sorted by agent key: what was derived when the IR was built.
pub fn runtime_intents(ir: &PolicyIr) -> Vec<(AgentKey, RuntimeIntent)> {
    ir.projects
        .values()
        .flat_map(|p| p.agents.values())
        .map(|a| (a.key.clone(), a.runtime.clone()))
        .collect::<std::collections::BTreeMap<_, _>>()
        .into_iter()
        .collect()
}

/// Derives `agent`'s intent: the schema fields as given (image, argv, user env, resources,
/// restart, providers), binaries sorted and deduplicated, egress sorted by name, the injected
/// `FORT_*` variables and one tool endpoint per `tool_access` entry with its prefilter sets.
pub fn derive_runtime(project: &ProjectIr, agent: &AgentIr) -> Result<RuntimeIntent, IrBuildError> {
    let fail = |m: &str| IrBuildError::Inconsistent(format!("{}: {m}", agent.key));
    let mut intent = agent.runtime.clone();
    intent.agent = agent.key.clone();
    if intent.argv.is_empty() {
        return Err(fail("argv is empty"));
    }
    intent.binaries.sort();
    intent.binaries.dedup();
    if intent.binaries.is_empty() {
        return Err(fail("binaries is empty"));
    }
    intent.egress.sort_by(|a, b| a.name.cmp(&b.name));
    if intent
        .egress
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.name == b.name))
    {
        return Err(fail("duplicate egress name"));
    }
    if intent.env.keys().any(|k| k.as_str().starts_with("FORT_")) {
        return Err(fail("user env uses the reserved FORT_ prefix"));
    }
    insert_env(&mut intent, "FORT_AGENT", agent.key.to_string()).map_err(|()| fail("env"))?;
    intent.tool_endpoints = Vec::with_capacity(agent.tool_access.len());
    for (name, access) in &agent.tool_access {
        let server = project
            .tool_servers
            .get(name)
            .ok_or_else(|| fail("tool access to an undeclared server"))?;
        let var = format!(
            "FORT_TOOL_{}_URL",
            name.as_str().to_uppercase().replace('-', "_")
        );
        insert_env(
            &mut intent,
            &var,
            format!("{RELAY_BASE_URL}{}", relay_path(name)),
        )
        .map_err(|()| fail("env"))?;
        intent.tool_endpoints.push(tool_endpoint(server, access));
    }
    Ok(intent)
}

fn insert_env(intent: &mut RuntimeIntent, name: &str, value: String) -> Result<(), ()> {
    let name = EnvName::new(name).map_err(|_| ())?;
    intent.env.insert(name, value);
    Ok(())
}

/// `/tools/<server>/mcp`.
pub fn relay_path(server: &ServerName) -> String {
    format!("/tools/{server}/mcp")
}

/// One relay endpoint (design/01 §2.8) with the §3.3 prefilter sets, limited to the server's
/// declared tools.
fn tool_endpoint(server: &ToolServerIr, access: &ToolAccessIr) -> ToolEndpointIntent {
    let declared = |rules: &mut dyn Iterator<Item = &ToolName>| -> BTreeSet<ToolName> {
        rules
            .filter(|t| server.tools.contains_key(*t))
            .cloned()
            .collect()
    };
    let prefilter_tools = declared(
        &mut access
            .rules
            .iter()
            .filter(|r| r.outcome != Outcome::Deny)
            .flat_map(|r| &r.tools),
    );
    let denied_tools = declared(
        &mut access
            .rules
            .iter()
            .filter(|r| r.outcome == Outcome::Deny && r.predicates.is_empty())
            .flat_map(|r| &r.tools),
    );
    ToolEndpointIntent {
        server: server.name.clone(),
        relay_path: relay_path(&server.name),
        mcp_versions: server.mcp.versions.clone(),
        max_body_bytes: server.mcp.max_body_bytes,
        allowed_methods: access
            .methods
            .iter()
            .filter(|m| m.as_str() != TOOLS_CALL)
            .cloned()
            .collect(),
        prefilter_tools,
        denied_tools,
    }
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
