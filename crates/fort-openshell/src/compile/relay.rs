//! The `arc_tools` rule (design/06 §3.12.3, design/10 §3.9, R34): one MCP endpoint per tool
//! server on the relay, strict tool names, exact-name allow and deny lists (POL-005, POL-019).

use std::collections::HashMap;

use fort_core::policy_ir::{McpVersion, RuntimeIntent, ToolEndpointIntent, ToolName};

use super::HostEnv;
use super::network::binaries;
use crate::pb::openshell::sandbox::v1::{
    L7Allow, L7DenyRule, L7QueryMatcher, L7Rule, McpOptions, NetworkEndpoint,
    NetworkEnforcementMode, NetworkPolicyRule, NetworkTlsMode,
};

/// The key of the relay rule.
pub(crate) const KEY: &str = "arc_tools";

pub(crate) fn version(v: McpVersion) -> &'static str {
    match v {
        McpVersion::V2025_03_26 => "2025-03-26",
        McpVersion::V2025_06_18 => "2025-06-18",
        McpVersion::V2025_11_25 => "2025-11-25",
        McpVersion::V2026_07_28 => "2026-07-28",
    }
}

/// `params: {name: {any: names}}`: exact names, never a glob (POL-019).
fn names<'a>(names: impl Iterator<Item = &'a str>) -> HashMap<String, L7QueryMatcher> {
    let any = names.map(str::to_owned).collect();
    HashMap::from([(
        "name".to_owned(),
        L7QueryMatcher {
            glob: String::new(),
            any,
        },
    )])
}

fn endpoint(t: &ToolEndpointIntent, host: &HostEnv) -> NetworkEndpoint {
    let mut rules: Vec<L7Rule> = t
        .allowed_methods
        .iter()
        .map(|m| L7Rule {
            allow: Some(L7Allow {
                method: m.as_str().to_owned(),
                ..L7Allow::default()
            }),
        })
        .collect();
    if !t.prefilter_tools.is_empty() {
        rules.push(L7Rule {
            allow: Some(L7Allow {
                method: "tools/call".to_owned(),
                params: names(t.prefilter_tools.iter().map(ToolName::as_str)),
                ..L7Allow::default()
            }),
        });
    }
    let deny_rules = if t.denied_tools.is_empty() {
        Vec::new()
    } else {
        vec![L7DenyRule {
            method: "tools/call".to_owned(),
            params: names(t.denied_tools.iter().map(ToolName::as_str)),
            ..L7DenyRule::default()
        }]
    };
    NetworkEndpoint {
        host: host.relay_host.clone(),
        ports: vec![u32::from(host.relay_port)],
        path: t.relay_path.clone(),
        protocol: "mcp".to_owned(),
        tls: NetworkTlsMode::Unspecified as i32,
        enforcement: NetworkEnforcementMode::Enforce as i32,
        allowed_ips: vec![format!("{}/32", host.docker0_ip)],
        json_rpc_max_body_bytes: t.max_body_bytes,
        mcp: Some(McpOptions {
            strict_tool_names: Some(true),
            allow_all_known_mcp_methods: Some(false),
            versions: t
                .mcp_versions
                .iter()
                .map(|v| version(*v).to_owned())
                .collect(),
        }),
        rules,
        deny_rules,
        ..NetworkEndpoint::default()
    }
}

/// The relay rule, or `None` for an agent with no tool access.
pub(crate) fn tools(intent: &RuntimeIntent, host: &HostEnv) -> Option<NetworkPolicyRule> {
    if intent.tool_endpoints.is_empty() {
        return None;
    }
    Some(NetworkPolicyRule {
        name: KEY.to_owned(),
        endpoints: intent
            .tool_endpoints
            .iter()
            .map(|t| endpoint(t, host))
            .collect(),
        binaries: binaries(&intent.binaries),
    })
}
