//! The Cedar schema for tool decisions (design/01 §2.10 "Entities and actions"): one
//! `Fort::Tools` namespace, one action per declared tool whose context carries exactly the
//! tool's slots. Also the entity and action ids the policies and requests use.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use fort_core::policy_ir::{AgentKey, PolicyIr, ProjectName, ValueKind};

use super::slots::{ProjectSlots, Slot};

/// The tool-decision namespace.
pub(crate) const NAMESPACE: &str = "Fort::Tools";

/// The action id of a declared tool: `call:<project>/<server>/<tool>`.
pub(crate) fn action_id(project: &str, server: &str, tool: &str) -> String {
    format!("call:{project}/{server}/{tool}")
}

/// The `Agent` entity id: `<project>/<agent>`.
pub(crate) fn agent_id(key: &AgentKey) -> String {
    key.to_string()
}

/// The `Tool` entity id: `<project>/<server>/<tool>`.
pub(crate) fn tool_id(project: &str, server: &str, tool: &str) -> String {
    format!("{project}/{server}/{tool}")
}

/// The Cedar type of a slot's `args` attribute; `None` for a slot without a kind.
pub(crate) fn slot_type(slot: &Slot) -> Option<String> {
    let base = match slot.kind? {
        ValueKind::Str => "String",
        ValueKind::Int => "Long",
        ValueKind::Dec => "decimal",
        ValueKind::Bool => "Bool",
    };
    Some(if slot.set {
        format!("Set<{base}>")
    } else {
        base.to_string()
    })
}

/// Renders `schema.cedarschema`: deterministic, in (project, server, tool) order.
pub(crate) fn schema_text(ir: &PolicyIr, slots: &BTreeMap<ProjectName, ProjectSlots>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "namespace {NAMESPACE} {{");
    out.push_str("  entity Project;\n");
    out.push_str("  entity Agent in [Project] { name: String };\n");
    out.push_str("  entity ToolServer in [Project] { name: String };\n");
    out.push_str("  entity Tool in [ToolServer] { name: String };\n");
    out.push_str("  action \"call\";\n");
    let none = ProjectSlots::default();
    for (name, project) in &ir.projects {
        let project_slots = slots.get(name).unwrap_or(&none);
        for (server, decl) in &project.tool_servers {
            for tool in decl.tools.keys() {
                let attrs: Vec<String> = project_slots
                    .of(server.as_str(), tool.as_str())
                    .iter()
                    .filter_map(|s| slot_type(s).map(|t| format!("{}?: {t}", s.name)))
                    .collect();
                let args = if attrs.is_empty() {
                    "{}".to_string()
                } else {
                    format!("{{ {} }}", attrs.join(", "))
                };
                let _ = writeln!(
                    out,
                    "  action \"{}\" in [\"call\"] appliesTo {{\n    principal: [Agent],\n    \
                     resource: [Tool],\n    context: {{\n      args: {args},\n      \
                     present: Set<String>,\n      invalid: Set<String>,\n      \
                     facts: Set<String>\n    }}\n  }};",
                    action_id(name.as_str(), server.as_str(), tool.as_str()),
                );
            }
        }
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
#[path = "schema_gen_tests.rs"]
mod tests;
