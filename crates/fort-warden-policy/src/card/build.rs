//! `agent_card`: design/16 §3.1 steps 1–5 over one agent's IR.

use std::collections::BTreeSet;

use fort_core::policy_ir::{
    AgentKey, AskOptions, BinaryPattern, EgressIntent, EgressKind, Outcome, PolicyIr, PredicateIr,
    RestAccess, RuleIr, ToolAccessIr, ToolDeclIr, ToolServerIr,
};

use super::phrase;
use super::{
    AgentCard, AskCard, CARD_VERSION, Condition, EgressCard, OutcomeLine, Posture, ServerCard,
    ToolCard, ToolSummary,
};
use crate::resolve::refs::DEFAULT_METHODS;

/// POL-008 precedence: deny lines first, then ask, then allow.
const PRECEDENCE: [Outcome; 3] = [Outcome::Deny, Outcome::Ask, Outcome::Allow];

/// The card of `agent` in `ir`; `None` when the IR has no such agent.
///
/// Pure: no I/O, no clock, no engine. The same IR gives the same card (TRU-001).
pub fn agent_card(ir: &PolicyIr, agent: &AgentKey) -> Option<AgentCard> {
    let project = ir.projects.get(&agent.project)?;
    let a = project.agents.get(&agent.agent)?;
    let runtime = &a.runtime;
    let mut egress = Vec::new();
    let mut tcp_egress = Vec::new();
    for e in &runtime.egress {
        let card = egress_card(e, &runtime.binaries);
        match e.kind {
            EgressKind::Rest(_) => egress.push(card),
            EgressKind::Tcp => tcp_egress.push(card),
        }
    }
    egress.sort_by(|x, y| x.name.cmp(&y.name));
    tcp_egress.sort_by(|x, y| x.name.cmp(&y.name));
    let servers = a
        .tool_access
        .iter()
        .map(|(name, access)| server_card(project.tool_servers.get(name), name, access))
        .collect();
    let rule_ids: BTreeSet<_> = a
        .tool_access
        .values()
        .flat_map(|access| access.rules.iter().map(|r| r.id.clone()))
        .collect();
    Some(AgentCard {
        card_version: CARD_VERSION,
        agent: agent.clone(),
        description: a.description.clone(),
        bundle_hash: ir.bundle_hash,
        ir_hash: ir.ir_hash,
        default_posture: Posture::Deny,
        providers: runtime.providers.iter().cloned().collect(),
        servers,
        egress,
        tcp_egress,
        rule_ids: rule_ids.into_iter().collect(),
    })
}

/// One `tool_access` entry. A server the project does not declare has no tools, so every call
/// to it is denied, as the gate decides (`ToolReach::ServerNotAllowed`).
fn server_card(
    decl: Option<&ToolServerIr>,
    name: &fort_core::policy_ir::ServerName,
    access: &ToolAccessIr,
) -> ServerCard {
    let extra_methods = access
        .methods
        .iter()
        .filter(|m| !DEFAULT_METHODS.contains(&m.as_str()))
        .cloned()
        .collect();
    let tools = decl
        .map(|s| {
            s.tools
                .values()
                .map(|t| tool_card(t, &access.rules))
                .collect()
        })
        .unwrap_or_default();
    ServerCard {
        server: name.clone(),
        description: decl.map(|s| s.description.clone()).unwrap_or_default(),
        extra_methods,
        tools,
        undeclared_tools: Outcome::Deny,
    }
}

/// Step 2 for one declared tool.
fn tool_card(decl: &ToolDeclIr, rules: &[RuleIr]) -> ToolCard {
    let mut lines = Vec::new();
    for outcome in PRECEDENCE {
        let mut group: Vec<&RuleIr> = rules
            .iter()
            .filter(|r| r.outcome == outcome && r.tools.contains(&decl.name))
            .collect();
        group.sort_by(|x, y| x.id.cmp(&y.id));
        lines.extend(group.into_iter().map(line));
    }
    let free = |o: Outcome| {
        lines
            .iter()
            .any(|l| l.outcome == o && l.conditions.is_empty())
    };
    let has = |o: Outcome| lines.iter().any(|l| l.outcome == o);
    let otherwise = (!(free(Outcome::Allow) || free(Outcome::Ask))).then_some(Outcome::Deny);
    let summary = if lines.is_empty() {
        ToolSummary::NeverAllowed
    } else if free(Outcome::Deny) {
        ToolSummary::AlwaysDenied
    } else if free(Outcome::Allow) && !has(Outcome::Deny) && !has(Outcome::Ask) {
        ToolSummary::AlwaysAllowed
    } else if free(Outcome::Ask) && !has(Outcome::Deny) && !has(Outcome::Allow) {
        ToolSummary::AlwaysNeedsApproval
    } else {
        ToolSummary::Conditional
    };
    ToolCard {
        tool: decl.name.clone(),
        destructive: decl.destructive,
        summary,
        lines,
        otherwise,
    }
}

fn line(r: &RuleIr) -> OutcomeLine {
    let ask = match r.outcome {
        Outcome::Ask => r.ask.as_ref().map(ask_card),
        Outcome::Allow | Outcome::Deny => None,
    };
    OutcomeLine {
        outcome: r.outcome,
        rule_id: r.id.clone(),
        reason: r.reason.clone(),
        conditions: r.predicates.iter().map(condition).collect(),
        ask,
    }
}

fn condition(p: &PredicateIr) -> Condition {
    let path = phrase::display_path(&p.path, p.each);
    Condition {
        phrase: phrase::condition(&path, &p.op, false),
        path,
        op: p.op.clone(),
    }
}

fn ask_card(a: &AskOptions) -> AskCard {
    AskCard {
        expiry: a.expiry,
        run_grant_allowed: a.allow_run_grant,
        step_up: a.step_up,
        summary: a.summary.clone(),
        required_approvals: a.required_approvals,
    }
}

/// Step 5's data. `binaries` is left empty when the entry is not narrowed.
fn egress_card(e: &EgressIntent, agent_binaries: &[BinaryPattern]) -> EgressCard {
    let (access, rules) = match &e.kind {
        EgressKind::Rest(RestAccess::Preset(p)) => (Some(phrase::preset_name(*p)), Vec::new()),
        EgressKind::Rest(RestAccess::Rules(rs)) => (
            Some(phrase::RULES_ACCESS),
            rs.iter().map(phrase::rest_rule).collect(),
        ),
        EgressKind::Tcp => (None, Vec::new()),
    };
    let binaries = if e.binaries == agent_binaries {
        Vec::new()
    } else {
        e.binaries.clone()
    };
    EgressCard {
        name: e.name.clone(),
        host: e.host.clone(),
        ports: e.ports.iter().copied().collect(),
        allowed_ips: e.allowed_ips.clone(),
        access: access.map(str::to_owned),
        rules,
        binaries,
    }
}
