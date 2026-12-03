//! The agent card as the frozen `fort.v1.AgentCard` (design/06 §2.4, design/16 §2.1). Its proto3
//! JSON mapping is the card's one JSON shape (R77); `fort-cli`'s `--from` keeps a copy of this
//! converter, held byte-identical by `explain_converters_agree`.

use fort_core::policy_ir::{Outcome, StepUpRequirement};
use fort_proto::v1::{
    AgentCard as ProtoCard, CardAsk, CardCondition, CardEgress, CardOutcome, CardOutcomeLine,
    CardServer, CardTool, ToolSummary as ProtoSummary,
};
use fort_warden_policy::card::{
    AgentCard, AskCard, EgressCard, OutcomeLine, Posture, ServerCard, ToolCard, ToolSummary,
};

/// `card` as the proto message.
pub fn card_to_proto(card: &AgentCard) -> ProtoCard {
    ProtoCard {
        card_version: card.card_version,
        agent: card.agent.to_string(),
        description: card.description.clone(),
        bundle_hash: card.bundle_hash.prefixed(),
        ir_hash: format!("sha256:{}", card.ir_hash),
        default_posture: match card.default_posture {
            Posture::Deny => "DENY".to_owned(),
        },
        providers: card.providers.iter().map(ToString::to_string).collect(),
        servers: card.servers.iter().map(server).collect(),
        egress: card.egress.iter().map(egress).collect(),
        tcp_egress: card.tcp_egress.iter().map(egress).collect(),
        rule_ids: card.rule_ids.iter().map(ToString::to_string).collect(),
    }
}

fn outcome(o: Outcome) -> i32 {
    match o {
        Outcome::Allow => CardOutcome::Allow,
        Outcome::Ask => CardOutcome::Ask,
        Outcome::Deny => CardOutcome::Deny,
    }
    .into()
}

fn server(s: &ServerCard) -> CardServer {
    CardServer {
        server: s.server.to_string(),
        description: s.description.clone(),
        extra_methods: s.extra_methods.iter().map(ToString::to_string).collect(),
        tools: s.tools.iter().map(tool).collect(),
        undeclared_tools: outcome(s.undeclared_tools),
    }
}

fn tool(t: &ToolCard) -> CardTool {
    let summary = match t.summary {
        ToolSummary::AlwaysAllowed => ProtoSummary::AlwaysAllowed,
        ToolSummary::AlwaysNeedsApproval => ProtoSummary::AlwaysNeedsApproval,
        ToolSummary::AlwaysDenied => ProtoSummary::AlwaysDenied,
        ToolSummary::Conditional => ProtoSummary::Conditional,
        ToolSummary::NeverAllowed => ProtoSummary::NeverAllowed,
    };
    CardTool {
        tool: t.tool.to_string(),
        destructive: t.destructive,
        summary: summary.into(),
        lines: t.lines.iter().map(line).collect(),
        otherwise: t.otherwise.map_or(CardOutcome::Unspecified.into(), outcome),
    }
}

fn line(l: &OutcomeLine) -> CardOutcomeLine {
    CardOutcomeLine {
        outcome: outcome(l.outcome),
        rule_id: l.rule_id.to_string(),
        reason: l
            .reason
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default(),
        conditions: l
            .conditions
            .iter()
            .map(|c| CardCondition {
                path: c.path.clone(),
                phrase: c.phrase.clone(),
            })
            .collect(),
        ask: l.ask.as_ref().map(ask),
    }
}

fn ask(a: &AskCard) -> CardAsk {
    CardAsk {
        expiry: Some(prost_types::Duration {
            seconds: i64::try_from(a.expiry.as_secs()).unwrap_or(i64::MAX),
            nanos: i32::try_from(a.expiry.subsec_nanos()).unwrap_or(0),
        }),
        run_grant_allowed: a.run_grant_allowed,
        step_up: match a.step_up {
            StepUpRequirement::Any => "ANY",
            StepUpRequirement::Oidc => "OIDC",
        }
        .to_owned(),
        summary: a.summary.clone().unwrap_or_default(),
        required_approvals: u32::from(a.required_approvals),
    }
}

fn egress(e: &EgressCard) -> CardEgress {
    CardEgress {
        name: e.name.to_string(),
        host: e.host.to_string(),
        ports: e.ports.iter().map(|p| u32::from(*p)).collect(),
        allowed_ips: e.allowed_ips.iter().map(ToString::to_string).collect(),
        access: e.access.clone().unwrap_or_default(),
        rules: e.rules.clone(),
        binaries: e.binaries.iter().map(ToString::to_string).collect(),
    }
}

#[cfg(test)]
#[path = "card_tests.rs"]
mod tests;
