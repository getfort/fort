//! The second half of TRU-002 (plan D6): every field of a generated card reaches the proto.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::many_single_char_names
)]

use std::time::Duration;

use fort_core::BundleHash;
use fort_core::policy_ir::{AgentKey, IrHash, Outcome, PredicateOp, StepUpRequirement};
use fort_proto::v1::{CardOutcome, ToolSummary as ProtoSummary};
use fort_warden_policy::card::{
    AgentCard, AskCard, CARD_VERSION, Condition, EgressCard, OutcomeLine, Posture, ServerCard,
    ToolCard, ToolSummary,
};
use proptest::prelude::*;

use super::card_to_proto;

fn n<T: std::str::FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

const OUTCOMES: [Outcome; 3] = [Outcome::Allow, Outcome::Ask, Outcome::Deny];
const SUMMARIES: [ToolSummary; 5] = [
    ToolSummary::AlwaysAllowed,
    ToolSummary::AlwaysNeedsApproval,
    ToolSummary::AlwaysDenied,
    ToolSummary::Conditional,
    ToolSummary::NeverAllowed,
];

prop_compose! {
    fn line()(o in 0_usize..3, i in 0_u8..50, reason: bool, conds in 0_usize..3,
              secs in 1_u64..100_000, grant: bool, oidc: bool, summary: bool) -> OutcomeLine {
        let outcome = OUTCOMES[o];
        OutcomeLine {
            outcome,
            rule_id: n(&format!("p/agents/a#r{i}")),
            reason: reason.then(|| n(&format!("why_{i}"))),
            conditions: (0..conds).map(|c| Condition {
                path: format!("k{c}"),
                phrase: format!("k{c} is given"),
                op: PredicateOp::Present,
            }).collect(),
            ask: (outcome == Outcome::Ask).then(|| AskCard {
                expiry: Duration::from_secs(secs),
                run_grant_allowed: grant,
                step_up: if oidc { StepUpRequirement::Oidc } else { StepUpRequirement::Any },
                summary: summary.then(|| format!("summary {i}")),
                required_approvals: u8::try_from(secs % 5 + 1).unwrap_or(1),
            }),
        }
    }
}

prop_compose! {
    fn tool()(i in 0_u8..20, destructive: bool, s in 0_usize..5,
              lines in prop::collection::vec(line(), 0..4), otherwise: bool) -> ToolCard {
        ToolCard {
            tool: n(&format!("t{i}")),
            destructive,
            summary: SUMMARIES[s],
            lines,
            otherwise: otherwise.then_some(Outcome::Deny),
        }
    }
}

prop_compose! {
    fn server()(i in 0_u8..9, tools in prop::collection::vec(tool(), 0..4), extra: bool) -> ServerCard {
        ServerCard {
            server: n(&format!("s{i}")),
            description: format!("server {i}"),
            extra_methods: if extra { vec![n("resources/list")] } else { vec![] },
            tools,
            undeclared_tools: Outcome::Deny,
        }
    }
}

prop_compose! {
    fn egress()(i in 0_u8..9, port in 1_u16..65_535, narrowed: bool, rest: bool) -> EgressCard {
        EgressCard {
            name: n(&format!("e{i}")),
            host: n(&format!("h{i}.example.com")),
            ports: vec![port],
            allowed_ips: if narrowed { vec![n("10.0.0.0/8")] } else { vec![] },
            access: rest.then(|| "rules".to_owned()),
            rules: if rest { vec!["GET /v1/*".to_owned()] } else { vec![] },
            binaries: if narrowed { vec![n("/usr/bin/curl")] } else { vec![] },
        }
    }
}

prop_compose! {
    fn card()(servers in prop::collection::vec(server(), 0..3),
              egress in prop::collection::vec(egress(), 0..3),
              tcp in prop::collection::vec(egress(), 0..2), openai: bool) -> AgentCard {
        let rule_ids = servers.iter().flat_map(|s| &s.tools).flat_map(|t| &t.lines)
            .map(|l| l.rule_id.clone()).collect::<std::collections::BTreeSet<_>>();
        AgentCard {
            card_version: CARD_VERSION,
            agent: AgentKey { project: n("p"), agent: n("a") },
            description: "an agent".to_owned(),
            bundle_hash: BundleHash::from_bytes([7; 32]),
            ir_hash: IrHash::from_bytes([9; 32]),
            default_posture: Posture::Deny,
            providers: if openai { vec![n("anthropic"), n("openai")] } else { vec![n("anthropic")] },
            servers,
            egress,
            tcp_egress: tcp,
            rule_ids: rule_ids.into_iter().collect(),
        }
    }
}

fn strings<T: ToString>(v: &[T]) -> Vec<String> {
    v.iter().map(ToString::to_string).collect()
}

/// Every field of the Rust card, one line per object.
fn rust_view(c: &AgentCard) -> Vec<String> {
    let (p, r) = (strings(&c.providers), strings(&c.rule_ids));
    let mut v = vec![format!(
        "{} {} {} {} {p:?} {r:?}",
        c.agent, c.description, c.bundle_hash, c.ir_hash
    )];
    for s in &c.servers {
        let m = strings(&s.extra_methods);
        v.push(format!(
            "{} {} {m:?} {:?}",
            s.server, s.description, s.undeclared_tools
        ));
        for t in &s.tools {
            v.push(format!(
                "{} {} {:?} {:?}",
                t.tool, t.destructive, t.summary, t.otherwise
            ));
            for l in &t.lines {
                let why = l
                    .reason
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                let conds: Vec<_> = l.conditions.iter().map(|c| (&c.path, &c.phrase)).collect();
                v.push(format!("{:?} {} {why} {conds:?}", l.outcome, l.rule_id));
                if let Some(a) = &l.ask {
                    let step_up = if a.step_up == StepUpRequirement::Oidc {
                        "OIDC"
                    } else {
                        "ANY"
                    };
                    let sum = a.summary.clone().unwrap_or_default();
                    v.push(format!(
                        "{} {} {step_up} {sum}",
                        a.expiry.as_secs(),
                        a.run_grant_allowed
                    ));
                }
            }
        }
    }
    for e in c.egress.iter().chain(&c.tcp_egress) {
        let (ips, bins) = (strings(&e.allowed_ips), strings(&e.binaries));
        let access = e.access.clone().unwrap_or_default();
        v.push(format!(
            "{} {} {:?} {ips:?} {access} {:?} {bins:?}",
            e.name, e.host, e.ports, e.rules
        ));
    }
    v
}

fn outcome(o: i32) -> String {
    match CardOutcome::try_from(o).unwrap() {
        CardOutcome::Unspecified => "None".to_owned(),
        CardOutcome::Allow => "Allow".to_owned(),
        CardOutcome::Ask => "Ask".to_owned(),
        CardOutcome::Deny => "Deny".to_owned(),
    }
}

/// The same lines from the proto, which must carry every field.
fn proto_view(c: &fort_proto::v1::AgentCard) -> Vec<String> {
    let (b, i) = (
        c.bundle_hash.strip_prefix("sha256:"),
        c.ir_hash.strip_prefix("sha256:"),
    );
    let (p, r) = (&c.providers, &c.rule_ids);
    let mut v = vec![format!(
        "{} {} {} {} {p:?} {r:?}",
        c.agent,
        c.description,
        b.unwrap(),
        i.unwrap()
    )];
    for s in &c.servers {
        let undeclared = outcome(s.undeclared_tools);
        v.push(format!(
            "{} {} {:?} {undeclared}",
            s.server, s.description, s.extra_methods
        ));
        for t in &s.tools {
            let summary = ProtoSummary::try_from(t.summary).unwrap();
            let otherwise = match outcome(t.otherwise).as_str() {
                "None" => "None".to_owned(),
                o => format!("Some({o})"),
            };
            v.push(format!(
                "{} {} {summary:?} {otherwise}",
                t.tool, t.destructive
            ));
            for l in &t.lines {
                let conds: Vec<_> = l.conditions.iter().map(|c| (&c.path, &c.phrase)).collect();
                v.push(format!(
                    "{} {} {} {conds:?}",
                    outcome(l.outcome),
                    l.rule_id,
                    l.reason
                ));
                if let Some(a) = &l.ask {
                    let secs = a.expiry.unwrap().seconds;
                    v.push(format!(
                        "{secs} {} {} {}",
                        a.run_grant_allowed, a.step_up, a.summary
                    ));
                }
            }
        }
    }
    for e in c.egress.iter().chain(&c.tcp_egress) {
        let ports: Vec<u16> = e.ports.iter().map(|p| u16::try_from(*p).unwrap()).collect();
        let (ips, bins) = (&e.allowed_ips, &e.binaries);
        v.push(format!(
            "{} {} {ports:?} {ips:?} {} {:?} {bins:?}",
            e.name, e.host, e.access, e.rules
        ));
    }
    v
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    // contract: TRU-002
    #[test]
    fn tru_002_proto_card_is_lossless(c in card()) {
        let p = card_to_proto(&c);
        prop_assert_eq!((p.card_version, p.default_posture.as_str()), (CARD_VERSION, "DENY"));
        prop_assert_eq!((p.egress.len(), p.tcp_egress.len()), (c.egress.len(), c.tcp_egress.len()));
        prop_assert_eq!(rust_view(&c), proto_view(&p));
    }
}
