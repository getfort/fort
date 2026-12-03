//! TRU-002 over generated IRs: the card lists every provider, every declared tool of every
//! granted server with its lines in precedence order, every rule, every egress host and the
//! default posture. Cases: `PROPTEST_CASES`, else 1,000.

use std::collections::{BTreeMap, BTreeSet};

use fort_core::policy_ir::{
    AccessPreset, EgressIntent, EgressKind, Outcome, PolicyIr, RestAccess, ToolAccessIr,
};
use proptest::prelude::*;

use super::card_tests::key;
use super::{AgentCard, Posture, agent_card, render_text};
use crate::eval::fixture_tests::{default_methods, n, server};
use crate::eval::property_tests::{cases, ir_with, rules};

/// `ir_with(rules)` plus providers, egress entries and a second granted server with no rules.
fn generated() -> impl Strategy<Value = PolicyIr> {
    let providers = prop::sample::subsequence(vec!["anthropic", "openai"], 0..=2);
    let egress = prop::collection::vec((any::<bool>(), 1_u16..9000, any::<bool>()), 0..4);
    (rules(), providers, egress, any::<bool>()).prop_map(|(rules, providers, egress, second)| {
        let mut ir = ir_with(rules);
        let project = ir.projects.get_mut("p").unwrap();
        if second {
            project
                .tool_servers
                .insert(n("s2"), server("p", "s2", '3', &["u0", "u1"]));
        }
        let agent = project.agents.get_mut("a").unwrap();
        agent.runtime.providers = providers.iter().map(|p| n(p)).collect();
        let binaries = agent.runtime.binaries.clone();
        agent.runtime.egress = egress
            .into_iter()
            .enumerate()
            .map(|(i, (tcp, port, narrowed))| EgressIntent {
                name: n(&format!("e{i}")),
                host: n(&format!("h{i}.example.com")),
                ports: BTreeSet::from([port]),
                allowed_ips: vec![],
                kind: if tcp {
                    EgressKind::Tcp
                } else {
                    EgressKind::Rest(RestAccess::Preset(AccessPreset::ReadOnly))
                },
                binaries: if narrowed {
                    vec![n("/usr/bin/curl")]
                } else {
                    binaries.clone()
                },
            })
            .collect();
        if second {
            let access = ToolAccessIr {
                server: n("s2"),
                methods: default_methods(),
                rules: vec![],
            };
            agent.tool_access.insert(n("s2"), access);
        }
        ir
    })
}

fn rank(o: Outcome) -> u8 {
    match o {
        Outcome::Deny => 0,
        Outcome::Ask => 1,
        Outcome::Allow => 2,
    }
}

fn covers(ir: &PolicyIr, card: &AgentCard) -> Result<(), TestCaseError> {
    let project = &ir.projects["p"];
    let agent = &project.agents["a"];
    let rt = &agent.runtime;
    prop_assert_eq!(card.default_posture, Posture::Deny);
    let providers: Vec<_> = rt.providers.iter().cloned().collect();
    prop_assert_eq!(&card.providers, &providers);
    let servers: Vec<_> = agent.tool_access.keys().collect();
    prop_assert_eq!(
        card.servers.iter().map(|s| &s.server).collect::<Vec<_>>(),
        servers
    );
    let mut every_rule = BTreeSet::new();
    for s in &card.servers {
        let access = &agent.tool_access[&s.server];
        let declared: Vec<_> = project.tool_servers[&s.server].tools.keys().collect();
        prop_assert_eq!(
            s.tools.iter().map(|t| &t.tool).collect::<Vec<_>>(),
            declared
        );
        prop_assert_eq!(s.undeclared_tools, Outcome::Deny);
        for t in &s.tools {
            let want: BTreeSet<_> = access
                .rules
                .iter()
                .filter(|r| r.tools.contains(&t.tool))
                .map(|r| (&r.id, rank(r.outcome)))
                .collect();
            let got: BTreeSet<_> = t
                .lines
                .iter()
                .map(|l| (&l.rule_id, rank(l.outcome)))
                .collect();
            prop_assert_eq!(got, want);
            let order: Vec<_> = t
                .lines
                .iter()
                .map(|l| (rank(l.outcome), &l.rule_id))
                .collect();
            prop_assert!(order.windows(2).all(|w| w[0] < w[1]), "{:?}", order);
        }
        every_rule.extend(access.rules.iter().map(|r| r.id.clone()));
    }
    prop_assert_eq!(
        card.rule_ids.iter().cloned().collect::<BTreeSet<_>>(),
        every_rule
    );
    covers_network_and_text(ir, card)
}

fn covers_network_and_text(ir: &PolicyIr, card: &AgentCard) -> Result<(), TestCaseError> {
    let rt = &ir.projects["p"].agents["a"].runtime;
    let hosts = |tcp: bool| -> BTreeMap<String, String> {
        rt.egress
            .iter()
            .filter(|e| matches!(e.kind, EgressKind::Tcp) == tcp)
            .map(|e| (e.name.to_string(), e.host.to_string()))
            .collect()
    };
    let shown = |list: &[super::EgressCard]| -> BTreeMap<String, String> {
        list.iter()
            .map(|e| (e.name.to_string(), e.host.to_string()))
            .collect()
    };
    prop_assert_eq!(shown(&card.egress), hosts(false));
    prop_assert_eq!(shown(&card.tcp_egress), hosts(true));
    // The text names them too.
    let text = render_text(card, 100);
    for p in &card.providers {
        prop_assert!(text.contains(p.as_str()));
    }
    for e in card.egress.iter().chain(&card.tcp_egress) {
        prop_assert!(text.contains(&e.host.to_string()));
    }
    for r in &card.rule_ids {
        prop_assert!(text.contains(r.as_str()), "{}", r);
    }
    for t in card.servers.iter().flat_map(|s| &s.tools) {
        prop_assert!(text.contains(t.tool.as_str()));
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    // contract: TRU-002
    #[test]
    fn tru_002_card_covers_ir(ir in generated()) {
        let card = agent_card(&ir, &key("p", "a")).unwrap();
        covers(&ir, &card)?;
    }
}
