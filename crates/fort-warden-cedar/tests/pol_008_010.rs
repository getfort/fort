//! T-POL-008-c (Cedar reports every satisfied forbid) and T-POL-010-a (every Cedar verdict
//! carries the engine id, the bundle hash and the IR version).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{agent_key, decide, fixture, n};
use fort_core::policy_ir::{
    AskOptions, Outcome, PolicyIr, RuleId, RuleIr, RuleOrigin, StepUpRequirement,
};
use fort_warden_cedar::CedarEngine;
use fort_warden_policy::{EngineFailure, PolicyEngine, ReferenceEngine, VerdictOutcome};
use serde_json::json;

fn rule(id: &str, outcome: Outcome, ask: Option<AskOptions>) -> RuleIr {
    RuleIr {
        id: n(id),
        outcome,
        tools: BTreeSet::from([n("get_logs")]),
        tool_patterns: vec![n("get_logs")],
        predicates: vec![],
        reason: (outcome != Outcome::Allow).then(|| n(&format!("r_{}", id.len()))),
        ask,
        description: String::new(),
        origin: RuleOrigin::Agent,
        source: fort_core::policy_ir::SourceRef {
            file: n("projects/sre/agents/sre-agent.yaml"),
            line: 1,
            column: 1,
        },
    }
}

fn opts(mins: u64, grant: bool, summary: Option<&str>, step_up: StepUpRequirement) -> AskOptions {
    AskOptions {
        expiry: Duration::from_secs(mins * 60),
        allow_run_grant: grant,
        summary: summary.map(String::from),
        step_up,
        required_approvals: 1,
    }
}

/// Example A plus `extra` on the agent's `ops` access, kept sorted by id.
fn example_a_with(extra: Vec<RuleIr>) -> PolicyIr {
    let mut ir = fixture("example-a");
    let access = ir
        .projects
        .get_mut("sre")
        .unwrap()
        .agents
        .get_mut("sre-agent")
        .unwrap()
        .tool_access
        .get_mut("ops")
        .unwrap();
    access.rules.extend(extra);
    access.rules.sort_by(|a, b| a.id.cmp(&b.id));
    ir
}

#[test]
fn pol_008_reason_lists_every_satisfied_forbid() {
    // contract: POL-008 (T-POL-008-c: Cedar's reason() holds every satisfied forbid, M0: L-L1)
    let ids = [
        "sre/agents/sre-agent#zz-a",
        "sre/agents/sre-agent#zz-bb",
        "sre/agents/sre-agent#zz-ccc",
    ];
    let denies = ids.iter().map(|id| rule(id, Outcome::Deny, None)).collect();
    let p = CedarEngine.load(&example_a_with(denies)).unwrap();
    let args = json!({"tail_lines": 200});
    let v = decide(
        &CedarEngine,
        &p,
        &agent_key("sre/sre-agent"),
        "ops",
        "get_logs",
        Some(&args),
    );
    let want: Vec<RuleId> = ids.iter().map(|id| n(id)).collect();
    assert_eq!(
        v.outcome,
        VerdictOutcome::Deny {
            rules: want.clone(),
            reason: n("r_25"),
        }
    );

    let asks = vec![
        rule(
            ids[0],
            Outcome::Ask,
            Some(opts(30, true, Some("first"), StepUpRequirement::Any)),
        ),
        rule(
            ids[1],
            Outcome::Ask,
            Some(opts(10, true, None, StepUpRequirement::Oidc)),
        ),
        rule(
            ids[2],
            Outcome::Ask,
            Some(opts(20, false, Some("third"), StepUpRequirement::Any)),
        ),
    ];
    let p = CedarEngine.load(&example_a_with(asks)).unwrap();
    let v = decide(
        &CedarEngine,
        &p,
        &agent_key("sre/sre-agent"),
        "ops",
        "get_logs",
        Some(&args),
    );
    assert_eq!(
        v.outcome,
        VerdictOutcome::Ask {
            rules: want,
            reason: n("r_25"),
            options: opts(10, false, Some("first"), StepUpRequirement::Oidc),
        }
    );
}

#[test]
fn pol_008_quorum_merge_max() {
    // contract: POL-008, POL-022 (T-POL-008-d: matching ask rules merge to the largest quorum in
    // both engines; the IR is built directly, since the schema refuses a quorum above 1 until M23c)
    let quorum = |q| {
        let mut o = opts(15, false, None, StepUpRequirement::Any);
        o.required_approvals = q;
        o
    };
    let args = json!({"tail_lines": 200});
    for (qs, want) in [([1, 2], 2), ([2, 1], 2), ([1, 1], 1), ([5, 3], 5)] {
        let asks = vec![
            rule(
                "sre/agents/sre-agent#zz-a",
                Outcome::Ask,
                Some(quorum(qs[0])),
            ),
            rule(
                "sre/agents/sre-agent#zz-bb",
                Outcome::Ask,
                Some(quorum(qs[1])),
            ),
        ];
        let ir = example_a_with(asks);
        for engine in [&CedarEngine as &dyn PolicyEngine, &ReferenceEngine] {
            let p = engine.load(&ir).unwrap();
            let v = decide(
                engine,
                &p,
                &agent_key("sre/sre-agent"),
                "ops",
                "get_logs",
                Some(&args),
            );
            let VerdictOutcome::Ask { options, .. } = v.outcome else {
                panic!("{qs:?}: not an ask: {:?}", v.outcome);
            };
            assert_eq!(options.required_approvals, want, "{qs:?}");
        }
    }
}

#[test]
fn pol_010_cedar_verdicts_carry_identity() {
    // contract: POL-010 (T-POL-010-a for CedarEngine: engine id, bundle hash, IR version)
    let ir = fixture("example-a");
    let p = CedarEngine.load(&ir).unwrap();
    let id = CedarEngine.id();
    assert!(id.as_str().starts_with("cedar@4.14."), "{id:?}");
    assert_eq!(
        (&p.engine, p.bundle_hash, p.ir_version),
        (&id, ir.bundle_hash, ir.ir_version)
    );
    let agent = agent_key("sre/sre-agent");
    let stranger = agent_key("sre/nobody");
    let cases = [
        (&agent, "ops", "list_deployments", json!({})),
        (
            &agent,
            "ops",
            "restart_deployment",
            json!({"namespace": "checkout"}),
        ),
        (&agent, "ops", "delete_pod", json!({"name": "x"})),
        (&agent, "ops", "get_logs", json!({"tail_lines": 100_000})),
        (&agent, "ops", "describe_deployment", json!("not-an-object")),
        (&agent, "ops", "drop_database", json!({})),
        (&agent, "nowhere", "get_logs", json!({})),
        (&stranger, "ops", "get_logs", json!({})),
    ];
    let mut kinds = BTreeSet::new();
    for (who, server, tool, args) in cases {
        let v = decide(&CedarEngine, &p, who, server, tool, Some(&args));
        assert_eq!(v.engine, id, "{tool}");
        assert_eq!(v.bundle_hash, ir.bundle_hash, "{tool}");
        assert_eq!(v.ir_version, ir.ir_version, "{tool}");
        kinds.insert(match v.outcome {
            VerdictOutcome::Allow { .. } => "allow",
            VerdictOutcome::Ask { .. } => "ask",
            VerdictOutcome::Deny { .. } => "deny",
            VerdictOutcome::Error { failure } => {
                assert_eq!(failure, EngineFailure::Internal);
                "error"
            }
        });
    }
    assert_eq!(kinds.len(), 4, "allow, ask, deny and error all checked");
}
