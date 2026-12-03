use std::time::Duration;

use fort_core::policy_ir::RuleId;

use super::*;
use crate::engine::tests::n;

fn meta(id: &str, outcome: Outcome, mins: u64, grant: bool, oidc: bool) -> RuleMeta {
    RuleMeta {
        id: n::<RuleId>(id),
        outcome,
        reason: (outcome != Outcome::Allow).then(|| n(&format!("reason_{}", id.len()))),
        ask: (outcome == Outcome::Ask).then(|| AskOptions {
            expiry: Duration::from_secs(mins * 60),
            allow_run_grant: grant,
            summary: Some(id.to_string()),
            step_up: if oidc {
                StepUpRequirement::Oidc
            } else {
                StepUpRequirement::Any
            },
            required_approvals: 1,
        }),
    }
}

#[test]
fn merge_ask_matches_the_reference_merge() {
    // contract: POL-022 (merged ask options equal the reference evaluator's)
    let a = meta("p/agents/a#a", Outcome::Ask, 30, true, false);
    let mut b = meta("p/agents/a#bb", Outcome::Ask, 10, true, true);
    if let Some(ask) = b.ask.as_mut() {
        ask.required_approvals = 3;
    }
    let c = meta("p/agents/a#ccc", Outcome::Ask, 20, false, false);
    let merged = merge_ask(&[&a, &b, &c]).unwrap();
    assert_eq!(merged.expiry, Duration::from_mins(10));
    assert!(!merged.allow_run_grant);
    assert_eq!(merged.step_up, StepUpRequirement::Oidc);
    assert_eq!(merged.required_approvals, 3);
    assert_eq!(merged.summary.as_deref(), Some("p/agents/a#a"));
    assert_eq!(merge_ask(&[]).unwrap_err(), EngineFailure::Internal);
    let allow = meta("p/agents/a#d", Outcome::Allow, 1, false, false);
    assert_eq!(merge_ask(&[&allow]).unwrap_err(), EngineFailure::Internal);
}

#[test]
fn fixed_denies_carry_their_reason() {
    assert_eq!(
        fixed_deny("unknown_tool").unwrap(),
        VerdictOutcome::Deny {
            rules: vec![],
            reason: n("unknown_tool")
        }
    );
    assert_eq!(
        fixed_deny("Not A Slug").unwrap_err(),
        EngineFailure::Internal
    );
}
