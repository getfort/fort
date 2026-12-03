//! Mapping Cedar's `Response` to a `VerdictOutcome` (design/01 §2.10 "Outcomes, precedence and
//! rule ids"): the same outcome, sorted rule ids, reason and merged ask options as the
//! reference evaluator (POL-008, POL-022).

use std::collections::HashMap;

use cedar_policy::{Decision, PolicyId, Response};
use fort_core::policy_ir::{AskOptions, Outcome, ReasonSlug, StepUpRequirement};
use fort_warden_policy::{EngineFailure, VerdictOutcome};

use super::policy_gen::RuleMeta;

/// The policy-id → rule table of one agent.
pub(crate) type RuleTable = HashMap<PolicyId, RuleMeta>;

/// Maps `resp`. Any evaluation error is `Eval` (POL-018); an id the table does not know, or a
/// satisfied policy whose effect contradicts the decision, is `Internal`.
pub(crate) fn outcome(resp: &Response, table: &RuleTable) -> Result<VerdictOutcome, EngineFailure> {
    if resp.diagnostics().errors().next().is_some() {
        return Err(EngineFailure::Eval);
    }
    let mut rules: Vec<&RuleMeta> = Vec::new();
    for id in resp.diagnostics().reason() {
        rules.push(table.get(id).ok_or(EngineFailure::Internal)?);
    }
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    rules.dedup_by(|a, b| a.id == b.id);
    let ids = |rs: &[&RuleMeta]| rs.iter().map(|r| r.id.clone()).collect();
    match resp.decision() {
        Decision::Allow => {
            if rules.is_empty() || rules.iter().any(|r| r.outcome != Outcome::Allow) {
                return Err(EngineFailure::Internal);
            }
            Ok(VerdictOutcome::Allow { rules: ids(&rules) })
        }
        Decision::Deny => {
            if rules.iter().any(|r| r.outcome == Outcome::Allow) {
                return Err(EngineFailure::Internal);
            }
            let denies: Vec<&RuleMeta> = rules
                .iter()
                .copied()
                .filter(|r| r.outcome == Outcome::Deny)
                .collect();
            if let Some(first) = denies.first() {
                let reason = first.reason.clone().ok_or(EngineFailure::Internal)?;
                return Ok(VerdictOutcome::Deny {
                    rules: ids(&denies),
                    reason,
                });
            }
            let Some(first) = rules.first() else {
                return fixed_deny("no_matching_rule");
            };
            Ok(VerdictOutcome::Ask {
                rules: ids(&rules),
                reason: first.reason.clone().ok_or(EngineFailure::Internal)?,
                options: merge_ask(&rules)?,
            })
        }
    }
}

/// Shortest expiry, run grant only if every rule allows it, OIDC if any rule needs it, the
/// largest quorum, the smallest id's summary (`asks` sorted by id).
pub(crate) fn merge_ask(asks: &[&RuleMeta]) -> Result<AskOptions, EngineFailure> {
    let mut merged: Option<AskOptions> = None;
    for rule in asks {
        let opts = rule.ask.as_ref().ok_or(EngineFailure::Internal)?;
        merged = Some(match merged {
            None => opts.clone(),
            Some(m) => AskOptions {
                expiry: m.expiry.min(opts.expiry),
                allow_run_grant: m.allow_run_grant && opts.allow_run_grant,
                required_approvals: m.required_approvals.max(opts.required_approvals),
                summary: m.summary,
                step_up: if opts.step_up == StepUpRequirement::Oidc {
                    StepUpRequirement::Oidc
                } else {
                    m.step_up
                },
            },
        });
    }
    merged.ok_or(EngineFailure::Internal)
}

/// A deny with no rules and a fixed reason (design/01 §2.9 steps 1 and 3, default deny).
pub(crate) fn fixed_deny(slug: &str) -> Result<VerdictOutcome, EngineFailure> {
    Ok(VerdictOutcome::Deny {
        rules: Vec::new(),
        reason: ReasonSlug::new(slug).map_err(|_| EngineFailure::Internal)?,
    })
}

#[cfg(test)]
#[path = "verdict_tests.rs"]
mod tests;
