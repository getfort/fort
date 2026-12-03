//! The normative reference evaluator (design/01 §3.2, POL-022), wrapped as `ReferenceEngine`
//! for tests and engine-differential checks.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::Arc;

use fort_core::EngineId;
use fort_core::policy_ir::{
    AskOptions, IR_VERSION, Number, Outcome, PolicyIr, PredicateIr, PredicateOp, Quantifier,
    ReasonSlug, RuleIr, Scalar, StepUpRequirement, ToolReach,
};
use regex::Regex;
use serde_json::{Map, Value};

use super::check::{check_ir, matcher_key};
use super::convert::{convert, required_kind};
use super::resolve::{Resolved, has_wildcard, resolve};
use crate::authz_ir::{AuthzIr, AuthzRequest, AuthzVerdict};
use crate::engine::{
    EngineArtifacts, EngineFailure, LoadedAuthz, LoadedPolicy, ModelCallContext, PolicyEngine,
    PolicyError, ToolCallContext, Verdict, VerdictOutcome,
};

/// The reference evaluator as a [`PolicyEngine`]; id `reference@<crate version>`. Decides tool
/// calls only: authorization is Cedar's alone (design/05).
#[derive(Clone, Copy, Debug, Default)]
pub struct ReferenceEngine;

/// What [`ReferenceEngine::load`] keeps: the IR and its compiled glob and regex matchers.
struct Loaded {
    ir: PolicyIr,
    matchers: BTreeMap<String, Regex>,
}

impl PolicyEngine for ReferenceEngine {
    fn id(&self) -> EngineId {
        EngineId::new(concat!("reference@", env!("CARGO_PKG_VERSION")))
            .unwrap_or_else(|_| EngineId::none())
    }

    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError> {
        if ir.ir_version != IR_VERSION {
            return Err(PolicyError::IrVersion(ir.ir_version));
        }
        let matchers = check_ir(ir)?;
        let loaded = Loaded {
            ir: ir.clone(),
            matchers,
        };
        Ok(LoadedPolicy::new(
            self.id(),
            ir.bundle_hash,
            ir.ir_hash,
            ir.ir_version,
            Arc::new(loaded),
        ))
    }

    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict {
        let outcome = match p.inner().downcast_ref::<Loaded>() {
            Some(loaded) => decide(loaded, c),
            None => Err(EngineFailure::Internal),
        };
        Verdict::new(
            p,
            outcome.unwrap_or_else(|failure| VerdictOutcome::Error { failure }),
        )
    }

    fn decide_model_call(&self, p: &LoadedPolicy, _c: &ModelCallContext) -> Verdict {
        Verdict::error(p, EngineFailure::Unsupported)
    }

    fn load_authz(&self, _ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
        Err(PolicyError::NotImplemented)
    }

    fn authorize(&self, _p: &LoadedAuthz, _r: &AuthzRequest) -> AuthzVerdict {
        AuthzVerdict::error(self.id(), EngineFailure::Unsupported)
    }

    fn export(&self, _p: &LoadedPolicy) -> EngineArtifacts {
        EngineArtifacts::default()
    }
}

/// `evaluate(ir, ctx)` of design/01 §3.2: loads `ir` and decides one call. An IR the engine
/// cannot load decides `Error { Internal }`. Each call recompiles the IR's matchers; to decide
/// many calls over one IR, `load` it once and call `decide_tool_call`.
pub fn evaluate(ir: &PolicyIr, c: &ToolCallContext<'_>) -> VerdictOutcome {
    match ReferenceEngine.load(ir) {
        Ok(p) => ReferenceEngine.decide_tool_call(&p, c).outcome,
        Err(_) => VerdictOutcome::Error {
            failure: EngineFailure::Internal,
        },
    }
}

/// design/01 §2.9 steps 1–4.
fn decide(loaded: &Loaded, c: &ToolCallContext<'_>) -> Result<VerdictOutcome, EngineFailure> {
    let empty = Value::Object(Map::new());
    let args = match c.arguments {
        None => &empty,
        Some(v) if v.is_object() => v,
        Some(_) => return fixed_deny("arguments_not_object"),
    };
    let ir = &loaded.ir;
    let agent = ir.agent(c.agent).ok_or(EngineFailure::Internal)?;
    match ir.tool_reachable(c.agent, c.server, c.tool) {
        ToolReach::Ok => {}
        ToolReach::ServerNotAllowed => return fixed_deny("tool_server_not_allowed"),
        ToolReach::UnknownTool => return fixed_deny("unknown_tool"),
    }
    let access = agent
        .tool_access
        .get(c.server)
        .ok_or(EngineFailure::Internal)?;
    let mut matched = Vec::new();
    for rule in &access.rules {
        if rule.tools.contains(c.tool) && rule_holds(rule, args, &loaded.matchers)? {
            matched.push(rule);
        }
    }
    // Rule ids are unique per access (checked at load), so sorting fixes the order.
    matched.sort_by(|a, b| a.id.cmp(&b.id));
    combine(&matched)
}

/// Precedence deny > ask > allow > default deny (POL-008) over the matched rules, sorted by id.
fn combine(matched: &[&RuleIr]) -> Result<VerdictOutcome, EngineFailure> {
    let of = |o: Outcome| -> Vec<&RuleIr> {
        matched.iter().copied().filter(|r| r.outcome == o).collect()
    };
    let ids = |rules: &[&RuleIr]| rules.iter().map(|r| r.id.clone()).collect();
    let denies = of(Outcome::Deny);
    if let Some(first) = denies.first() {
        let reason = first.reason.clone().ok_or(EngineFailure::Internal)?;
        return Ok(VerdictOutcome::Deny {
            rules: ids(&denies),
            reason,
        });
    }
    let asks = of(Outcome::Ask);
    if let Some(first) = asks.first() {
        let reason = first.reason.clone().ok_or(EngineFailure::Internal)?;
        return Ok(VerdictOutcome::Ask {
            rules: ids(&asks),
            reason,
            options: merge_ask(&asks)?,
        });
    }
    let allows = of(Outcome::Allow);
    if allows.is_empty() {
        return fixed_deny("no_matching_rule");
    }
    Ok(VerdictOutcome::Allow {
        rules: ids(&allows),
    })
}

/// Shortest expiry, run grant only if every rule allows it, OIDC if any rule needs it, the
/// largest quorum, the smallest id's summary.
fn merge_ask(asks: &[&RuleIr]) -> Result<AskOptions, EngineFailure> {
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

fn fixed_deny(slug: &str) -> Result<VerdictOutcome, EngineFailure> {
    Ok(VerdictOutcome::Deny {
        rules: Vec::new(),
        reason: ReasonSlug::new(slug).map_err(|_| EngineFailure::Internal)?,
    })
}

fn rule_holds(
    rule: &RuleIr,
    args: &Value,
    matchers: &BTreeMap<String, Regex>,
) -> Result<bool, EngineFailure> {
    let deny_side = rule.outcome != Outcome::Allow;
    for p in &rule.predicates {
        if !holds(p, deny_side, args, matchers)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `holds(p, side, args)` of design/01 §3.2. The side rule (POL-016) is applied to the
/// unconverted value, before any negation: an unknown value never makes a call more permitted.
fn holds(
    p: &PredicateIr,
    deny_side: bool,
    args: &Value,
    matchers: &BTreeMap<String, Regex>,
) -> Result<bool, EngineFailure> {
    let resolved = resolve(&p.path, args);
    if matches!(p.op, PredicateOp::Present | PredicateOp::Absent) {
        return Ok(match resolved {
            Resolved::Malformed => deny_side,
            Resolved::Missing => p.op == PredicateOp::Absent,
            Resolved::Present(_) => p.op == PredicateOp::Present,
        });
    }
    let values = match resolved {
        Resolved::Missing => return Ok(false),
        Resolved::Malformed => return Ok(deny_side),
        Resolved::Present(values) => values,
    };
    let kind = required_kind(&p.op).ok_or(EngineFailure::Internal)?;
    let mut converted = Vec::with_capacity(values.len());
    for v in values {
        match convert(v, kind) {
            Some(s) => converted.push(s),
            None => return Ok(deny_side),
        }
    }
    if !has_wildcard(&p.path) {
        return match converted.as_slice() {
            [one] => op_holds(&p.op, one, matchers),
            _ => Err(EngineFailure::Internal),
        };
    }
    let all = match p.each.ok_or(EngineFailure::Internal)? {
        Quantifier::Any => false,
        Quantifier::All => true,
    };
    for s in &converted {
        if op_holds(&p.op, s, matchers)? != all {
            return Ok(!all);
        }
    }
    Ok(all)
}

/// The operator on one converted value; `not_*` is the negation of the positive operator.
fn op_holds(
    op: &PredicateOp,
    s: &Scalar,
    matchers: &BTreeMap<String, Regex>,
) -> Result<bool, EngineFailure> {
    let pattern_matches = |op: &PredicateOp| -> Result<bool, EngineFailure> {
        let key = matcher_key(op).ok_or(EngineFailure::Internal)?;
        let re = matchers.get(&key).ok_or(EngineFailure::Internal)?;
        match s {
            Scalar::Str(text) => Ok(re.is_match(text)),
            _ => Err(EngineFailure::Internal),
        }
    };
    Ok(match op {
        PredicateOp::Equals(v) => s == v,
        PredicateOp::NotEquals(v) => s != v,
        PredicateOp::In(set) => set.items.contains(s),
        PredicateOp::NotIn(set) => !set.items.contains(s),
        PredicateOp::Glob(_) | PredicateOp::Regex(_) => pattern_matches(op)?,
        PredicateOp::NotGlob(_) | PredicateOp::NotRegex(_) => !pattern_matches(op)?,
        PredicateOp::Gt(n) => compare(s, *n)? == Ordering::Greater,
        PredicateOp::Gte(n) => compare(s, *n)? != Ordering::Less,
        PredicateOp::Lt(n) => compare(s, *n)? == Ordering::Less,
        PredicateOp::Lte(n) => compare(s, *n)? != Ordering::Greater,
        PredicateOp::Between(lo, hi) => {
            compare(s, *lo)? != Ordering::Less && compare(s, *hi)? != Ordering::Greater
        }
        PredicateOp::Present | PredicateOp::Absent => return Err(EngineFailure::Internal),
    })
}

fn compare(s: &Scalar, n: Number) -> Result<Ordering, EngineFailure> {
    match (s, n) {
        (Scalar::Int(a), Number::Int(b)) => Ok(a.cmp(&b)),
        (Scalar::Dec(a), Number::Dec(b)) => Ok(a.cmp(&b)),
        _ => Err(EngineFailure::Internal),
    }
}

#[cfg(test)]
#[path = "reference_tests.rs"]
mod tests;
