//! Load-time checks of an IR and its compiled matchers (design/01 §2.10 "Validation", step 5).
//! The compiler already enforces all of this; an IR that fails here is a compiler bug and is
//! refused before it can decide anything.

use std::collections::BTreeMap;

use fort_core::policy_ir::{
    GlobPattern, Outcome, PolicyIr, PredicateIr, PredicateOp, RegexSource, RuleIr, Scalar,
};
use regex::{Regex, RegexBuilder};

use super::convert::{number_kind, scalar_kind};
use super::resolve::has_wildcard;
use crate::engine::PolicyError;

/// Compiled size limit for regex and glob matchers (design/01 §2.4.7, POL-015).
pub const MATCHER_SIZE_LIMIT: usize = 256 * 1024;
/// Nesting limit for regex patterns (design/01 §2.4.7).
pub const REGEX_NEST_LIMIT: u32 = 32;

/// Why a glob or regex operand does not compile.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum MatcherError {
    /// The regex is invalid, uses an unsupported feature (backreferences, look-around) or
    /// exceeds a limit (E0502).
    #[error("invalid regex: {0}")]
    Regex(String),
    /// The glob ends with a lone `\`.
    #[error("glob ends with an unescaped backslash")]
    TrailingEscape,
}

/// Compiles a `regex` operand as `^(?:<p>)$` with the POL-015 limits. The pattern must also
/// compile on its own, so text such as `a)|(b` cannot escape the anchoring group.
pub fn compile_regex(p: &RegexSource) -> Result<Regex, MatcherError> {
    build(p.as_str())?;
    build(&format!("^(?:{})$", p.as_str()))
}

/// Compiles a `glob` operand into a whole-value matcher: `*` any sequence, `?` one Unicode
/// scalar, `\` escapes the next character; no separators.
pub fn compile_glob(g: &GlobPattern) -> Result<Regex, MatcherError> {
    let mut body = String::from("^(?s:");
    let mut chars = g.as_str().chars();
    while let Some(c) = chars.next() {
        match c {
            '*' => body.push_str(".*"),
            '?' => body.push('.'),
            '\\' => {
                let escaped = chars.next().ok_or(MatcherError::TrailingEscape)?;
                body.push_str(&regex::escape(escaped.encode_utf8(&mut [0; 4])));
            }
            _ => body.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
    }
    body.push_str(")$");
    build(&body)
}

fn build(pattern: &str) -> Result<Regex, MatcherError> {
    RegexBuilder::new(pattern)
        .size_limit(MATCHER_SIZE_LIMIT)
        .dfa_size_limit(MATCHER_SIZE_LIMIT)
        .nest_limit(REGEX_NEST_LIMIT)
        .build()
        .map_err(|e| MatcherError::Regex(e.to_string()))
}

/// The key under which a glob or regex operand's matcher is stored.
pub(super) fn matcher_key(op: &PredicateOp) -> Option<String> {
    match op {
        PredicateOp::Glob(g) | PredicateOp::NotGlob(g) => Some(format!("g:{}", g.as_str())),
        PredicateOp::Regex(r) | PredicateOp::NotRegex(r) => Some(format!("r:{}", r.as_str())),
        _ => None,
    }
}

/// Checks every rule of `ir` and compiles its matchers.
pub(super) fn check_ir(ir: &PolicyIr) -> Result<BTreeMap<String, Regex>, PolicyError> {
    let mut matchers = BTreeMap::new();
    for project in ir.projects.values() {
        for agent in project.agents.values() {
            for (server, access) in &agent.tool_access {
                if &access.server != server {
                    return Err(invalid(format!("{}: tool access key", agent.key)));
                }
                let mut ids: Vec<_> = access.rules.iter().map(|r| &r.id).collect();
                ids.sort();
                if ids.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
                    return Err(invalid(format!("{}: one rule id, two rules", agent.key)));
                }
                for rule in &access.rules {
                    check_rule(rule).map_err(|m| invalid(format!("{}: {m}", rule.id)))?;
                    for p in &rule.predicates {
                        add_matcher(&mut matchers, &p.op)
                            .map_err(|e| invalid(format!("{}.p{}: {e}", rule.id, p.index)))?;
                    }
                }
            }
        }
    }
    Ok(matchers)
}

fn invalid(message: String) -> PolicyError {
    PolicyError::Validation(message)
}

fn add_matcher(
    matchers: &mut BTreeMap<String, Regex>,
    op: &PredicateOp,
) -> Result<(), MatcherError> {
    let Some(key) = matcher_key(op) else {
        return Ok(());
    };
    if let std::collections::btree_map::Entry::Vacant(slot) = matchers.entry(key) {
        slot.insert(match op {
            PredicateOp::Glob(g) | PredicateOp::NotGlob(g) => compile_glob(g)?,
            PredicateOp::Regex(r) | PredicateOp::NotRegex(r) => compile_regex(r)?,
            _ => return Ok(()),
        });
    }
    Ok(())
}

fn check_rule(rule: &RuleIr) -> Result<(), &'static str> {
    if rule.reason.is_some() == (rule.outcome == Outcome::Allow) {
        return Err("reason is set iff the outcome is not allow");
    }
    if rule.ask.is_some() != (rule.outcome == Outcome::Ask) {
        return Err("ask options are set iff the outcome is ask");
    }
    rule.predicates.iter().try_for_each(check_predicate)
}

fn check_predicate(p: &PredicateIr) -> Result<(), &'static str> {
    let wildcard = has_wildcard(&p.path);
    if wildcard != p.each.is_some() {
        return Err("each is set iff the path has [*]");
    }
    let scalar_only = matches!(
        p.op,
        PredicateOp::Equals(_)
            | PredicateOp::NotEquals(_)
            | PredicateOp::In(_)
            | PredicateOp::NotIn(_)
            | PredicateOp::Glob(_)
            | PredicateOp::NotGlob(_)
            | PredicateOp::Regex(_)
            | PredicateOp::NotRegex(_)
    );
    if wildcard && !scalar_only {
        return Err("numeric, present and absent predicates take no [*] path (E0507)");
    }
    let consistent = match &p.op {
        PredicateOp::In(set) | PredicateOp::NotIn(set) => set
            .items
            .iter()
            .all(|s: &Scalar| scalar_kind(s) == set.kind),
        PredicateOp::Between(lo, hi) => number_kind(*lo) == number_kind(*hi),
        _ => true,
    };
    if !consistent {
        return Err("operand kinds are inconsistent");
    }
    Ok(())
}

#[cfg(test)]
#[path = "check_tests.rs"]
mod tests;
