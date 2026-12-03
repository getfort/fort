//! A rule, inline in an agent's `tool_access[].rules` or in a ruleset (design/01 §2.4.6).

use std::time::Duration;

use fort_core::policy_ir::{AskOptions, Outcome, ReasonSlug, StepUpRequirement, ToolPattern};

use super::common::{Ctx, Failed, Fields, Opt, all, is_deceptive, is_name, optional};
use super::predicate::{Predicate, predicate};
use super::reserved::Place;
use super::values::duration;
use crate::diag::DiagCode;
use crate::yaml::{Span, Spanned, Value};

/// One rule.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Rule {
    /// `^[a-z0-9][a-z0-9-]{0,62}$`, unique in its file.
    pub(crate) id: Spanned<String>,
    /// At most 512 characters.
    pub(crate) description: String,
    /// 1–64 patterns; expanded against the declared tools by M02c (E0405).
    pub(crate) tools: Vec<Spanned<ToolPattern>>,
    /// All must hold; empty matches every call to `tools`.
    pub(crate) when: Vec<Predicate>,
    /// What a match decides.
    pub(crate) outcome: Outcome,
    /// `Some` iff the outcome is ask or deny.
    pub(crate) reason: Option<Spanned<ReasonSlug>>,
    /// `Some` iff the outcome is ask, defaults filled.
    pub(crate) ask: Option<AskOptions>,
    /// The whole rule.
    pub(crate) span: Span,
}

const KNOWN: &[&str] = &[
    "id",
    "description",
    "tools",
    "when",
    "outcome",
    "reason",
    "ask",
];

/// Shapes the rule list under `key` (`min..=256` rules). Ids are unique per file; the caller
/// checks that over every list of the file ([`unique_ids`]).
pub(crate) fn rules(cx: &mut Ctx<'_>, f: &Fields<'_>, key: &str, min: usize) -> Option<Vec<Rule>> {
    let items = match f.get(key) {
        Some(v) => cx.seq(v, key, min, 256),
        None if min > 0 => f.req(cx, key).and(None),
        None => Some(&[][..]),
    };
    all(items, |r| rule(cx, r))
}

/// E0208 for a rule id used twice in one file.
pub(crate) fn unique_ids<'r>(cx: &mut Ctx<'_>, rules: impl IntoIterator<Item = &'r Rule>) {
    let ids = rules.into_iter().map(|r| (r.id.value.as_str(), r.id.span));
    cx.unique("rule id", ids);
}

/// Shapes one rule.
pub(crate) fn rule(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<Rule> {
    let f = cx.fields(v, "rules", Place::Mapping, KNOWN)?;
    let id = f.req(cx, "id").and_then(|i| {
        let s = cx.string(i, "id")?;
        if is_name(s) {
            Some(Spanned {
                value: s.to_owned(),
                span: i.span,
            })
        } else {
            cx.error(
                i.span,
                DiagCode::E0204,
                "invalid `id`: must match ^[a-z0-9][a-z0-9-]{0,62}$",
            );
            None
        }
    });
    let description = match f.get("description") {
        Some(d) => cx.text(d, "description", 512),
        None => Some(String::new()),
    };
    let tools = f.req(cx, "tools").and_then(|t| {
        let items = cx.seq(t, "tools", 1, 64);
        all(items, |p| cx.newtype(p, "tools", ToolPattern::new))
    });
    let outcome = f.req(cx, "outcome").and_then(|o| {
        let options = [
            ("allow", Outcome::Allow),
            ("ask", Outcome::Ask),
            ("deny", Outcome::Deny),
        ];
        cx.one_of(o, "outcome", &options)
    });
    let allow = outcome == Some(Outcome::Allow);
    let when = match f.get("when") {
        Some(w) => {
            let items = cx.seq(w, "when", 0, 32);
            all(items, |p| predicate(cx, p, allow))
        }
        None => Some(Vec::new()),
    };
    let reason = reason(cx, &f, outcome);
    let ask = ask(cx, &f, outcome);
    Some(Rule {
        id: id?,
        description: description?,
        tools: tools?,
        when: when?,
        outcome: outcome?,
        reason: reason.ok()?,
        ask: ask.ok()?,
        span: v.span,
    })
}

/// `reason`: a valid, unreserved slug (E0505, R33), checked whatever the outcome; required for
/// ask and deny (E0202), forbidden for allow (E0204).
fn reason(cx: &mut Ctx<'_>, f: &Fields<'_>, outcome: Option<Outcome>) -> Opt<Spanned<ReasonSlug>> {
    let slug = optional(f.get("reason"), |v| {
        let s = cx.string(v, "reason")?;
        match ReasonSlug::new(s) {
            Ok(slug) if !slug.is_reserved() => Some(Spanned {
                value: slug,
                span: v.span,
            }),
            Ok(_) => {
                let message = "`reason` is reserved for Warden's own codes (a fixed gate reason or a `mcp_`, `a2a_`, `limit_` or `declined_` prefix)";
                cx.error(v.span, DiagCode::E0505, message);
                None
            }
            Err(e) => {
                let message = format!("invalid `reason`: {}", e.why);
                cx.error(v.span, DiagCode::E0505, message);
                None
            }
        }
    });
    match (outcome, slug?) {
        (None, _) => Err(Failed),
        (Some(Outcome::Allow), Some(s)) => {
            cx.error(s.span, DiagCode::E0204, "an allow rule has no `reason`");
            Err(Failed)
        }
        (Some(Outcome::Allow), None) => Ok(None),
        (Some(_), None) => {
            f.req(cx, "reason");
            Err(Failed)
        }
        (Some(_), slug) => Ok(slug),
    }
}

/// `ask`: only on an ask rule (E0506); defaults filled.
fn ask(cx: &mut Ctx<'_>, f: &Fields<'_>, outcome: Option<Outcome>) -> Opt<AskOptions> {
    let Some(v) = f.get("ask") else {
        return match outcome {
            Some(Outcome::Ask) => Ok(Some(DEFAULT_ASK)),
            Some(_) => Ok(None),
            None => Err(Failed),
        };
    };
    // The keys and values are checked whatever the outcome, so every error is reported.
    let known = ["expiry", "allow_run_grant", "summary", "step_up", "quorum"];
    let a = cx.fields(v, "ask", Place::Ask, &known).ok_or(Failed)?;
    let range = (Duration::from_mins(1), Duration::from_hours(24));
    let expiry = optional(a.get("expiry"), |e| {
        duration(cx, e, "expiry", range, DiagCode::E0506)
    });
    let run_grant = optional(a.get("allow_run_grant"), |g| {
        cx.boolean(g, "allow_run_grant")
    });
    let summary = optional(a.get("summary"), |s| summary(cx, s));
    let steps = [
        ("any", StepUpRequirement::Any),
        ("oidc", StepUpRequirement::Oidc),
    ];
    let step_up = optional(a.get("step_up"), |s| cx.one_of(s, "step_up", &steps));
    let quorum = optional(a.get("quorum"), |q| quorum(cx, q));
    match outcome {
        Some(Outcome::Ask) => {}
        Some(_) => {
            let message = "`ask` options are only allowed on an ask rule";
            cx.error(v.span, DiagCode::E0506, message);
            return Err(Failed);
        }
        None => return Err(Failed),
    }
    Ok(Some(AskOptions {
        expiry: expiry?.unwrap_or(DEFAULT_ASK.expiry),
        allow_run_grant: run_grant?.unwrap_or(DEFAULT_ASK.allow_run_grant),
        summary: summary?.filter(|s| !s.is_empty()),
        step_up: step_up?.unwrap_or(DEFAULT_ASK.step_up),
        required_approvals: quorum?.unwrap_or(DEFAULT_ASK.required_approvals),
    }))
}

/// `quorum`: how many different people must approve, 1..=5 (design/03 §3.15).
fn quorum(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<u8> {
    let n = match v.value {
        Value::Int(n) => u8::try_from(n).ok().filter(|n| (1..=5).contains(n)),
        _ => None,
    };
    let Some(n) = n else {
        let message = "`quorum` must be a whole number from 1 to 5";
        cx.error(v.span, DiagCode::E0506, message);
        return None;
    };
    Some(n)
}

/// The defaults of an ask rule's options (APR-005; `step_up: any` is owner decision O3).
const DEFAULT_ASK: AskOptions = AskOptions {
    expiry: Duration::from_mins(15),
    allow_run_grant: false,
    summary: None,
    step_up: StepUpRequirement::Any,
    required_approvals: 1,
};

/// `summary`: at most 280 characters on one line, no control characters.
fn summary(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<String> {
    let s = cx.string(v, "summary")?;
    if s.chars().count() > 280 {
        let message = "`summary` is longer than 280 characters";
        cx.error(v.span, DiagCode::E0506, message);
        return None;
    }
    if s.chars().any(is_deceptive) {
        let message = "`summary` is one line with no control or invisible characters";
        cx.error(v.span, DiagCode::E0204, message);
        return None;
    }
    Some(s.to_owned())
}
