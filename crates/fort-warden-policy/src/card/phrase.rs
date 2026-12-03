//! Every prose string an agent card can contain (design/16 §3.1): the phrase table of step 3,
//! the display paths and values, the ask phrases of step 4, the egress phrases of step 5, the
//! fixed headings and the closing lines. Nothing here names a tool, a server or an argument;
//! those come from the IR (`tru_001_no_tool_specific_literals`).

use std::borrow::Cow;
use std::fmt::Write as _;
use std::time::Duration;

use fort_core::BundleHash;
use fort_core::policy_ir::{
    AccessPreset, AgentKey, Decimal4, HttpMethodOrAny, IrHash, JsonPath, Number, Outcome,
    PathSegment, PredicateOp, Quantifier, ReasonSlug, RestRule, RuleId, Scalar, ScalarSet,
    ServerName, StepUpRequirement,
};

use super::AskCard;
use crate::resolve::refs::DEFAULT_METHODS;
use crate::schema::common::is_deceptive;

/// Displayed values longer than this many characters are cut in text (never in the card).
pub(super) const CUT_CHARS: usize = 200;

/// The condition text of a line with no conditions.
pub(super) const ALWAYS: &str = "always";
/// The label of a tool's `otherwise` line.
pub(super) const OTHERWISE: &str = "otherwise";
/// The second header line.
pub(super) const DEFAULT_LINE: &str = "Default: anything not listed below is DENIED.";
/// The providers heading.
pub(super) const MODEL_PROVIDERS: &str = "Model providers";
/// An empty list.
pub(super) const NONE: &str = "None.";
/// The tools heading of an agent with no tool server.
pub(super) const TOOLS: &str = "Tools";
/// Under [`TOOLS`].
pub(super) const NO_TOOL_SERVERS: &str = "No tool servers.";
/// The network heading.
pub(super) const NETWORK: &str = "Network";
/// No egress entry at all.
pub(super) const NO_EGRESS: &str =
    "No direct network access besides its tool servers and model providers.";
/// The opaque TCP heading (O9).
pub(super) const TCP_HEADING: &str = "Opaque TCP connections (not inspected by Fort)";
/// The last line.
pub(super) const CLOSING: &str = "Anything not listed above is denied.";
/// [`super::EgressCard::access`] of explicit REST rules.
pub(super) const RULES_ACCESS: &str = "rules";

/// `^[A-Za-z0-9._/:@-]{1,64}$`: printed bare, anything else as a JSON string.
fn bare(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._/:@-".contains(&c))
}

/// Text as the card shows it: every control, line-separator and invisible or bidi character
/// escaped where it stands (`\n`, `\r`, `\t`, `\u{202e}`), so policy text can neither start a
/// line of its own nor read differently from what it is. Every rendered line passes here.
pub(super) fn shown(s: &str) -> Cow<'_, str> {
    if !s.chars().any(is_deceptive) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_deceptive(c) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// `s` cut to [`CUT_CHARS`] characters with `…` when `cut`.
pub(super) fn cut_text(s: String, cut: bool) -> String {
    if !cut || s.chars().count() <= CUT_CHARS {
        return s;
    }
    let mut out: String = s.chars().take(CUT_CHARS).collect();
    out.push('…');
    out
}

/// A string value: bare or JSON-quoted.
pub(super) fn display_str(s: &str) -> String {
    if bare(s) {
        s.to_owned()
    } else {
        serde_json::to_string(s).unwrap_or_default()
    }
}

/// A fixed-point decimal with the fewest digits it needs and at least one after the point.
pub(super) fn display_decimal(d: Decimal4) -> String {
    let sign = if d.0 < 0 { "-" } else { "" };
    let abs = d.0.unsigned_abs();
    let frac = format!("{:04}", abs % 10_000);
    let frac = frac.trim_end_matches('0');
    let frac = if frac.is_empty() { "0" } else { frac };
    format!("{sign}{}.{frac}", abs / 10_000)
}

/// A number in its kind: `5` or `5.0`.
pub(super) fn display_number(n: Number) -> String {
    match n {
        Number::Int(i) => i.to_string(),
        Number::Dec(d) => display_decimal(d),
    }
}

/// One scalar value, cut in text.
pub(super) fn display_scalar(v: &Scalar, cut: bool) -> String {
    let s = match v {
        Scalar::Str(s) => display_str(s),
        Scalar::Int(i) => i.to_string(),
        Scalar::Dec(d) => display_decimal(*d),
        Scalar::Bool(b) => b.to_string(),
    };
    cut_text(s, cut)
}

fn display_set(s: &ScalarSet, cut: bool) -> String {
    let items: Vec<String> = s.items.iter().map(|v| display_scalar(v, cut)).collect();
    items.join(", ")
}

/// `$` and the leading `.` dropped; a `[*]` path prefixed with its quantifier.
pub(super) fn display_path(path: &JsonPath, each: Option<Quantifier>) -> String {
    let mut before = String::new();
    let mut after = String::new();
    let mut wildcard = false;
    for seg in &path.segments {
        let out = if wildcard { &mut after } else { &mut before };
        match seg {
            PathSegment::Key(k) => {
                if !out.is_empty() {
                    out.push('.');
                }
                if is_member_name(k) {
                    out.push_str(k);
                } else {
                    out.push_str(&serde_json::to_string(k).unwrap_or_default());
                }
            }
            PathSegment::Index(i) => {
                let _ = write!(out, "[{i}]");
            }
            PathSegment::Wildcard => wildcard = true,
        }
    }
    if !wildcard {
        return before;
    }
    let quantifier = match each {
        Some(Quantifier::All) => "every item",
        _ => "some item",
    };
    let mut s = if before.is_empty() {
        quantifier.to_owned()
    } else {
        format!("{quantifier} of {before}")
    };
    if !after.is_empty() {
        s.push_str(", its ");
        s.push_str(&after);
    }
    s
}

/// design/01's `name`: `(ALPHA / "_") *(ALPHA / DIGIT / "_" / "-")`.
fn is_member_name(k: &str) -> bool {
    let mut b = k.bytes();
    b.next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// The §3.1 phrase table: `<p>` is the display path; values cut when `cut`.
pub(super) fn condition(p: &str, op: &PredicateOp, cut: bool) -> String {
    let s = |v: &str| cut_text(display_str(v), cut);
    match op {
        PredicateOp::Equals(v) => format!("{p} is {}", display_scalar(v, cut)),
        PredicateOp::NotEquals(v) => format!("{p} is not {}", display_scalar(v, cut)),
        PredicateOp::In(set) => format!("{p} is one of: {}", display_set(set, cut)),
        PredicateOp::NotIn(set) => format!("{p} is none of: {}", display_set(set, cut)),
        PredicateOp::Glob(g) => format!("{p} matches the pattern {}", s(g.as_str())),
        PredicateOp::NotGlob(g) => format!("{p} does not match the pattern {}", s(g.as_str())),
        PredicateOp::Regex(r) => format!("{p} matches the regular expression {}", s(r.as_str())),
        PredicateOp::NotRegex(r) => {
            format!(
                "{p} does not match the regular expression {}",
                s(r.as_str())
            )
        }
        PredicateOp::Gt(n) => format!("{p} is greater than {}", display_number(*n)),
        PredicateOp::Gte(n) => format!("{p} is at least {}", display_number(*n)),
        PredicateOp::Lt(n) => format!("{p} is less than {}", display_number(*n)),
        PredicateOp::Lte(n) => format!("{p} is at most {}", display_number(*n)),
        PredicateOp::Between(lo, hi) => format!(
            "{p} is between {} and {} (inclusive)",
            display_number(*lo),
            display_number(*hi)
        ),
        PredicateOp::Present => format!("{p} is given"),
        PredicateOp::Absent => format!("{p} is not given"),
    }
}

/// `when A and B`, or [`ALWAYS`].
pub(super) fn when(conditions: &[String]) -> String {
    if conditions.is_empty() {
        ALWAYS.to_owned()
    } else {
        format!("when {}", conditions.join(" and "))
    }
}

/// An outcome as the text's label column shows it.
pub(super) const fn outcome_label(o: Outcome) -> &'static str {
    match o {
        Outcome::Allow => "ALLOWED",
        Outcome::Ask => "NEEDS APPROVAL",
        Outcome::Deny => "DENIED",
    }
}

/// The text of an `otherwise` line.
pub(super) fn otherwise(o: Outcome) -> String {
    format!("{} (no_matching_rule)", outcome_label(o))
}

/// `(rule <id>)`, or `(reason <r>; rule <id>)`, as the clauses a line may break between.
pub(super) fn rule_ref(reason: Option<&ReasonSlug>, rule: &RuleId) -> Vec<String> {
    match reason {
        Some(r) => vec![format!("(reason {r};"), format!("rule {rule})")],
        None => vec![format!("(rule {rule})")],
    }
}

/// `15m`, `1h30m`, `45s`: hours, minutes and seconds, zero parts left out.
pub(super) fn duration(d: Duration) -> String {
    let secs = d.as_secs();
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    let mut out = String::new();
    if h > 0 {
        let _ = write!(out, "{h}h");
    }
    if m > 0 {
        let _ = write!(out, "{m}m");
    }
    if s > 0 || out.is_empty() {
        let _ = write!(out, "{s}s");
    }
    out
}

/// Step 4's ask phrases but the summary, as clauses (each but the last ends in `;`).
pub(super) fn ask_terms(a: &AskCard) -> Vec<String> {
    let grant = if a.run_grant_allowed {
        "the approver may allow it for the rest of this run;"
    } else {
        "one approval allows one call;"
    };
    let step_up = match a.step_up {
        StepUpRequirement::Oidc => "approval needs a browser sign-in",
        StepUpRequirement::Any => "approval by Slack button or browser sign-in",
    };
    let mut terms = vec![
        format!("approval expires after {};", duration(a.expiry)),
        grant.to_owned(),
        step_up.to_owned(),
    ];
    if a.required_approvals > 1 {
        if let Some(t) = terms.last_mut() {
            t.push(';');
        }
        terms.push(format!(
            "needs approval from {} different people",
            a.required_approvals
        ));
    }
    terms
}

/// The ask's summary, quoted.
pub(super) fn ask_summary(summary: &str, cut: bool) -> String {
    let quoted = serde_json::to_string(summary).unwrap_or_default();
    format!("summary: {}", cut_text(quoted, cut))
}

/// The first header line.
pub(super) fn agent_heading(agent: &AgentKey) -> String {
    format!("Agent {agent}")
}

/// The provenance header line.
pub(super) fn generated(bundle: &BundleHash, ir: &IrHash) -> String {
    let short = |s: String| s.chars().take(8).collect::<String>();
    format!(
        "Generated from the applied policy (bundle {}…, IR {}…). Not hand-written.",
        short(bundle.to_string()),
        short(ir.to_string())
    )
}

/// A server block's heading.
pub(super) fn server_heading(server: &ServerName, description: &str) -> String {
    if description.is_empty() {
        format!("Tools on server \"{server}\"")
    } else {
        format!("Tools on server \"{server}\" — {description}")
    }
}

/// The heading of the lines every tool of a server shares.
pub(super) fn every_tool(server: &ServerName) -> String {
    format!("For every tool on \"{server}\":")
}

/// A tool in a group's name list.
pub(super) fn tool_entry(name: &str, destructive: bool) -> String {
    if destructive {
        format!("{name} (destructive)")
    } else {
        name.to_owned()
    }
}

/// The other-MCP-methods line.
pub(super) fn methods_line(extra: &[String]) -> String {
    if extra.is_empty() {
        format!(
            "Other MCP methods: only the defaults ({})",
            DEFAULT_METHODS.join(", ")
        )
    } else {
        format!("Other MCP methods: the defaults plus {}", extra.join(", "))
    }
}

/// A server block's closing line.
pub(super) fn undeclared(server: &ServerName) -> String {
    format!("Tools not declared by \"{server}\" are denied.")
}

/// [`super::EgressCard::access`] of a preset.
pub(super) const fn preset_name(p: AccessPreset) -> &'static str {
    match p {
        AccessPreset::ReadOnly => "read-only",
        AccessPreset::ReadWrite => "read-write",
        AccessPreset::Full => "full",
    }
}

/// The access line of an egress entry; `None` for explicit rules, which are listed instead.
pub(super) fn access_text(access: &str) -> Option<String> {
    let methods = match access {
        "read-only" => "GET, HEAD, OPTIONS",
        "read-write" => "GET, HEAD, OPTIONS, POST, PUT, PATCH",
        "full" => "any method",
        _ => return None,
    };
    Some(format!("{access} ({methods})"))
}

/// One REST rule: `METHOD /path/glob`.
pub(super) fn rest_rule(r: &RestRule) -> String {
    let method = match r.method {
        HttpMethodOrAny::Get => "GET",
        HttpMethodOrAny::Head => "HEAD",
        HttpMethodOrAny::Options => "OPTIONS",
        HttpMethodOrAny::Post => "POST",
        HttpMethodOrAny::Put => "PUT",
        HttpMethodOrAny::Patch => "PATCH",
        HttpMethodOrAny::Delete => "DELETE",
        HttpMethodOrAny::Any => "*",
    };
    format!("{method} {}", r.path)
}

/// An egress entry's first line.
pub(super) fn egress_entry(name: &str, host: &str, ports: &[u16]) -> String {
    let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
    format!("{name}: {host}:{}", ports.join(","))
}

/// The private ranges of a wildcard host.
pub(super) fn allowed_ips(ips: &[String]) -> String {
    format!("allowed IPs: {}", ips.join(", "))
}

/// The binaries an entry is narrowed to.
pub(super) fn only_from(binaries: &[String]) -> String {
    format!("only from: {}", binaries.join(", "))
}
