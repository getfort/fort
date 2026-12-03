//! An agent's tool access entry (design/01 §2.4.3). Server and ruleset references are
//! resolved by M02c (E0401, E0403, E0406); the default methods are added when the IR is built.

use fort_core::policy_ir::{McpMethod, RulesetName, ServerName};

use super::common::{Ctx, all};
use super::reserved::Place;
use super::rule::{Rule, rules};
use crate::diag::DiagCode;
use crate::yaml::{Span, Spanned, Value};

/// One `tool_access[]` entry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ToolAccess {
    /// A tool server of the same project.
    pub(crate) server: Spanned<ServerName>,
    /// Extra MCP methods beyond the defaults (ENF-006), from [`EXTRA_METHODS`].
    pub(crate) methods: Vec<Spanned<McpMethod>>,
    /// 0–16 rulesets of the project bound to `server`.
    pub(crate) rulesets: Vec<Spanned<RulesetName>>,
    /// 0–256 inline rules.
    pub(crate) rules: Vec<Rule>,
    /// The whole entry.
    pub(crate) span: Span,
}

/// The MCP methods `methods` may add (design/01 §2.4.3, R16); anything else is E0204.
pub(crate) const EXTRA_METHODS: &[&str] = &[
    "notifications/progress",
    "notifications/roots/list_changed",
    "resources/list",
    "resources/templates/list",
    "resources/read",
    "resources/subscribe",
    "resources/unsubscribe",
    "prompts/list",
    "prompts/get",
    "completion/complete",
    "logging/setLevel",
];

/// Shapes one `tool_access[]` entry.
pub(crate) fn tool_access(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<ToolAccess> {
    let known = ["server", "methods", "rulesets", "rules"];
    let f = cx.fields(v, "tool_access", Place::Mapping, &known)?;
    let server = f
        .req(cx, "server")
        .and_then(|s| cx.newtype(s, "server", ServerName::new));
    let methods = match f.get("methods") {
        Some(m) => {
            let items = cx.seq(m, "methods", 0, EXTRA_METHODS.len());
            all(items, |m| method(cx, m))
        }
        None => Some(Vec::new()),
    };
    let rulesets = match f.get("rulesets") {
        Some(r) => {
            let items = cx.seq(r, "rulesets", 0, 16);
            all(items, |r| cx.newtype(r, "rulesets", RulesetName::new))
        }
        None => Some(Vec::new()),
    };
    let rules = rules(cx, &f, "rules", 0);
    let (methods, rulesets) = (methods?, rulesets?);
    cx.unique("method", methods.iter().map(|m| (m.value.as_str(), m.span)));
    cx.unique(
        "ruleset",
        rulesets.iter().map(|r| (r.value.as_str(), r.span)),
    );
    Some(ToolAccess {
        server: server?,
        methods,
        rulesets,
        rules: rules?,
        span: v.span,
    })
}

fn method(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<Spanned<McpMethod>> {
    let m = cx.newtype(v, "methods", McpMethod::new)?;
    if EXTRA_METHODS.contains(&m.value.as_str()) {
        return Some(m);
    }
    let message = "`methods` may only add notifications/progress, notifications/roots/list_changed, resources/*, prompts/*, completion/complete or logging/setLevel";
    cx.error(v.span, DiagCode::E0204, message);
    None
}
