//! `projects/<p>/rulesets/<r>.yaml` (design/01 §2.4.5). The `server` reference and
//! `applies_to: all` expansion are resolved by M02c.

use fort_core::policy_ir::{RulesetName, ServerName};

use super::common::Ctx;
use super::reserved::Place;
use super::rule::{Rule, rules, unique_ids};
use super::values::{description, kind, name};
use crate::yaml::{Spanned, Value};

/// A ruleset.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RulesetDoc {
    /// Equal to the file stem.
    pub(crate) name: Spanned<RulesetName>,
    /// At most 1024 characters.
    pub(crate) description: String,
    /// The one tool server its rules govern.
    pub(crate) server: Spanned<ServerName>,
    /// `applies_to: all` (default `listed`).
    pub(crate) applies_to_all: bool,
    /// 1–256 rules with unique ids.
    pub(crate) rules: Vec<Rule>,
}

/// Shapes a ruleset document whose file stem is `stem`.
pub(crate) fn ruleset(cx: &mut Ctx<'_>, v: &Spanned<Value>, stem: &str) -> Option<RulesetDoc> {
    let known = [
        "kind",
        "name",
        "description",
        "server",
        "applies_to",
        "rules",
    ];
    let f = cx.fields(v, "", Place::Mapping, &known)?;
    kind(cx, &f);
    let name = name(cx, &f, stem, RulesetName::new);
    let description = description(cx, &f, 1024);
    let server = f
        .req(cx, "server")
        .and_then(|s| cx.newtype(s, "server", ServerName::new));
    let applies_to_all = f.get("applies_to").map_or(Some(false), |a| {
        cx.one_of(a, "applies_to", &[("listed", false), ("all", true)])
    });
    let rules = rules(cx, &f, "rules", 1);
    if let Some(r) = &rules {
        unique_ids(cx, r);
    }
    Some(RulesetDoc {
        name: name?,
        description: description?,
        server: server?,
        applies_to_all: applies_to_all?,
        rules: rules?,
    })
}
