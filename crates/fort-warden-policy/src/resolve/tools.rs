//! Tool patterns to tool sets, and the tool-access lints W0406 and W0602 (design/01 §3.1 step 4).
//! A pattern only ever expands to declared tools, so an undeclared tool can never enter a rule
//! (POL-023).

use std::collections::{BTreeMap, BTreeSet};

use fort_core::policy_ir::{
    Outcome, RepoPath, ToolAccessIr, ToolDeclIr, ToolName, ToolPattern, ToolServerIr,
};

use crate::diag::{DiagCode, Diagnostic, Severity};
use crate::yaml::{Span, Spanned};

/// Whether `pattern` matches the whole of `name`: `*` any sequence (`.` included), `?` one
/// character.
pub(crate) fn matches(pattern: &str, name: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    // reach[j]: the pattern so far matches name[..j].
    let mut reach: Vec<bool> = std::iter::once(true)
        .chain(name.iter().map(|_| false))
        .collect();
    for p in pattern.chars() {
        reach = if p == '*' {
            let mut any = false;
            reach
                .iter()
                .map(|&r| {
                    any |= r;
                    any
                })
                .collect()
        } else {
            let step = |(&r, &c): (&bool, &char)| r && (p == '?' || p == c);
            std::iter::once(false)
                .chain(reach.iter().zip(&name).map(step))
                .collect()
        };
    }
    reach.last().copied().unwrap_or(false)
}

/// The declared tools `patterns` name. A pattern that names none is E0405 at its span.
pub(crate) fn expand(
    file: &RepoPath,
    patterns: &[Spanned<ToolPattern>],
    declared: &BTreeMap<ToolName, ToolDeclIr>,
) -> Result<BTreeSet<ToolName>, Vec<Diagnostic>> {
    let mut tools = BTreeSet::new();
    let mut diags = Vec::new();
    for p in patterns {
        let hits: Vec<&ToolName> = declared
            .keys()
            .filter(|t| matches(p.value.as_str(), t.as_str()))
            .collect();
        if hits.is_empty() {
            let message = format!(
                "tool pattern `{}` matches no tool declared by the server",
                p.value
            );
            diags.push(p.span.error(DiagCode::E0405, file, message));
        }
        tools.extend(hits.into_iter().cloned());
    }
    if diags.is_empty() {
        Ok(tools)
    } else {
        Err(diags)
    }
}

fn warning(code: DiagCode, (file, span): (&RepoPath, Span), message: String) -> Diagnostic {
    let mut d = span.error(code, file, message);
    d.severity = Severity::Warning;
    d
}

/// W0406 for an entry whose effective rules have no allow or ask rule (the agent can only list
/// tools), and W0602 for each predicate-free allow rule covering a `destructive` tool.
pub(crate) fn lint(
    at: (&RepoPath, Span),
    access: &ToolAccessIr,
    server: &ToolServerIr,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if access.rules.iter().all(|r| r.outcome == Outcome::Deny) {
        let message = format!(
            "tool access to `{}` has no allow or ask rule: the agent can only list its tools",
            access.server
        );
        out.push(warning(DiagCode::W0406, at, message));
    }
    for rule in &access.rules {
        if rule.outcome != Outcome::Allow || !rule.predicates.is_empty() {
            continue;
        }
        let destructive = rule
            .tools
            .iter()
            .find(|t| server.tools.get(*t).is_some_and(|d| d.destructive));
        if let Some(tool) = destructive {
            let pos = (rule.source.line, rule.source.column);
            let message = format!(
                "rule `{}` allows destructive tool `{tool}` with no condition",
                rule.id
            );
            let mut d = Diagnostic::at(DiagCode::W0602, &rule.source.file, pos, pos, message);
            d.severity = Severity::Warning;
            out.push(d);
        }
    }
    out
}

#[cfg(test)]
#[path = "tools_tests.rs"]
mod tests;
