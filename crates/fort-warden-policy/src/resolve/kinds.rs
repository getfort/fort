//! Value kinds per (project, tool, path), E0504 (design/01 §3.1 step 5). A path is keyed by its
//! parsed segments, not its text, so `$.count` and `$['count']` are one argument (§2.4.7).

use std::collections::BTreeMap;

use fort_core::policy_ir::{
    PathSegment, ProjectIr, RuleId, ServerName, SourceRef, ToolName, ValueKind,
};

use crate::diag::{DiagCode, Diagnostic, RelatedSpan};
use crate::eval::convert::required_kind;

/// A canonical form of a parsed path: each key JSON-quoted, then `[n]` or `[*]`.
pub(crate) fn path_key(segments: &[PathSegment]) -> String {
    segments
        .iter()
        .map(|s| match s {
            PathSegment::Key(k) => {
                let quoted = serde_json::to_string(k).unwrap_or_else(|_| format!("{k:?}"));
                format!("[{quoted}]")
            }
            PathSegment::Index(n) => format!("[{n}]"),
            PathSegment::Wildcard => "[*]".to_owned(),
        })
        .collect()
}

/// The first predicate seen for one key.
struct First<'a> {
    kind: ValueKind,
    rule: &'a RuleId,
    source: &'a SourceRef,
}

const fn kind_name(k: ValueKind) -> &'static str {
    match k {
        ValueKind::Str => "string",
        ValueKind::Int => "integer",
        ValueKind::Dec => "decimal",
        ValueKind::Bool => "boolean",
    }
}

/// E0504 for every predicate whose kind differs from the first one on the same tool and path,
/// across every rule of every agent (rulesets included). `present`/`absent` need no kind.
pub(crate) fn check(project: &ProjectIr) -> Vec<Diagnostic> {
    let mut seen: BTreeMap<(&ServerName, &ToolName, String), First<'_>> = BTreeMap::new();
    let mut out = Vec::new();
    let accesses = project.agents.values().flat_map(|a| a.tool_access.values());
    for access in accesses {
        for rule in &access.rules {
            for p in &rule.predicates {
                let Some(kind) = required_kind(&p.op) else {
                    continue;
                };
                for tool in &rule.tools {
                    let key = (&access.server, tool, path_key(&p.path.segments));
                    let first = seen.entry(key).or_insert(First {
                        kind,
                        rule: &rule.id,
                        source: &p.source,
                    });
                    if first.kind != kind {
                        out.push(conflict(
                            first,
                            (&rule.id, &p.source),
                            kind,
                            tool,
                            &p.path.text,
                        ));
                    }
                }
            }
        }
    }
    out
}

fn conflict(
    first: &First<'_>,
    (rule, at): (&RuleId, &SourceRef),
    kind: ValueKind,
    tool: &ToolName,
    path: &str,
) -> Diagnostic {
    let message = format!(
        "`{path}` of tool `{tool}` is a {} in rule `{rule}` but a {} in rule `{}`",
        kind_name(kind),
        kind_name(first.kind),
        first.rule
    );
    let pos = (at.line, at.column);
    let mut d = Diagnostic::at(DiagCode::E0504, &at.file, pos, pos, message);
    d.related.push(RelatedSpan {
        file: first.source.file.clone(),
        line: first.source.line,
        column: first.source.column,
        message: format!("first used as a {} here", kind_name(first.kind)),
    });
    d
}

#[cfg(test)]
#[path = "kinds_tests.rs"]
mod tests;
