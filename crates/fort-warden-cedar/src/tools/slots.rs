//! Argument slots (design/01 §2.10 "Arguments → context"): every path a typed, `present` or
//! `absent` predicate references becomes one attribute of the tool's Cedar context.
//!
//! Slot names are assigned once per project, so a policy covering several tools reads the same
//! attribute name in each; a slot's value kind is per (tool, path), as E0504 requires.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use fort_core::policy_ir::{JsonPath, PathSegment, ProjectIr, ValueKind};
use fort_warden_policy::PolicyError;
use fort_warden_policy::eval::convert::required_kind;
use fort_warden_policy::eval::resolve::has_wildcard;
use sha2::{Digest, Sha256};

use super::facts::is_fact;

/// Names longer than this are truncated (design/01 §2.10).
const MAX_NAME: usize = 128;
/// The kept prefix of a truncated name, before `_` and 8 hex digits.
const TRUNCATED_PREFIX: usize = 119;

/// One context attribute of one tool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Slot {
    /// The attribute name, `a_<sanitised>`.
    pub(crate) name: String,
    /// The path it resolves.
    pub(crate) path: JsonPath,
    /// The value kind; `None` when only `present`/`absent` read it (no `args` attribute).
    pub(crate) kind: Option<ValueKind>,
    /// A `[*]` path: the attribute is a set.
    pub(crate) set: bool,
}

/// One project's slots: the project-wide names and each declared tool's slots.
#[derive(Debug, Default)]
pub(crate) struct ProjectSlots {
    /// Path text → slot name.
    pub(crate) names: BTreeMap<String, String>,
    /// Server → tool → its slots, sorted by name.
    pub(crate) tools: BTreeMap<String, BTreeMap<String, Arc<[Slot]>>>,
}

impl ProjectSlots {
    /// The slots of one declared tool (empty if no rule references a path on it).
    pub(crate) fn of(&self, server: &str, tool: &str) -> Arc<[Slot]> {
        self.tools
            .get(server)
            .and_then(|t| t.get(tool))
            .cloned()
            .unwrap_or_else(|| Arc::from(Vec::new()))
    }
}

/// (server, tool, path text).
type UsageKey = (String, String, String);

/// What the rules say about one (server, tool, path).
#[derive(Default)]
struct Usage {
    path: Option<JsonPath>,
    kind: Option<ValueKind>,
    slot: bool,
}

/// Collects the slots of `project`. Two value kinds for one (tool, path), or one path text with
/// two parsings, is a compiler bug and refuses the bundle.
pub(crate) fn project_slots(project: &ProjectIr) -> Result<ProjectSlots, PolicyError> {
    let usage = collect_usage(project)?;
    let texts: BTreeSet<&str> = usage
        .iter()
        .filter(|(_, u)| u.slot)
        .map(|((_, _, text), _)| text.as_str())
        .collect();
    let names = assign_names(&texts, &usage);
    let mut tools: BTreeMap<String, BTreeMap<String, Vec<Slot>>> = BTreeMap::new();
    for ((server, tool, text), u) in usage {
        let (Some(path), true) = (u.path, u.slot) else {
            continue;
        };
        let name = names
            .get(&text)
            .cloned()
            .ok_or_else(|| invalid(text.clone()))?;
        let set = has_wildcard(&path);
        let slot = Slot {
            name,
            path,
            kind: u.kind,
            set,
        };
        tools
            .entry(server)
            .or_default()
            .entry(tool)
            .or_default()
            .push(slot);
    }
    let tools = tools
        .into_iter()
        .map(|(server, by_tool)| {
            let by_tool = by_tool
                .into_iter()
                .map(|(tool, mut slots)| {
                    slots.sort_by(|a, b| a.name.cmp(&b.name));
                    (tool, Arc::from(slots))
                })
                .collect();
            (server, by_tool)
        })
        .collect();
    Ok(ProjectSlots { names, tools })
}

/// Every (server, declared tool, path text) a rule of `project` reads, with its kind.
fn collect_usage(project: &ProjectIr) -> Result<BTreeMap<UsageKey, Usage>, PolicyError> {
    let mut usage: BTreeMap<UsageKey, Usage> = BTreeMap::new();
    for agent in project.agents.values() {
        for (server, access) in &agent.tool_access {
            let Some(decl) = project.tool_servers.get(server) else {
                continue;
            };
            for rule in &access.rules {
                for tool in rule.tools.iter().filter(|t| decl.tools.contains_key(*t)) {
                    for p in &rule.predicates {
                        let key = (server.to_string(), tool.to_string(), p.path.text.clone());
                        let u = usage.entry(key).or_default();
                        record(u, &p.path, required_kind(&p.op), !is_fact(&p.op))
                            .map_err(|m| invalid(format!("{}: {m} ({})", rule.id, p.path.text)))?;
                    }
                }
            }
        }
    }
    Ok(usage)
}

fn record(
    u: &mut Usage,
    path: &JsonPath,
    kind: Option<ValueKind>,
    slot: bool,
) -> Result<(), &'static str> {
    match &u.path {
        Some(seen) if seen != path => return Err("one path text, two parsings"),
        Some(_) => {}
        None => u.path = Some(path.clone()),
    }
    match (u.kind, kind) {
        (Some(a), Some(b)) if a != b => {
            return Err("two value kinds for one tool and path (E0504)");
        }
        (None, Some(b)) => u.kind = Some(b),
        _ => {}
    }
    u.slot |= slot;
    Ok(())
}

/// Assigns `a_<sanitised>` names in path-text order; a taken name gets `_2`, `_3`, … (the first
/// free one).
fn assign_names(
    texts: &BTreeSet<&str>,
    usage: &BTreeMap<UsageKey, Usage>,
) -> BTreeMap<String, String> {
    let path_of = |text: &str| {
        usage
            .iter()
            .find(|((_, _, t), u)| t == text && u.path.is_some())
            .and_then(|(_, u)| u.path.as_ref())
    };
    let mut taken = BTreeSet::new();
    let mut names = BTreeMap::new();
    for text in texts {
        let Some(path) = path_of(text) else {
            continue;
        };
        let base = slot_base(path);
        let mut name = base.clone();
        let mut n = 2_u32;
        while taken.contains(&name) {
            name = format!("{base}_{n}");
            n += 1;
        }
        taken.insert(name.clone());
        names.insert((*text).to_string(), name);
    }
    names
}

/// `a_` + key segments joined by `__` (non-alphanumerics → `_`), `[*]` → `_all` and `[n]` →
/// `_<n>` appended to the segment before; over 128 chars → 119 + `_` + 8 hex of sha256(text).
pub(crate) fn slot_base(path: &JsonPath) -> String {
    let mut out = String::from("a");
    let mut first = true;
    for seg in &path.segments {
        match seg {
            PathSegment::Key(k) => {
                out.push_str(if first { "_" } else { "__" });
                out.extend(
                    k.chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }),
                );
            }
            PathSegment::Index(i) => {
                let _ = write!(out, "_{i}");
            }
            PathSegment::Wildcard => out.push_str("_all"),
        }
        first = false;
    }
    if out.len() <= MAX_NAME {
        return out;
    }
    let digest = Sha256::digest(path.text.as_bytes());
    let hex = digest.iter().take(4).fold(String::new(), |mut h, b| {
        let _ = write!(h, "{b:02x}");
        h
    });
    // `out` is ASCII, so this cut is on a character boundary.
    let prefix: String = out.chars().take(TRUNCATED_PREFIX).collect();
    format!("{prefix}_{hex}")
}

fn invalid(message: String) -> PolicyError {
    PolicyError::Validation(message)
}

#[cfg(test)]
#[path = "slots_tests.rs"]
mod tests;
