//! The architecture §B dependency table (ARC-017), the exclusive external crates (ARC-001,
//! ARC-002, ARC-009) and the inspector's dependency closure (ARC-003).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::features::{self, enabled_features};
use crate::report::Finding;
use crate::rules::{
    ANY_KIND_CRATES, CRATE_TABLE, EXCLUSIVE_DEPS, FEATURE_EDGES, FEATURE_SETS, FeatureEdgeRule,
    INSPECT_ALLOWED_FEATURES, INSPECT_CRATE, INSPECT_FORBIDDEN_CLOSURE, TESTKIT, TOOLING,
};
use crate::workspace::{Dep, DepKind, Package, Workspace};

/// `check_deps_graph_matches_table`: every normal and build edge between members is in the
/// table, `fort-testkit` is only a dev-dependency, and nothing depends on tooling.
pub fn table(ws: &Workspace) -> Vec<Finding> {
    let mut out = Vec::new();
    for package in &ws.members {
        let tooling = TOOLING.contains(&package.name.as_str());
        let row = CRATE_TABLE.iter().find(|r| r.name == package.name);
        if row.is_none() && !tooling {
            out.push(Finding::new(
                "ARC-017",
                format!(
                    "crate {} is not in the architecture §B table (xtask/src/rules.rs)",
                    package.name
                ),
            ));
        }
        for dep in package.deps.iter().filter(|d| ws.member(&d.name).is_some()) {
            if TOOLING.contains(&dep.name.as_str()) && !tooling {
                out.push(edge_finding(
                    package,
                    dep,
                    "repository tooling is not a product dependency",
                ));
            } else if let Some(row) = row {
                let every_kind = ANY_KIND_CRATES.contains(&package.name.as_str());
                if dep.kind == DepKind::Dev && !every_kind {
                    continue;
                }
                if dep.name == TESTKIT && !every_kind {
                    out.push(edge_finding(
                        package,
                        dep,
                        "architecture §B: dev-dependency only",
                    ));
                } else if !row.may_depend_on.contains(&dep.name.as_str()) {
                    out.push(edge_finding(package, dep, table_reason(&package.name)));
                }
            }
        }
    }
    out
}

fn table_reason(name: &str) -> &'static str {
    if name == "fort-core" {
        "architecture §B: core depends on no workspace crate, R69"
    } else {
        "architecture §B"
    }
}

fn edge_finding(package: &Package, dep: &Dep, why: &str) -> Finding {
    Finding::new(
        "ARC-017",
        format!("{} may not depend on {} ({why})", package.name, dep.name),
    )
}

/// Feature-restricted edges, checked as declared and as built from the dependent crate with
/// its default features and with all of them. `default` itself is never reported: only the
/// features it turns on are.
pub fn feature_edges(ws: &Workspace) -> Vec<Finding> {
    let mut out = Vec::new();
    for rule in FEATURE_EDGES {
        let (Some(from), Some(to)) = (ws.member(rule.from), ws.member(rule.to)) else {
            continue;
        };
        let allowed = allowed_features(to, rule);
        for dep in from
            .deps
            .iter()
            .filter(|d| d.name == rule.to && d.kind != DepKind::Dev)
        {
            let mut asked: BTreeSet<String> = dep.features.iter().cloned().collect();
            if dep.default_features && to.features.contains_key("default") {
                asked.insert("default".to_owned());
            }
            for feature in enabled_features(to, &asked).difference(&allowed) {
                if feature != "default" {
                    out.push(feature_finding(rule, "enables", feature));
                }
            }
        }
        let all: Vec<&str> = from.features.keys().map(String::as_str).collect();
        for build in [
            features::resolve(ws, rule.from, &[], true),
            features::resolve(ws, rule.from, &all, true),
        ] {
            for feature in build.features.get(rule.to).into_iter().flatten() {
                if !allowed.contains(feature) && feature != "default" {
                    out.push(feature_finding(rule, "is built with", feature));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

fn allowed_features(to: &Package, rule: &FeatureEdgeRule) -> BTreeSet<String> {
    let wanted = rule.allowed.iter().map(|f| (*f).to_owned()).collect();
    enabled_features(to, &wanted)
}

fn feature_finding(rule: &FeatureEdgeRule, verb: &str, feature: &str) -> Finding {
    Finding::new(
        "ARC-017",
        format!(
            "{} may depend on {} only with features {} (architecture §B); it {verb} `{feature}`",
            rule.from,
            rule.to,
            rule.allowed.join(", ")
        ),
    )
}

/// Crates whose workspace edges, built with some features only, are restricted further
/// (`fort-ledger` with `verify-only` has no `fort-store` edge).
pub fn feature_sets(ws: &Workspace) -> Vec<Finding> {
    let mut out = Vec::new();
    for rule in FEATURE_SETS {
        let build = features::resolve(ws, rule.krate, rule.features, false);
        for (from, to) in build.edges.iter().filter(|(from, _)| from == rule.krate) {
            if !rule.may_depend_on.contains(&to.as_str()) {
                out.push(Finding::new(
                    "ARC-017",
                    format!(
                        "{from} with feature {} may not depend on {to} (architecture §B)",
                        rule.features.join(", ")
                    ),
                ));
            }
        }
    }
    out
}

/// Exclusive external crates (`check_deps_openshell_only_in_adapter`,
/// `check_deps_cedar_only_in_warden_cedar`, `check_deps_sqlx_only_in_store`, …), over each
/// member's whole external closure: a crate re-exporting `sqlx` counts as `sqlx`.
pub fn exclusive(ws: &Workspace) -> Vec<Finding> {
    let members: BTreeSet<&str> = ws.members.iter().map(|p| p.id.as_str()).collect();
    let mut out = Vec::new();
    for package in ws
        .members
        .iter()
        .filter(|p| !TOOLING.contains(&p.name.as_str()))
    {
        for rule in EXCLUSIVE_DEPS
            .iter()
            .filter(|r| !r.owners.contains(&package.name.as_str()))
        {
            let hit = |name: &str| rule.names.iter().any(|m| m.matches(name));
            let Some((found, via)) = closure_hit(ws, &package.id, &members, hit) else {
                continue;
            };
            let found = if found == via {
                found.to_owned()
            } else {
                format!("{found} through {via}")
            };
            out.push(Finding::new(
                rule.contract,
                format!(
                    "crate {} depends on {} ({found}; only {} may)",
                    package.name,
                    rule.what,
                    rule.owners.join(", ")
                ),
            ));
        }
    }
    out
}

/// The nearest package matching `hit` in the external closure of member `id`: its direct
/// dependencies of any kind, then their normal and build dependencies, never entering a
/// workspace member (each member is checked as itself). Returns (that package, the direct
/// dependency it is reached through).
fn closure_hit<'a>(
    ws: &'a Workspace,
    id: &str,
    members: &BTreeSet<&str>,
    hit: impl Fn(&str) -> bool,
) -> Option<(&'a str, &'a str)> {
    let external = |dep: &&(String, bool)| !members.contains(dep.0.as_str());
    let name = |dep: &str| ws.graph.get(dep).map_or("?", |n| n.name.as_str());
    let mut queue: VecDeque<(&str, &str)> = ws
        .graph
        .get(id)?
        .deps
        .iter()
        .filter(external)
        .map(|(dep, _)| (dep.as_str(), name(dep)))
        .collect();
    let mut seen = BTreeSet::new();
    while let Some((dep, via)) = queue.pop_front() {
        if !seen.insert(dep) {
            continue;
        }
        let Some(node) = ws.graph.get(dep) else {
            continue;
        };
        if hit(&node.name) {
            return Some((&node.name, via));
        }
        queue.extend(
            node.deps
                .iter()
                .filter(|d| d.1)
                .filter(external)
                .map(|(d, _)| (d.as_str(), via)),
        );
    }
    None
}

/// `check_deps_inspect_no_io`: no async runtime or driver in the inspector's normal
/// dependency closure as built on its own (`closure`: package → features enabled).
pub fn inspect_closure(closure: &BTreeMap<String, BTreeSet<String>>) -> Vec<Finding> {
    let mut out = Vec::new();
    for (name, features) in closure
        .iter()
        .filter(|(n, _)| INSPECT_FORBIDDEN_CLOSURE.contains(&n.as_str()))
    {
        let allowed = INSPECT_ALLOWED_FEATURES
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, f)| *f);
        let extra: Vec<&str> = features
            .iter()
            .map(String::as_str)
            .filter(|f| !allowed.is_some_and(|a| a.contains(f)))
            .collect();
        let message = match (allowed, extra.is_empty()) {
            (Some(_), true) => continue,
            (Some(a), false) => format!(
                "crate {INSPECT_CRATE} is built with {name} features {} (only {} allowed; no I/O, no async runtime)",
                extra.join(", "),
                a.join(", ")
            ),
            (None, _) => {
                format!("crate {INSPECT_CRATE} depends on {name} (no I/O, no async runtime)")
            }
        };
        out.push(Finding::new("ARC-003", message));
    }
    out
}
