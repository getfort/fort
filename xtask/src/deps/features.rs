//! Cargo feature resolution over the workspace members, so ARC-017 can check a crate's
//! workspace edges "with each crate's features as built". External crates are ignored;
//! features unify per package across the build, as cargo's resolver does for one target.

use std::collections::{BTreeMap, BTreeSet};

use crate::workspace::{DepKind, Package, Workspace};

/// The workspace part of one build: enabled features per member and the edges used.
#[derive(Debug, Default, Clone)]
pub struct Build {
    /// Enabled features of every member in the build (expanded).
    pub features: BTreeMap<String, BTreeSet<String>>,
    /// `(from, to)` normal or build edges between members.
    pub edges: BTreeSet<(String, String)>,
}

/// What a set of requested features turns on inside one package.
#[derive(Debug, Default)]
struct Activation {
    features: BTreeSet<String>,
    optional_deps: BTreeSet<String>,
    dep_features: Vec<(String, String)>,
}

/// Resolves the build of `root` with `features`, plus `default` if `default_features`.
pub fn resolve(ws: &Workspace, root: &str, features: &[&str], default_features: bool) -> Build {
    let mut wanted: BTreeSet<String> = features.iter().map(|f| (*f).to_owned()).collect();
    if default_features {
        wanted.insert("default".to_owned());
    }
    let mut requested = BTreeMap::from([(root.to_owned(), wanted)]);
    loop {
        let (build, next) = step(ws, &requested);
        if next == requested {
            return build;
        }
        requested = next;
    }
}

fn step(
    ws: &Workspace,
    requested: &BTreeMap<String, BTreeSet<String>>,
) -> (Build, BTreeMap<String, BTreeSet<String>>) {
    let mut build = Build::default();
    let mut next = requested.clone();
    for (name, wanted) in requested {
        let Some(package) = ws.member(name) else {
            continue;
        };
        let act = activate(package, wanted);
        for dep in package.deps.iter().filter(|d| d.kind != DepKind::Dev) {
            if ws.member(&dep.name).is_none()
                || (dep.optional && !act.optional_deps.contains(&dep.key))
            {
                continue;
            }
            build.edges.insert((name.clone(), dep.name.clone()));
            let entry = next.entry(dep.name.clone()).or_default();
            entry.extend(dep.features.iter().cloned());
            if dep.default_features {
                entry.insert("default".to_owned());
            }
            let extra = act.dep_features.iter().filter(|(key, _)| *key == dep.key);
            entry.extend(extra.map(|(_, f)| f.clone()));
        }
        build.features.insert(name.clone(), act.features);
    }
    (build, next)
}

/// The features (and their consequences) `wanted` enables in `package`.
pub fn enabled_features(package: &Package, wanted: &BTreeSet<String>) -> BTreeSet<String> {
    activate(package, wanted).features
}

fn activate(package: &Package, wanted: &BTreeSet<String>) -> Activation {
    let mut act = Activation::default();
    let mut weak = Vec::new();
    let mut stack: Vec<String> = wanted.iter().cloned().collect();
    while let Some(feature) = stack.pop() {
        if !package.features.contains_key(&feature) {
            if package.deps.iter().any(|d| d.optional && d.key == feature) {
                act.optional_deps.insert(feature);
            }
            continue;
        }
        if !act.features.insert(feature.clone()) {
            continue;
        }
        for item in package.features.get(&feature).into_iter().flatten() {
            apply_item(item, &mut act, &mut weak, &mut stack);
        }
    }
    for (key, feature) in weak {
        let present = act.optional_deps.contains(&key)
            || package.deps.iter().any(|d| !d.optional && d.key == key);
        if present {
            act.dep_features.push((key, feature));
        }
    }
    act
}

fn apply_item(
    item: &str,
    act: &mut Activation,
    weak: &mut Vec<(String, String)>,
    stack: &mut Vec<String>,
) {
    if let Some(dep) = item.strip_prefix("dep:") {
        act.optional_deps.insert(dep.to_owned());
    } else if let Some((dep, feature)) = item.split_once('/') {
        if let Some(dep) = dep.strip_suffix('?') {
            weak.push((dep.to_owned(), feature.to_owned()));
        } else {
            act.optional_deps.insert(dep.to_owned());
            act.dep_features.push((dep.to_owned(), feature.to_owned()));
        }
    } else {
        stack.push(item.to_owned());
    }
}
