//! The workspace as `cargo metadata` reports it (members with their declared dependencies
//! and features, and the resolved graph of every package with all features on), and one
//! package's build as `cargo tree` reports it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::cmd;
use crate::report::{Result, XtaskError};

/// The kind of a declared dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepKind {
    /// `[dependencies]`.
    Normal,
    /// `[dev-dependencies]`.
    Dev,
    /// `[build-dependencies]`.
    Build,
}

/// A declared dependency of a member.
#[derive(Debug, Clone)]
pub struct Dep {
    /// Package name.
    pub name: String,
    /// Name in the manifest (the rename, if any), as features refer to it.
    pub key: String,
    /// Dependency kind.
    pub kind: DepKind,
    /// Whether it is optional (activated by a feature).
    pub optional: bool,
    /// Whether the dependency's default features are requested.
    pub default_features: bool,
    /// Features requested on the dependency.
    pub features: Vec<String>,
}

/// A workspace member.
#[derive(Debug, Clone)]
pub struct Package {
    /// Package id (the key of [`Workspace::graph`]).
    pub id: String,
    /// Package name.
    pub name: String,
    /// Path of its `Cargo.toml`.
    pub manifest_path: PathBuf,
    /// Declared dependencies.
    pub deps: Vec<Dep>,
    /// The `[features]` table.
    pub features: BTreeMap<String, Vec<String>>,
}

/// One package of the resolved graph.
#[derive(Debug, Clone)]
pub struct Node {
    /// Package name.
    pub name: String,
    /// Its dependencies: (package id, whether any edge to it is a normal or build edge).
    pub deps: Vec<(String, bool)>,
}

/// The workspace members and the resolved dependency graph.
#[derive(Debug, Clone)]
pub struct Workspace {
    /// Members, sorted by name.
    pub members: Vec<Package>,
    /// Every package in the resolve (all features, all targets), by package id.
    pub graph: BTreeMap<String, Node>,
}

#[derive(Deserialize)]
struct RawMetadata {
    packages: Vec<RawPackage>,
    workspace_members: Vec<String>,
    resolve: RawResolve,
}

#[derive(Deserialize)]
struct RawResolve {
    nodes: Vec<RawNode>,
}

#[derive(Deserialize)]
struct RawNode {
    id: String,
    deps: Vec<RawNodeDep>,
}

#[derive(Deserialize)]
struct RawNodeDep {
    pkg: String,
    dep_kinds: Vec<RawDepKind>,
}

#[derive(Deserialize)]
struct RawDepKind {
    kind: Option<String>,
}

#[derive(Deserialize)]
struct RawPackage {
    id: String,
    name: String,
    manifest_path: PathBuf,
    dependencies: Vec<RawDep>,
    features: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
struct RawDep {
    name: String,
    rename: Option<String>,
    kind: Option<String>,
    optional: bool,
    uses_default_features: bool,
    features: Vec<String>,
}

impl Workspace {
    /// Runs `cargo metadata --all-features` on `root/Cargo.toml` (every optional dependency
    /// in the graph, every target); `locked` adds `--locked`.
    pub fn load(root: &Path, locked: bool) -> Result<Self> {
        let mut command = cmd::cargo();
        command.args([
            "metadata",
            "--format-version",
            "1",
            "--all-features",
            "--manifest-path",
        ]);
        command.arg(root.join("Cargo.toml"));
        if locked {
            command.arg("--locked");
        }
        Self::parse(&cmd::stdout(&mut command)?)
    }

    /// Parses `cargo metadata --format-version 1` output (with its `resolve`: output of
    /// `--no-deps` is an error, never an empty graph).
    pub fn parse(json: &str) -> Result<Self> {
        let raw: RawMetadata =
            serde_json::from_str(json).map_err(|e| XtaskError::Metadata(e.to_string()))?;
        let names: BTreeMap<&str, &str> = raw
            .packages
            .iter()
            .map(|p| (p.id.as_str(), p.name.as_str()))
            .collect();
        let mut graph = BTreeMap::new();
        for node in &raw.resolve.nodes {
            let name = names
                .get(node.id.as_str())
                .ok_or_else(|| XtaskError::Metadata(format!("no package for {}", node.id)))?;
            let deps = node
                .deps
                .iter()
                .map(|d| {
                    let runtime = d.dep_kinds.is_empty()
                        || d.dep_kinds.iter().any(|k| k.kind.as_deref() != Some("dev"));
                    (d.pkg.clone(), runtime)
                })
                .collect();
            graph.insert(
                node.id.clone(),
                Node {
                    name: (*name).to_owned(),
                    deps,
                },
            );
        }
        let dangling = raw
            .workspace_members
            .iter()
            .chain(graph.values().flat_map(|n| n.deps.iter().map(|(id, _)| id)));
        if let Some(id) = dangling.into_iter().find(|id| !graph.contains_key(*id)) {
            return Err(XtaskError::Metadata(format!(
                "{id} is missing from the resolve"
            )));
        }
        let mut members: Vec<Package> = raw
            .packages
            .into_iter()
            .filter(|p| raw.workspace_members.contains(&p.id))
            .map(package)
            .collect();
        members.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Self { members, graph })
    }

    /// The member called `name`.
    pub fn member(&self, name: &str) -> Option<&Package> {
        self.members.iter().find(|p| p.name == name)
    }
}

/// Every package in the normal-dependency build of `package` on its own, for all targets,
/// with the features it is built with (`cargo tree -p <package> -e normal`). The package
/// itself is not included.
pub fn built_closure(
    root: &Path,
    package: &str,
    locked: bool,
) -> Result<BTreeMap<String, BTreeSet<String>>> {
    let mut command = cmd::cargo();
    command.args([
        "tree", "-p", package, "-e", "normal", "--target", "all", "--prefix", "none",
    ]);
    command.args(["--no-dedupe", "--format", "{p}|{f}", "--manifest-path"]);
    command.arg(root.join("Cargo.toml"));
    if locked {
        command.arg("--locked");
    }
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in cmd::stdout(&mut command)?.lines() {
        let (id, features) = line.split_once('|').unwrap_or((line, ""));
        let Some(name) = id.split_whitespace().next().filter(|n| *n != package) else {
            continue;
        };
        let features = features.split(',').map(str::trim).filter(|f| !f.is_empty());
        out.entry(name.to_owned())
            .or_default()
            .extend(features.map(str::to_owned));
    }
    Ok(out)
}

fn package(raw: RawPackage) -> Package {
    let deps = raw
        .dependencies
        .into_iter()
        .map(|d| Dep {
            key: d.rename.clone().unwrap_or_else(|| d.name.clone()),
            name: d.name,
            kind: match d.kind.as_deref() {
                Some("dev") => DepKind::Dev,
                Some("build") => DepKind::Build,
                _ => DepKind::Normal,
            },
            optional: d.optional,
            default_features: d.uses_default_features,
            features: d.features,
        })
        .collect();
    Package {
        id: raw.id,
        name: raw.name,
        manifest_path: raw.manifest_path,
        deps,
        features: raw.features,
    }
}
