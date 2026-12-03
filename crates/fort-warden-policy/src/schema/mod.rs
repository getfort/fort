//! Policy schema documents of `schema_version` 1 (design/01 §2.4): compile step 3, "shape".
//!
//! Each parsed file becomes a typed document: reserved and forbidden keys first (E0701,
//! E0702), then unknown keys (E0201, POL-002), required fields, types, formats, ranges and
//! defaults. References between documents, kinds and security checks are `resolve/` and
//! `checks/` (M02c), which consume [`SchemaBundle`].

#![allow(
    dead_code,
    reason = "resolve/ and compile (M02c) consume the documents"
)]

pub(crate) mod agent;
pub(crate) mod common;
pub(crate) mod egress;
pub(crate) mod jsonpath;
pub(crate) mod predicate;
pub(crate) mod project;
pub(crate) mod reserved;
pub(crate) mod root;
pub(crate) mod rule;
pub(crate) mod ruleset;
pub(crate) mod tool_access;
pub(crate) mod tool_server;
pub(crate) mod values;

use std::collections::{BTreeMap, BTreeSet};

use fort_core::policy_ir::{AgentName, ProjectName, RepoPath, RulesetName, ServerName};

use agent::AgentDoc;
use common::DocKind;
use project::ProjectDoc;
use root::BundleDoc;
use ruleset::RulesetDoc;
use tool_server::ToolServerDoc;

use crate::diag::{DiagCode, Diagnostic, Severity};
use crate::source::layout::BundleFile;
use crate::yaml::{self, Spanned, Value};

/// A shaped document and the file it came from.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Doc<T> {
    /// The file.
    pub(crate) file: RepoPath,
    /// The document.
    pub(crate) doc: T,
}

/// One document of any kind.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Document {
    /// `fort.yaml`.
    Bundle(BundleDoc),
    /// `project.yaml`.
    Project(ProjectDoc),
    /// An agent.
    Agent(AgentDoc),
    /// A tool server.
    ToolServer(ToolServerDoc),
    /// A ruleset.
    Ruleset(RulesetDoc),
}

/// One project's documents, by name.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ProjectDocs {
    /// `project.yaml`.
    pub(crate) project: Doc<ProjectDoc>,
    /// Agents.
    pub(crate) agents: BTreeMap<AgentName, Doc<AgentDoc>>,
    /// Tool servers.
    pub(crate) tool_servers: BTreeMap<ServerName, Doc<ToolServerDoc>>,
    /// Rulesets.
    pub(crate) rulesets: BTreeMap<RulesetName, Doc<RulesetDoc>>,
}

/// Every document of a bundle, shaped.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SchemaBundle {
    /// `fort.yaml`.
    pub(crate) root: Doc<BundleDoc>,
    /// Projects by name.
    pub(crate) projects: BTreeMap<ProjectName, ProjectDocs>,
}

/// A bundle that shaped without errors, and its warnings.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Shaped {
    /// The documents.
    pub(crate) bundle: SchemaBundle,
    /// Warnings (W0204).
    pub(crate) warnings: Vec<Diagnostic>,
}

/// Where a file sits: its kind and the name its `name` must equal (the file stem, or the
/// directory for `project.yaml`; empty for `fort.yaml`), and its project directory.
fn locate(path: &str) -> Option<(DocKind, &str, &str)> {
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        ["fort.yaml"] => Some((DocKind::Bundle, "", "")),
        ["projects", p, "project.yaml"] => Some((DocKind::Project, p, p)),
        ["projects", p, dir, file] => {
            let kind = match *dir {
                "agents" => DocKind::Agent,
                "tool-servers" => DocKind::ToolServer,
                "rulesets" => DocKind::Ruleset,
                _ => return None,
            };
            Some((kind, file.strip_suffix(".yaml")?, p))
        }
        _ => None,
    }
}

/// Shapes one parsed file. The document is `None` when any error was found; the diagnostics
/// hold every error and warning.
pub(crate) fn document(
    file: &RepoPath,
    text: &str,
    value: &Spanned<Value>,
) -> (Option<Document>, Vec<Diagnostic>) {
    let Some((kind, name, _)) = locate(file.as_str()) else {
        let d = Diagnostic::file_error(DiagCode::E0301, Some(file.clone()), "unexpected file");
        return (None, vec![d]);
    };
    let mut cx = common::Ctx::new(file, kind, text);
    let doc = match kind {
        DocKind::Bundle => root::bundle(&mut cx, value).map(Document::Bundle),
        DocKind::Project => project::project(&mut cx, value, name).map(Document::Project),
        DocKind::Agent => agent::agent(&mut cx, value, name).map(Document::Agent),
        DocKind::ToolServer => {
            tool_server::tool_server(&mut cx, value, name).map(Document::ToolServer)
        }
        DocKind::Ruleset => ruleset::ruleset(&mut cx, value, name).map(Document::Ruleset),
    };
    let doc = doc.filter(|_| !cx.failed());
    (doc, cx.diags)
}

/// Parses (compile step 2) and shapes (step 3) every file of a bundle. On error the result
/// holds every diagnostic found, unsorted; [`crate::diag::finish`] sorts them.
pub(crate) fn load(files: &[BundleFile]) -> Result<Shaped, Vec<Diagnostic>> {
    let mut diags = Vec::new();
    let mut root = None;
    let mut projects: BTreeMap<String, Parts> = BTreeMap::new();
    for f in files {
        let value = match yaml::parse(&f.path, &f.content) {
            Ok(value) => value,
            Err(errors) => {
                diags.extend(errors);
                continue;
            }
        };
        let (doc, found) = document(&f.path, &f.content, &value);
        diags.extend(found);
        let Some(doc) = doc else { continue };
        let dir = locate(f.path.as_str())
            .map_or("", |(_, _, dir)| dir)
            .to_owned();
        let file = f.path.clone();
        let parts = projects.entry(dir).or_default();
        match doc {
            Document::Bundle(doc) => root = Some(Doc { file, doc }),
            Document::Project(doc) => parts.project = Some(Doc { file, doc }),
            Document::Agent(doc) => parts.agents.push(Doc { file, doc }),
            Document::ToolServer(doc) => parts.tool_servers.push(Doc { file, doc }),
            Document::Ruleset(doc) => parts.rulesets.push(Doc { file, doc }),
        }
    }
    projects.remove("");
    let present: BTreeSet<&str> = files.iter().map(|f| f.path.as_str()).collect();
    let assembled = assemble(root, projects, &present, &mut diags);
    match assembled {
        Some(bundle) if !diags.iter().any(|d| d.severity == Severity::Error) => Ok(Shaped {
            bundle,
            warnings: diags,
        }),
        _ => Err(diags),
    }
}

/// The shaped documents of one project directory.
#[derive(Default)]
struct Parts {
    project: Option<Doc<ProjectDoc>>,
    agents: Vec<Doc<AgentDoc>>,
    tool_servers: Vec<Doc<ToolServerDoc>>,
    rulesets: Vec<Doc<RulesetDoc>>,
}

/// Groups documents by project. A `fort.yaml` or `project.yaml` that is not among the files
/// (which the layout already refuses, E0303) fails closed here too; one that is there but did
/// not shape has its own errors already.
fn assemble(
    root: Option<Doc<BundleDoc>>,
    dirs: BTreeMap<String, Parts>,
    present: &BTreeSet<&str>,
    diags: &mut Vec<Diagnostic>,
) -> Option<SchemaBundle> {
    let mut missing = |path: String| {
        if !present.contains(path.as_str()) {
            let file = RepoPath::new(path).ok();
            let message = "required file is missing";
            diags.push(Diagnostic::file_error(DiagCode::E0303, file, message));
        }
    };
    let mut projects = BTreeMap::new();
    for (dir, parts) in dirs {
        let Some(project) = parts.project else {
            missing(format!("projects/{dir}/project.yaml"));
            continue;
        };
        // `name` equals the file stem and `project.yaml`'s name equals the directory, so these
        // keys are unique.
        let docs = ProjectDocs {
            agents: parts
                .agents
                .into_iter()
                .map(|d| (d.doc.name.value.clone(), d))
                .collect(),
            tool_servers: parts
                .tool_servers
                .into_iter()
                .map(|d| (d.doc.name.value.clone(), d))
                .collect(),
            rulesets: parts
                .rulesets
                .into_iter()
                .map(|d| (d.doc.name.value.clone(), d))
                .collect(),
            project,
        };
        projects.insert(docs.project.doc.name.value.clone(), docs);
    }
    if root.is_none() {
        missing("fort.yaml".to_owned());
    }
    Some(SchemaBundle {
        root: root?,
        projects,
    })
}

#[cfg(test)]
#[path = "schema_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "unit_tests.rs"]
mod unit_tests;
