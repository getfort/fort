//! M08h tests (see docs/plans/M08h/impl-plan.md): `apply_changes`, `apply_desired` and the pure
//! parts of `apply_rbac`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::sync::Arc;

use fort_core::ProjectId;
use fort_core::identity::{AuthzTarget, Permission, Scope};
use fort_core::ledger::payload::{AgentChange, AgentSection};
use fort_core::policy_ir::{AgentKey, PolicyIr, ProjectName, RuntimeIntent};
use fort_core::runtime::LandlockCompatibility;
use fort_core::toolhost::SpecHash;
use fort_proto::v1::Diagnostic;
use fort_store::types::Desired;
use fort_warden_policy::ir::hash::intent_hashes;
use fort_warden_policy::source::layout::{BundleFile, BundleSource};
use fort_warden_policy::{CompileEnv, ReferenceEngine, canonical_bundle, compile};

use super::apply_changes::{AgentEffect, ApplyChanges, Delta, compare, empty_ir};
use super::apply_desired::{DesiredRows, ToolSpec, bundle_diff, desired};
use super::apply_rbac::{changed_paths, no_change_requirements, requirements, visible_diagnostics};
use super::test_world::{Files, projects, tar};
use crate::authz::test_support::{BILLING, FakeAuthz, SRE, caller};

const LANDLOCK: LandlockCompatibility = LandlockCompatibility::HardRequirement;

const OPS: &str = "kind: ToolServer\nname: ops\n\
    image: ghcr.io/acme/ops@sha256:1111111111111111111111111111111111111111111111111111111111111111\n\
    listen: { port: 8080, path: /mcp }\nrun_as: \"10001:10001\"\n\
    backends:\n  - { host: ops.internal.example.com, ports: [443] }\n\
    tools:\n  - { name: get_logs }\n  - { name: restart, destructive: true }\n";

const ACCESS: &str = "tool_access:\n  - server: ops\n    rules:\n      - id: big-restarts\n        \
    tools: [restart]\n        when:\n          - { arg: $.replicas, between: [1, 20] }\n        \
    outcome: ask\n        reason: needs_approval\n";

fn env() -> CompileEnv {
    CompileEnv {
        engine: Arc::new(ReferenceEngine),
        provider_hosts: Vec::new(),
        provider_env_names: BTreeSet::new(),
        server: None,
        allow_reserved_projects: false,
    }
}

use super::test_world::with_agent;

/// The compiled IR of `files` and its canonical files.
fn build(files: &Files) -> (PolicyIr, Vec<BundleFile>) {
    let compiled = compile(&BundleSource::Tar(tar(files)), &env())
        .unwrap_or_else(|d| panic!("bundle does not compile: {d:?}"));
    let canonical = canonical_bundle(&BundleSource::Tar(compiled.tar)).unwrap();
    (compiled.ir, canonical.files)
}

fn ir(files: &Files) -> PolicyIr {
    build(files).0
}

/// Project `p` with tool server `ops` and agent `name` using it.
fn with_ops(mut f: Files, p: &str, name: &str, extra: &str) -> Files {
    let path: &'static str =
        Box::leak(format!("projects/{p}/tool-servers/ops.yaml").into_boxed_str());
    f.insert(path, OPS.to_owned());
    with_agent(f, p, name, &format!("{ACCESS}{extra}"))
}

fn rows(candidate: &PolicyIr, changes: &ApplyChanges) -> DesiredRows {
    let placeholder = |_: &_| Ok(ToolSpec::placeholder(SpecHash::from_bytes([0; 32])));
    desired(candidate, changes, &placeholder).unwrap()
}

/// The runtime intent of the first agent of `ir`.
fn runtime(ir: &PolicyIr) -> &RuntimeIntent {
    let project = ir.projects.values().next().unwrap();
    &project.agents.values().next().unwrap().runtime
}

/// Projects `a` and `b` exist; any other is new.
fn ids(n: &ProjectName) -> Option<ProjectId> {
    match n.as_str() {
        "a" => Some(BILLING.parse().unwrap()),
        "b" => Some(SRE.parse().unwrap()),
        _ => None,
    }
}

fn key(s: &str) -> AgentKey {
    let (project, agent) = s.split_once('/').unwrap();
    AgentKey {
        project: project.parse().unwrap(),
        agent: agent.parse().unwrap(),
    }
}

#[test]
fn apply_changes_complete_past_cap() {
    let base = ir(&with_agent(projects(&["a"]), "a", "x", ""));
    let agent = base
        .projects
        .values()
        .next()
        .unwrap()
        .agents
        .values()
        .next()
        .unwrap()
        .clone();
    let (mut from, mut to) = (base.clone(), base);
    for n in 0..1_005 {
        let mut a = agent.clone();
        a.key.agent = format!("x{n:04}").parse().unwrap();
        a.runtime.agent = a.key.clone();
        let mut b = a.clone();
        b.description = format!("described {n}");
        let name = a.key.agent.clone();
        from.projects
            .values_mut()
            .next()
            .unwrap()
            .agents
            .insert(name.clone(), a);
        to.projects
            .values_mut()
            .next()
            .unwrap()
            .agents
            .insert(name, b);
    }
    let changes = compare(Some(&from), &to, LANDLOCK).unwrap();
    let edited: Vec<_> = changes
        .agents
        .iter()
        .filter(|a| a.delta == Delta::Changed)
        .collect();
    assert_eq!(edited.len(), 1_005, "every non-widening change, no cap");
    assert!(
        edited
            .iter()
            .all(|a| a.sections.is_empty() && a.effect == AgentEffect::None)
    );
    assert_eq!(bundle_diff(&changes).agents_changed.len(), 1_005);
    let desired = rows(&to, &changes);
    assert_eq!(desired.agents.len(), 1_006, "every agent is listed");
    assert!(
        desired.agents.iter().all(|a| a.change.is_none()),
        "metadata only: no policy change"
    );
}

#[test]
fn bundle_diff_lists_removed_rows() {
    let both = with_ops(
        with_agent(projects(&["a", "b"]), "a", "x", ""),
        "b",
        "y",
        "",
    );
    let (from, to) = (ir(&both), ir(&with_agent(projects(&["a"]), "a", "x", "")));
    let changes = compare(Some(&from), &to, LANDLOCK).unwrap();
    let diff = bundle_diff(&changes);
    assert_eq!(diff.projects_removed, ["b"]);
    assert_eq!(diff.agents_removed, ["b/y"]);
    assert_eq!(diff.tools_removed, ["b/ops"]);
    assert!(diff.projects_added.is_empty() && diff.agents_changed.is_empty());
    let desired = rows(&to, &changes);
    let b = desired
        .projects
        .iter()
        .find(|p| p.name.as_str() == "b")
        .unwrap();
    assert_eq!(b.desired, Desired::Absent);
    let y = desired.agents.iter().find(|a| a.key == key("b/y")).unwrap();
    assert_eq!(y.change, Some(AgentChange::Removed));
    assert_eq!(desired.tool_servers.len(), 1);
    assert_eq!(desired.tool_servers[0].desired, Desired::Absent);
    let x = desired.agents.iter().find(|a| a.key == key("a/x")).unwrap();
    assert_eq!(x.change, None, "the unchanged agent is still listed");

    let first = compare(None, &from, LANDLOCK).unwrap();
    let diff = bundle_diff(&first);
    assert_eq!(diff.projects_added, ["a", "b"]);
    assert_eq!(diff.agents_added, ["a/x", "b/y"]);
    assert_eq!(diff.tools_added, ["b/ops"]);
}

#[test]
fn comment_only_edit_changes_nothing() {
    let files = with_ops(projects(&["a"]), "a", "x", "");
    let mut edited = files.clone();
    let agent = edited.get_mut("projects/a/agents/x.yaml").unwrap();
    *agent = format!("# a comment moves every line\n\n{agent}");
    let server = edited.get_mut("projects/a/tool-servers/ops.yaml").unwrap();
    *server = format!("# moved too\n{server}");
    let (from, to) = (ir(&files), ir(&edited));
    assert_ne!(from.bundle_hash, to.bundle_hash);
    let changes = compare(Some(&from), &to, LANDLOCK).unwrap();
    assert!(changes.is_empty(), "{changes:?}");
    let desired = rows(&to, &changes);
    assert_eq!(desired.agents.len(), 1);
    assert_eq!(
        desired.agents[0].change, None,
        "no agent_desired row, policy_apply_id kept"
    );
    assert!(desired.agents[0].sections.is_empty());
    assert_eq!(bundle_diff(&changes), bundle_diff(&ApplyChanges::default()));
}

#[test]
fn sections_from_hashes() {
    let base = with_ops(projects(&["a"]), "a", "x", "");
    let from = ir(&base);
    let egress = "egress:\n  - name: pd\n    host: api.pagerduty.com\n    ports: [443]\n    \
        access: read-only\n";
    let narrower = base["projects/a/agents/x.yaml"].replace("between: [1, 20]", "between: [1, 10]");
    let cases = [
        (
            with_ops(projects(&["a"]), "a", "x", egress),
            vec![AgentSection::Network],
            AgentEffect::Update,
        ),
        (
            with_ops(projects(&["a"]), "a", "x", "env: { LOG_LEVEL: info }\n"),
            vec![AgentSection::Static],
            AgentEffect::Recreate,
        ),
        (
            {
                let mut f = base.clone();
                f.insert("projects/a/agents/x.yaml", narrower);
                f
            },
            vec![AgentSection::Rules],
            AgentEffect::None,
        ),
    ];
    for (files, sections, effect) in cases {
        let to = ir(&files);
        let changes = compare(Some(&from), &to, LANDLOCK).unwrap();
        let a = &changes.agents[0];
        assert_eq!(a.delta, Delta::Changed);
        assert_eq!(a.sections, sections);
        assert_eq!(a.effect, effect);
        let (h0, h1) = (
            intent_hashes(runtime(&from), LANDLOCK).unwrap(),
            intent_hashes(runtime(&to), LANDLOCK).unwrap(),
        );
        assert_eq!(
            sections.contains(&AgentSection::Static),
            h0.static_hash != h1.static_hash
        );
        assert_eq!(
            sections.contains(&AgentSection::Network),
            h0.network_hash != h1.network_hash
        );
        assert_eq!(a.hashes, h1);
        let row = &rows(&to, &changes).agents[0];
        assert_eq!(row.change, Some(AgentChange::Changed));
        assert_eq!(row.sections, sections);
    }
}

#[test]
fn apply_changing_one_of_two_agents_lists_both() {
    let two = |extra| with_agent(with_agent(projects(&["a"]), "a", "x", ""), "a", "y", extra);
    let (from, to) = (ir(&two("")), ir(&two("env: { LOG_LEVEL: debug }\n")));
    let changes = compare(Some(&from), &to, LANDLOCK).unwrap();
    let desired = rows(&to, &changes);
    let listed: Vec<_> = desired
        .agents
        .iter()
        .map(|a| (a.key.to_string(), a.change))
        .collect();
    assert_eq!(
        listed,
        [
            ("a/x".to_owned(), None),
            ("a/y".to_owned(), Some(AgentChange::Changed))
        ]
    );
    assert_eq!(desired.agents[1].sections, [AgentSection::Static]);
    assert_eq!(desired.agents[0].spec_version, 1);
    assert!(desired.agents[0].spec_json.starts_with('{'));
    assert_eq!(desired.projects.len(), 1);
    assert_eq!(desired.projects[0].desired, Desired::Present);
}

#[test]
fn rbac_changed_paths() {
    let files = with_agent(projects(&["a", "b"]), "a", "x", "");
    let old_files = build(&files).1;
    let mut edited = with_agent(
        projects(&["a", "c"]),
        "a",
        "x",
        "env: { LOG_LEVEL: debug }\n",
    );
    edited.insert(
        "projects/a/project.yaml",
        format!("# note\n{}", files["projects/a/project.yaml"]),
    );
    let new_files = build(&edited).1;
    let changed: Vec<String> = changed_paths(&old_files, &new_files)
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    assert_eq!(
        changed,
        [
            "projects/a/agents/x.yaml",
            "projects/a/project.yaml",
            "projects/b/project.yaml",
            "projects/c/project.yaml",
        ],
        "content edits, comment lines included, and one-sided paths"
    );
    assert!(changed_paths(&old_files, &old_files).is_empty());
}

#[test]
fn rbac_requirements_from_apply_diff() {
    let files = with_agent(projects(&["a", "b"]), "a", "x", "");
    let (from, old_files) = build(&files);
    let edited = with_agent(
        projects(&["a", "c"]),
        "a",
        "x",
        "env: { LOG_LEVEL: debug }\n",
    );
    let (to, new_files) = build(&edited);
    let (a, b): (ProjectId, ProjectId) = (BILLING.parse().unwrap(), SRE.parse().unwrap());
    let reqs = requirements(&old_files, &new_files, &from, &to, &ids);
    let has = |p, t, o: &str| reqs.iter().any(|r| r.0 == p && r.1 == t && r.2 == o);
    assert!(has(
        Permission::AgentsCreate,
        AuthzTarget::Project(a),
        "project a"
    ));
    assert!(has(
        Permission::PolicyApply,
        AuthzTarget::Project(a),
        "project a"
    ));
    assert!(has(
        Permission::ProjectsDelete,
        AuthzTarget::Project(b),
        "project b"
    ));
    assert!(has(
        Permission::ProjectsCreate,
        AuthzTarget::System,
        "bundle"
    ));
    assert!(
        has(Permission::PolicyApply, AuthzTarget::System, "bundle"),
        "c is new: global"
    );

    let first = requirements(&[], &old_files, &empty_ir(&from), &from, &|_| None);
    assert!(first.iter().all(|r| r.1 == AuthzTarget::System));
    assert!(first.iter().any(|r| r.0 == Permission::ProjectsCreate));

    let noop = no_change_requirements(&from, &ids);
    assert_eq!(noop.len(), 3, "global, a and b: {noop:?}");
    assert!(noop.iter().all(|r| r.0 == Permission::PolicyApply));
}

#[test]
fn rbac_visible_diagnostics_per_permitted_project() {
    let a: ProjectId = BILLING.parse().unwrap();
    let diag = |file: &str| Diagnostic {
        code: "POL-E0601".into(),
        file: file.into(),
        ..Diagnostic::default()
    };
    let diags = vec![
        diag("projects/a/agents/x.yaml"),
        diag("projects/b/agents/y.yaml"),
        diag("projects/new/project.yaml"),
        diag("fort.yaml"),
        diag(""),
    ];
    let authz = FakeAuthz::default();
    authz.grant(1, Permission::PolicyApply, Scope::Project(a));
    authz.grant(2, Permission::PolicyApply, Scope::Global);
    authz.grant(3, Permission::PolicyRead, Scope::Global);
    let (seen, hidden) = visible_diagnostics(&caller(1), &authz, diags.clone(), &ids);
    assert_eq!(seen, [diag("projects/a/agents/x.yaml")]);
    assert_eq!(hidden, 4);
    assert_eq!(
        visible_diagnostics(&caller(2), &authz, diags.clone(), &ids),
        (diags.clone(), 0)
    );
    assert_eq!(
        visible_diagnostics(&caller(3), &authz, diags, &ids),
        (Vec::new(), 5)
    );
}
