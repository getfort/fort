use std::collections::{BTreeMap, BTreeSet};

use fort_core::ProjectId;
use fort_core::identity::{Permission as P, RoleName, Scope};
use fort_core::policy_ir::{AgentName, PolicyIr, ProjectName, RepoPath, ServerName};
use fort_warden_policy::authz_ir::{BindingIr, Subject};
use serde_json::json;

use super::*;
use crate::tests::fixture::{Matrix, matrix};

fn example_a() -> PolicyIr {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../fort-warden-policy/tests/vectors/decisions/example-a.ir.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn name<T: std::str::FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

fn paths(items: &[&str]) -> Vec<RepoPath> {
    items.iter().map(|p| RepoPath::new(*p).unwrap()).collect()
}

fn ids(m: &Matrix) -> impl Fn(&ProjectName) -> Option<ProjectId> + '_ {
    let known: BTreeMap<&str, ProjectId> =
        m.f.projects
            .iter()
            .map(|p| (p.name.as_str(), p.id))
            .collect();
    move |n: &ProjectName| known.get(n.as_str()).copied()
}

fn req(items: &[(P, Scope)]) -> BTreeSet<Required> {
    items
        .iter()
        .map(|(permission, scope)| Required {
            permission: *permission,
            scope: *scope,
        })
        .collect()
}

fn sre(ir: &mut PolicyIr) -> &mut fort_core::policy_ir::ProjectIr {
    ir.projects.get_mut("sre").unwrap()
}

/// Example A plus project `p9`: a copy of `sre`, emptied unless `populated`.
fn with_p9(populated: bool) -> PolicyIr {
    let mut ir = example_a();
    let mut p9 = ir.projects["sre"].clone();
    p9.name = name("p9");
    if !populated {
        p9.agents.clear();
        p9.tool_servers.clear();
    }
    ir.projects.insert(name("p9"), p9);
    ir
}

/// Example A with a second agent in `sre`.
fn with_agent(base: &PolicyIr) -> PolicyIr {
    let mut ir = base.clone();
    let agent = sre(&mut ir).agents["sre-agent"].clone();
    sre(&mut ir)
        .agents
        .insert(name::<AgentName>("sre-agent-2"), agent);
    ir
}

/// Example A with server `ops` on another port.
fn with_port(base: &PolicyIr) -> PolicyIr {
    let mut ir = base.clone();
    sre(&mut ir)
        .tool_servers
        .get_mut("ops")
        .unwrap()
        .listen_port += 1;
    ir
}

const AGENT_PATH: &str = "projects/sre/agents/sre-agent-2.yaml";
const SERVER_PATH: &str = "projects/sre/tool-servers/ops.yaml";

#[test]
#[allow(clippy::too_many_lines, reason = "one §3.7 row per block")]
fn rbac_005_requirement_table() {
    // contract: RBAC-005 (design/05 §3.7 rows)
    let m = matrix();
    let lookup = ids(&m);
    let p1 = Scope::Project(m.f.sre().unwrap());
    let g = Scope::Global;
    let base = example_a();

    // project added (empty)
    let added = with_p9(false);
    assert_eq!(
        required(
            &paths(&["projects/p9/project.yaml"]),
            &base,
            &added,
            &lookup
        ),
        req(&[(P::ProjectsCreate, g), (P::PolicyApply, g)])
    );
    // project removed: its agents and servers go with it, and policy:apply globally (design/06)
    let mut removed = base.clone();
    removed.projects.remove("sre");
    assert_eq!(
        required(
            &paths(&["projects/sre/project.yaml"]),
            &base,
            &removed,
            &lookup
        ),
        req(&[
            (P::ProjectsDelete, p1),
            (P::AgentsDelete, p1),
            (P::ToolsManage, p1),
            (P::PolicyApply, p1),
            (P::PolicyApply, g)
        ])
    );
    // agent added / removed
    let (more, agent_path) = (with_agent(&base), paths(&[AGENT_PATH]));
    assert_eq!(
        required(&agent_path, &base, &more, &lookup),
        req(&[(P::AgentsCreate, p1), (P::PolicyApply, p1)])
    );
    assert_eq!(
        required(&agent_path, &more, &base, &lookup),
        req(&[(P::AgentsDelete, p1), (P::PolicyApply, p1)])
    );
    // an existing agent: each static field recreates its sandbox (agents:create); egress does not
    let edit = paths(&["projects/sre/agents/sre-agent.yaml"]);
    let changed = |field: &str, value: serde_json::Value| {
        let mut ir = base.clone();
        let rt = &mut sre(&mut ir).agents.get_mut("sre-agent").unwrap().runtime;
        let mut fields = serde_json::to_value(&*rt).unwrap();
        fields[field] = value;
        *rt = serde_json::from_value(fields).unwrap();
        required(&edit, &base, &ir, &lookup)
    };
    let image = json!({"reference": "ghcr.io/spawningpool/sre-agent", "digest": "3".repeat(64)});
    for (field, value) in [
        ("image", image),
        ("argv", json!(["/usr/local/bin/sre-agent", "--v2"])),
        ("env", json!({"FORT_AGENT": "sre/other"})),
        ("resources", json!({"cpus_milli": 2000, "memory_mb": 1024})),
        ("restart", json!("always")),
        ("binaries", json!([])),
        ("providers", json!([])),
    ] {
        let want = req(&[(P::AgentsCreate, p1), (P::PolicyApply, p1)]);
        assert_eq!(changed(field, value), want, "{field}");
    }
    assert_eq!(changed("egress", json!([])), req(&[(P::PolicyApply, p1)]));
    // tool server changed, and one whose only change is its source position
    let (server_path, ops) = (paths(&[SERVER_PATH]), name::<ServerName>("ops"));
    assert_eq!(
        required(&server_path, &base, &with_port(&base), &lookup),
        req(&[(P::ToolsManage, p1), (P::PolicyApply, p1)])
    );
    let mut moved = base.clone();
    let source = &mut sre(&mut moved).tool_servers.get_mut(&ops).unwrap().source;
    source.line = 40;
    source.column = 3;
    assert_eq!(
        required(&server_path, &base, &moved, &lookup),
        req(&[(P::PolicyApply, p1)])
    );
    // fort.yaml, and a path under no existing project: policy:apply on System
    assert_eq!(
        required(&paths(&["fort.yaml", "README.md"]), &base, &base, &lookup),
        req(&[(P::PolicyApply, g)])
    );
    // a populated new project: everything at global scope, nothing dropped
    let populated = with_p9(true);
    let new_project = req(&[
        (P::ProjectsCreate, g),
        (P::PolicyApply, g),
        (P::AgentsCreate, g),
        (P::ToolsManage, g),
    ]);
    assert_eq!(
        required(
            &paths(&["projects/p9/project.yaml"]),
            &base,
            &populated,
            &lookup
        ),
        new_project
    );
    assert_eq!(missing(&m.authz, &m.caller("boot"), &new_project), vec![]);

    // A caller holding only projects:create and policy:apply globally cannot skip the rest.
    let mut ir = m.ir.clone();
    ir.roles.insert(
        RoleName::new("creator").unwrap(),
        BTreeSet::from([P::ProjectsCreate, P::PolicyApply]),
    );
    let erin = m.f.get("erin").unwrap();
    let erin_id = erin.principal.as_ref().unwrap().id;
    ir.bindings.push(BindingIr {
        id: "01JA0000000000000000000901".parse().unwrap(),
        subject: Subject::User(erin_id),
        role: RoleName::new("creator").unwrap(),
        scope: g,
    });
    m.authz.rebuild(&ir).unwrap();
    let missed: Vec<String> = missing(&m.authz, &erin.caller, &new_project)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(missed, ["agents:create@global", "tools:manage@global"]);
}

#[test]
fn rbac_005_r04_vectors() {
    // contract: RBAC-005 (R-04)
    let m = matrix();
    let lookup = ids(&m);
    let base = example_a();
    let add_agent = required(&paths(&[AGENT_PATH]), &base, &with_agent(&base), &lookup);
    assert_eq!(missing(&m.authz, &m.caller("ci"), &add_agent), vec![]);

    let p9 = required(
        &paths(&["projects/p9/project.yaml"]),
        &base,
        &with_p9(false),
        &lookup,
    );
    let missed: Vec<String> = missing(&m.authz, &m.caller("ci"), &p9)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(missed, ["projects:create@global", "policy:apply@global"]);

    let change_server = required(&paths(&[SERVER_PATH]), &base, &with_port(&base), &lookup);
    let p1 = Scope::Project(m.f.sre().unwrap());
    let missed = missing(&m.authz, &m.caller("alice"), &change_server);
    assert!(missed.contains(&Required {
        permission: P::ToolsManage,
        scope: p1
    }));
}

#[test]
fn rbac_005_one_snapshot_for_all_requirements() {
    // contract: RBAC-005 (a rebuild between two checks never combines two revisions)
    let m = matrix();
    let p1 = Scope::Project(m.f.sre().unwrap());
    let erin = m.f.get("erin").unwrap();
    let with_role = |perm| {
        let mut ir = m.ir.clone();
        ir.roles
            .insert("adder".parse().unwrap(), BTreeSet::from([perm]));
        ir.bindings.push(BindingIr {
            id: "01JA0000000000000000000902".parse().unwrap(),
            subject: Subject::User(erin.principal.as_ref().unwrap().id),
            role: "adder".parse().unwrap(),
            scope: p1,
        });
        ir
    };
    let (create_only, apply_only) = (with_role(P::AgentsCreate), with_role(P::PolicyApply));
    m.authz.rebuild(&create_only).unwrap();
    let swap = std::sync::Arc::new(m.authz);
    let rebuild = std::sync::Arc::clone(&swap);
    // While agents:create is decided, the role becomes policy:apply only.
    let run: crate::tests::engine::Hook = Box::new(move || rebuild.rebuild(&apply_only).unwrap());
    let at = fort_warden_policy::authz_ir::AuthzResource::Project(m.f.sre().unwrap());
    *m.engine.on_authorize.lock().unwrap() = Some((at, run));
    let need = req(&[(P::AgentsCreate, p1), (P::PolicyApply, p1)]);
    let missed: Vec<String> = missing(&swap, &erin.caller, &need)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(missed, [format!("policy:apply@{p1}")]);
}
