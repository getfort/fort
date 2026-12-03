//! Diff and widening classification: projects, tool servers, agents and tool access (design/01
//! §3.6). Objects are keyed by name, so a re-added or moved one is a removal plus an addition
//! (R55). Each struct is destructured in full, so a field added to the IR fails to compile here
//! until it is classified.

use std::collections::{BTreeMap, BTreeSet};

use fort_core::policy_ir::{
    AgentIr, AgentName, PolicyIr, ProjectIr, RuntimeIntent, ServerName, ToolName, ToolServerIr,
};

use super::model::{ChangeClass, DiffChange, class, pairs};
use super::{egress, rules};

const OTHER: ChangeClass = ChangeClass::Other;

/// Every change between two projects maps (D170/D171 and everything inside kept projects).
pub(super) fn projects(from: &PolicyIr, to: &PolicyIr, out: &mut Vec<DiffChange>) {
    for (name, a, b) in pairs(&from.projects, &to.projects) {
        match (a, b) {
            (None, Some(p)) => {
                let msg = format!("project {name} added");
                out.push(DiffChange::new(170, OTHER, msg).in_project(name, &p.source));
                for agent in p.agents.values() {
                    out.push(agent_added(agent));
                }
                for s in p.tool_servers.values() {
                    let msg = format!("tool server {} added", s.name);
                    out.push(DiffChange::new(130, OTHER, msg).in_project(name, &s.source));
                }
            }
            (Some(p), None) => {
                let msg = format!("project {name} removed");
                out.push(DiffChange::new(171, class(false), msg).in_project(name, &p.source));
            }
            (Some(a), Some(b)) => project(a, b, out),
            (None, None) => {}
        }
    }
}

fn project(a: &ProjectIr, b: &ProjectIr, out: &mut Vec<DiffChange>) {
    let ProjectIr {
        name,
        description,
        labels,
        tool_servers,
        agents,
        source,
    } = b;
    if *description != a.description || *labels != a.labels {
        let msg = format!("project {name} description or labels changed");
        out.push(DiffChange::new(156, OTHER, msg).in_project(name, source));
    }
    for (server, x, y) in pairs(&a.tool_servers, tool_servers) {
        match (x, y) {
            (None, Some(s)) => {
                let msg = format!("tool server {server} added");
                out.push(DiffChange::new(130, OTHER, msg).in_project(name, &s.source));
            }
            (Some(s), None) => {
                let msg = format!("tool server {server} removed");
                out.push(DiffChange::new(131, class(false), msg).in_project(name, &s.source));
            }
            (Some(x), Some(y)) => tool_server(x, y, &named_tools(&a.agents, server), out),
            (None, None) => {}
        }
    }
    for (_, x, y) in pairs(&a.agents, agents) {
        match (x, y) {
            (None, Some(g)) => out.push(agent_added(g)),
            (Some(g), None) => {
                let msg = format!("agent {} removed", g.key);
                out.push(
                    DiffChange::new(102, class(false), msg)
                        .agent(&g.key)
                        .at(&g.source),
                );
            }
            (Some(x), Some(y)) => agent(x, y, out),
            (None, None) => {}
        }
    }
}

fn agent_added(g: &AgentIr) -> DiffChange {
    let msg = format!("agent {} added", g.key);
    DiffChange::new(101, class(true), msg)
        .agent(&g.key)
        .at(&g.source)
        .values::<(), _>(None, Some(&g.tool_access))
}

/// The tools some rule of the old `agents` names on `server`. A declared tool that an old
/// rule already named becomes reachable when declared, so its D132 is a widening (fail closed:
/// only an IR whose rules name undeclared tools can hit this). A tool that only the new rules
/// name is a rule change (D150–D156), classified there.
fn named_tools<'a>(
    agents: &'a BTreeMap<AgentName, AgentIr>,
    server: &ServerName,
) -> BTreeSet<&'a ToolName> {
    let access = agents.values().filter_map(|g| g.tool_access.get(server));
    access
        .flat_map(|t| t.rules.iter().flat_map(|r| &r.tools))
        .collect()
}

fn tool_server(
    a: &ToolServerIr,
    b: &ToolServerIr,
    named: &BTreeSet<&ToolName>,
    out: &mut Vec<DiffChange>,
) {
    let mut found = Vec::new();
    for (tool, old, new) in pairs(&a.tools, &b.tools) {
        match (old, new) {
            (None, Some(_)) => {
                let cls = if named.contains(tool) {
                    class(true)
                } else {
                    OTHER
                };
                found.push((132, cls, format!("declared tool {tool} added")));
            }
            (Some(_), None) => found.push((133, OTHER, format!("declared tool {tool} removed"))),
            (Some(old), Some(new)) if old != new => {
                found.push((156, OTHER, format!("tool {tool} metadata changed")));
            }
            _ => {}
        }
    }
    for gone in a.backends.iter().filter(|x| !b.backends.contains(x)) {
        found.push((
            134,
            class(true),
            format!("backend {:?} removed", gone.target),
        ));
    }
    for cred in b.credentials.iter().filter(|c| !a.credentials.contains(c)) {
        let what = format!("credential {} added as {}", cred.secret, cred.env);
        found.push((135, class(true), what));
    }
    server_fields(a, b, &mut found);
    for (code, cls, what) in found {
        let msg = format!("tool server {}: {what}", b.name);
        out.push(DiffChange::new(code, cls, msg).in_project(&b.project, &b.source));
    }
}

/// D136, D156 and D190 for a tool server's own fields; destructured in full so a new field
/// must be classified here.
fn server_fields(a: &ToolServerIr, b: &ToolServerIr, found: &mut Vec<(u16, ChangeClass, String)>) {
    let ToolServerIr {
        project: _,
        name: _,
        description,
        image,
        registry_auth,
        listen_port,
        listen_path,
        command,
        args,
        run_as,
        allow_root,
        env,
        credentials,
        backends,
        resources,
        health,
        mcp,
        response_headers_timeout,
        tools: _,
        source: _,
    } = b;
    let headers_timeout = *response_headers_timeout != a.response_headers_timeout;
    let fields = [
        (136, "image", *image != a.image),
        (136, "env", *env != a.env),
        (136, "run_as", *run_as != a.run_as),
        (136, "resources", *resources != a.resources),
        (156, "description", *description != a.description),
        (190, "registry_auth", *registry_auth != a.registry_auth),
        (190, "listen_port", *listen_port != a.listen_port),
        (190, "listen_path", *listen_path != a.listen_path),
        (190, "command", *command != a.command),
        (190, "args", *args != a.args),
        (190, "allow_root", *allow_root != a.allow_root),
        (190, "health", *health != a.health),
        (190, "mcp", *mcp != a.mcp),
        (190, "response_headers_timeout", headers_timeout),
        (
            190,
            "backend added",
            backends.iter().any(|x| !a.backends.contains(x)),
        ),
        (
            190,
            "credential removed",
            a.credentials.iter().any(|c| !credentials.contains(c)),
        ),
    ];
    for (code, field, _) in fields.into_iter().filter(|(_, _, changed)| *changed) {
        // D190: not in the table, so not proven harmless (design/01 §3.6).
        let cls = if code == 190 { class(true) } else { OTHER };
        found.push((code, cls, format!("{field} changed")));
    }
}

fn agent(a: &AgentIr, b: &AgentIr, out: &mut Vec<DiffChange>) {
    let AgentIr {
        key,
        description,
        labels,
        runtime,
        tool_access,
        source,
    } = b;
    let at = |code: u16, cls: ChangeClass, what: String| {
        DiffChange::new(code, cls, format!("agent {key}: {what}"))
            .agent(key)
            .at(source)
    };
    if *description != a.description || *labels != a.labels {
        out.push(at(156, OTHER, "description or labels changed".to_owned()));
    }
    runtime_fields(&a.runtime, runtime, &at, out);
    for (server, x, y) in pairs(&a.tool_access, tool_access) {
        match (x, y) {
            (None, Some(t)) => {
                let c = at(
                    140,
                    class(true),
                    format!("gains access to tool server {server}"),
                );
                out.push(c.values::<(), _>(None, Some(&t.rules)));
            }
            (Some(_), None) => {
                out.push(at(
                    141,
                    class(false),
                    format!("loses access to tool server {server}"),
                ));
            }
            (Some(x), Some(y)) => {
                for m in y.methods.difference(&x.methods) {
                    out.push(at(
                        142,
                        class(true),
                        format!("MCP method {m} added on {server}"),
                    ));
                }
                for m in x.methods.difference(&y.methods) {
                    out.push(at(
                        143,
                        class(false),
                        format!("MCP method {m} removed on {server}"),
                    ));
                }
                rules::diff(key, &x.rules, &y.rules, out);
            }
            (None, None) => {}
        }
    }
}

fn runtime_fields(
    a: &RuntimeIntent,
    b: &RuntimeIntent,
    at: &dyn Fn(u16, ChangeClass, String) -> DiffChange,
    out: &mut Vec<DiffChange>,
) {
    let RuntimeIntent {
        agent: _,
        image,
        argv,
        env,
        resources,
        restart,
        binaries,
        providers,
        egress: egress_entries,
        tool_endpoints: _,
    } = b;
    if *image != a.image {
        out.push(at(103, OTHER, "image changed".to_owned()).values(Some(&a.image), Some(image)));
    }
    let other = [
        ("argv", *argv != a.argv),
        ("env", *env != a.env),
        ("resources", *resources != a.resources),
        ("restart", *restart != a.restart),
    ];
    for (field, _) in other.into_iter().filter(|(_, changed)| *changed) {
        out.push(at(104, OTHER, format!("{field} changed")));
    }
    let (old, new): (BTreeSet<_>, BTreeSet<_>) =
        (a.binaries.iter().collect(), binaries.iter().collect());
    for bin in new.difference(&old) {
        out.push(at(105, class(true), format!("binary {bin} added")));
    }
    for bin in old.difference(&new) {
        out.push(at(106, class(false), format!("binary {bin} removed")));
    }
    for p in providers.difference(&a.providers) {
        out.push(at(110, class(true), format!("provider {p} added")));
    }
    for p in a.providers.difference(providers) {
        out.push(at(111, class(false), format!("provider {p} removed")));
    }
    egress::diff(&a.egress, egress_entries, at, out);
}
