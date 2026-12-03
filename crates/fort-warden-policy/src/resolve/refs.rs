//! Reference resolution (design/01 §3.1 step 4): tool servers, rulesets and their `applies_to:
//! all` expansion, tool patterns, providers and tool secrets (server), and full rule ids. Every
//! ruleset is resolved, used or not, so a broken one is refused even if no agent lists it.

use std::collections::{BTreeMap, BTreeSet};

use fort_core::policy_ir::{
    AgentIr, AgentKey, BackendIr, CredentialRef, EgressIntent, McpMethod, PredicateIr, PredicateOp,
    ProjectIr, ProjectName, RepoPath, RuleId, RuleIr, RuleOrigin, RulesetName, RuntimeIntent,
    ServerName, SourceRef, ToolAccessIr, ToolDeclIr, ToolName, ToolServerIr,
};

use super::tools;
use crate::checks::hosts::report;
use crate::compile::CompileEnv;
use crate::diag::{DiagCode, DiagOrigin, Diagnostic};
use crate::eval::{compile_glob, compile_regex};
use crate::schema::agent::AgentDoc;
use crate::schema::predicate::Predicate;
use crate::schema::rule::Rule;
use crate::schema::ruleset::RulesetDoc;
use crate::schema::tool_access::ToolAccess;
use crate::schema::tool_server::ToolServerDoc;
use crate::schema::{Doc, ProjectDocs, SchemaBundle};
use crate::yaml::Span;

/// MCP methods every tool access allows (ENF-006, R16); `tools/call` is governed by rules.
pub(crate) const DEFAULT_METHODS: &[&str] = &[
    "initialize",
    "notifications/initialized",
    "notifications/cancelled",
    "tools/list",
    "ping",
];

/// Every project's IR (agents carry the schema part of their runtime intent), and every
/// diagnostic found. The IR is only meaningful when no diagnostic is an error.
pub(crate) fn resolve(
    b: &SchemaBundle,
    env: &CompileEnv,
) -> (BTreeMap<ProjectName, ProjectIr>, Vec<Diagnostic>) {
    let mut diags = Vec::new();
    let projects = b
        .projects
        .iter()
        .map(|(name, docs)| (name.clone(), project(name, docs, env, &mut diags)))
        .collect();
    (projects, diags)
}

/// Where a document or rule was declared.
fn source(file: &RepoPath, span: Option<Span>) -> SourceRef {
    let (line, column) = span.map_or((1, 1), |s| (s.start.line, s.start.column));
    SourceRef {
        file: file.clone(),
        line,
        column,
    }
}

fn error(code: DiagCode, at: (&RepoPath, Span), message: String) -> Diagnostic {
    report(code, at, message, None, DiagOrigin::Local)
}

/// A ruleset whose server exists, with its rules resolved.
struct Resolved {
    server: ServerName,
    applies_to_all: bool,
    rules: Vec<RuleIr>,
}

fn project(
    name: &ProjectName,
    docs: &ProjectDocs,
    env: &CompileEnv,
    diags: &mut Vec<Diagnostic>,
) -> ProjectIr {
    let servers: BTreeMap<ServerName, ToolServerIr> = docs
        .tool_servers
        .iter()
        .map(|(n, d)| (n.clone(), server(name, d, env, diags)))
        .collect();
    let rulesets: BTreeMap<RulesetName, Resolved> = docs
        .rulesets
        .iter()
        .filter_map(|(n, d)| Some((n.clone(), ruleset(name, d, &servers, diags)?)))
        .collect();
    let agents = docs
        .agents
        .iter()
        .map(|(n, d)| {
            let cx = Cx {
                project: name,
                servers: &servers,
                docs,
                rulesets: &rulesets,
            };
            (n.clone(), agent(&cx, d, env, diags))
        })
        .collect();
    let p = &docs.project;
    ProjectIr {
        name: name.clone(),
        description: p.doc.description.clone(),
        labels: p.doc.labels.clone(),
        tool_servers: servers,
        agents,
        source: source(&p.file, None),
    }
}

fn server(
    project: &ProjectName,
    d: &Doc<ToolServerDoc>,
    env: &CompileEnv,
    diags: &mut Vec<Diagnostic>,
) -> ToolServerIr {
    let s = &d.doc;
    diags.extend(missing_secrets(project, d, env));
    let tools = s.tools.iter().map(|t| {
        let decl = ToolDeclIr {
            name: t.name.value.clone(),
            description: t.description.clone(),
            destructive: t.destructive,
        };
        (t.name.value.clone(), decl)
    });
    ToolServerIr {
        project: project.clone(),
        name: s.name.value.clone(),
        description: s.description.clone(),
        image: s.image.value.clone(),
        registry_auth: s.registry_auth.as_ref().map(|r| r.value.clone()),
        listen_port: s.listen_port,
        listen_path: s.listen_path.clone(),
        command: s.command.clone(),
        args: s.args.clone(),
        run_as: s.run_as,
        allow_root: s.allow_root,
        env: s
            .env
            .iter()
            .map(|(k, v)| (k.value.clone(), v.value.clone()))
            .collect(),
        credentials: s
            .credentials
            .iter()
            .map(|c| CredentialRef {
                secret: c.secret.value.clone(),
                env: c.env.value.clone(),
            })
            .collect(),
        backends: s
            .backends
            .iter()
            .map(|b| BackendIr {
                target: b.target.value.clone(),
                ports: b.ports.clone(),
            })
            .collect(),
        resources: s.resources,
        health: s.health.clone(),
        mcp: s.mcp.clone(),
        response_headers_timeout: s.response_headers_timeout,
        tools: tools.collect(),
        source: source(&d.file, None),
    }
}

/// E0407 (server): `registry_auth` and every credential must be a stored tool secret.
fn missing_secrets(
    project: &ProjectName,
    d: &Doc<ToolServerDoc>,
    env: &CompileEnv,
) -> Vec<Diagnostic> {
    let Some(server_env) = &env.server else {
        return Vec::new();
    };
    let s = &d.doc;
    let known = server_env.tool_secrets.get(project);
    let secrets = s
        .registry_auth
        .iter()
        .chain(s.credentials.iter().map(|c| &c.secret));
    secrets
        .filter(|x| known.is_none_or(|k| !k.contains(&x.value)))
        .map(|secret| {
            let message = format!(
                "tool secret `{}` is not stored in project `{project}`",
                secret.value
            );
            report(
                DiagCode::E0407,
                (&d.file, secret.span),
                message,
                None,
                DiagOrigin::Server,
            )
        })
        .collect()
}

/// E0401 when the server is not in the project. The rules are checked either way (E0502), and
/// their patterns are expanded when the server exists (E0405).
fn ruleset(
    project: &ProjectName,
    d: &Doc<RulesetDoc>,
    servers: &BTreeMap<ServerName, ToolServerIr>,
    diags: &mut Vec<Diagnostic>,
) -> Option<Resolved> {
    let r = &d.doc;
    let declared = servers.get(&r.server.value).map(|s| &s.tools);
    if declared.is_none() {
        let message = format!(
            "`{}` is not a tool server of project `{project}`",
            r.server.value
        );
        diags.push(error(DiagCode::E0401, (&d.file, r.server.span), message));
    }
    let origin = RuleOrigin::Ruleset {
        name: r.name.value.clone(),
        applies_to_all: r.applies_to_all,
    };
    let prefix = format!("{project}/rulesets/{}", r.name.value);
    let rules = rules(&d.file, &prefix, &origin, &r.rules, declared, diags);
    Some(Resolved {
        server: r.server.value.clone(),
        applies_to_all: r.applies_to_all,
        rules: rules?,
    })
}

/// Every rule is resolved, so every error is reported; `None` if any failed.
fn rules(
    file: &RepoPath,
    prefix: &str,
    origin: &RuleOrigin,
    rules: &[Rule],
    declared: Option<&BTreeMap<ToolName, ToolDeclIr>>,
    diags: &mut Vec<Diagnostic>,
) -> Option<Vec<RuleIr>> {
    let resolved: Vec<Option<RuleIr>> = rules
        .iter()
        .map(|r| rule(file, prefix, origin, r, declared, diags))
        .collect();
    resolved.into_iter().collect()
}

fn rule(
    file: &RepoPath,
    prefix: &str,
    origin: &RuleOrigin,
    r: &Rule,
    declared: Option<&BTreeMap<ToolName, ToolDeclIr>>,
    diags: &mut Vec<Diagnostic>,
) -> Option<RuleIr> {
    let predicates: Vec<Option<PredicateIr>> = r
        .when
        .iter()
        .enumerate()
        .map(|(i, p)| predicate(file, i, p, diags))
        .collect();
    let tools = match tools::expand(file, &r.tools, declared?) {
        Ok(t) => t,
        Err(e) => {
            diags.extend(e);
            return None;
        }
    };
    let id = RuleId::new(format!("{prefix}#{}", r.id.value)).ok();
    if id.is_none() {
        diags.push(error(
            DiagCode::E0204,
            (file, r.id.span),
            "invalid rule id".to_owned(),
        ));
    }
    let predicates: Option<Vec<PredicateIr>> = predicates.into_iter().collect();
    Some(RuleIr {
        id: id?,
        outcome: r.outcome,
        tools,
        tool_patterns: r.tools.iter().map(|t| t.value.clone()).collect(),
        predicates: predicates?,
        reason: r.reason.as_ref().map(|s| s.value.clone()),
        ask: r.ask.clone(),
        description: r.description.clone(),
        origin: origin.clone(),
        source: source(file, Some(r.span)),
    })
}

/// POL-015: a `regex` or `glob` operand must compile (shape checked only its length).
fn predicate(
    file: &RepoPath,
    index: usize,
    p: &Predicate,
    diags: &mut Vec<Diagnostic>,
) -> Option<PredicateIr> {
    let bad = match &p.op {
        PredicateOp::Regex(x) | PredicateOp::NotRegex(x) => compile_regex(x).err(),
        PredicateOp::Glob(g) | PredicateOp::NotGlob(g) => compile_glob(g).err(),
        _ => None,
    };
    if let Some(e) = bad {
        let at = (file, p.span);
        diags.push(report(
            DiagCode::E0502,
            at,
            e.to_string(),
            Some("POL-015"),
            DiagOrigin::Local,
        ));
        return None;
    }
    let Ok(index) = u16::try_from(index) else {
        let message = "too many predicates in one rule".to_owned();
        diags.push(error(DiagCode::E0205, (file, p.span), message));
        return None;
    };
    Some(PredicateIr {
        index,
        path: p.path.value.clone(),
        op: p.op.clone(),
        each: p.each,
        source: source(file, Some(p.span)),
    })
}

/// One project's resolved parts, for its agents.
struct Cx<'a> {
    project: &'a ProjectName,
    servers: &'a BTreeMap<ServerName, ToolServerIr>,
    docs: &'a ProjectDocs,
    rulesets: &'a BTreeMap<RulesetName, Resolved>,
}

fn agent(cx: &Cx<'_>, d: &Doc<AgentDoc>, env: &CompileEnv, diags: &mut Vec<Diagnostic>) -> AgentIr {
    let a = &d.doc;
    let key = AgentKey {
        project: cx.project.clone(),
        agent: a.name.value.clone(),
    };
    if let Some(server_env) = &env.server {
        let known = server_env.registered_providers.get(cx.project);
        for p in a
            .providers
            .iter()
            .filter(|p| known.is_none_or(|k| !k.contains_key(&p.value)))
        {
            let message = format!(
                "provider `{}` is not registered in project `{}`",
                p.value, cx.project
            );
            diags.push(report(
                DiagCode::E0404,
                (&d.file, p.span),
                message,
                Some("POL-004"),
                DiagOrigin::Server,
            ));
        }
    }
    let prefix = format!("{}/agents/{}", cx.project, a.name.value);
    let mut tool_access = BTreeMap::new();
    for entry in &a.tool_access {
        if let Some((access, server)) = access(cx, &d.file, &prefix, entry, diags) {
            diags.extend(tools::lint((&d.file, entry.span), &access, server));
            tool_access.insert(access.server.clone(), access);
        }
    }
    AgentIr {
        runtime: runtime(key.clone(), a),
        key,
        description: a.description.clone(),
        labels: a.labels.clone(),
        tool_access,
        source: source(&d.file, None),
    }
}

/// E0401 for an unknown server, E0403 for an unknown ruleset and E0406 for one bound to another
/// server. The effective rules are the inline ones, the listed rulesets' and every `applies_to:
/// all` ruleset of the server.
fn access<'s>(
    cx: &Cx<'s>,
    file: &RepoPath,
    prefix: &str,
    a: &ToolAccess,
    diags: &mut Vec<Diagnostic>,
) -> Option<(ToolAccessIr, &'s ToolServerIr)> {
    let server = cx.servers.get(&a.server.value);
    if server.is_none() {
        let message = format!(
            "`{}` is not a tool server of project `{}`",
            a.server.value, cx.project
        );
        diags.push(error(DiagCode::E0401, (file, a.server.span), message));
    }
    let declared = server.map(|s| &s.tools);
    let inline = rules(file, prefix, &RuleOrigin::Agent, &a.rules, declared, diags);
    let mut listed = Vec::new();
    for r in &a.rulesets {
        let Some(doc) = cx.docs.rulesets.get(&r.value) else {
            let message = format!(
                "ruleset `{}` does not exist in project `{}`",
                r.value, cx.project
            );
            diags.push(error(DiagCode::E0403, (file, r.span), message));
            continue;
        };
        if server.is_some() && doc.doc.server.value != a.server.value {
            let message = format!(
                "ruleset `{}` is bound to server `{}`, not `{}`",
                r.value, doc.doc.server.value, a.server.value
            );
            diags.push(error(DiagCode::E0406, (file, r.span), message));
        } else if let Some(res) = cx.rulesets.get(&r.value) {
            listed.extend(res.rules.iter().cloned());
        }
    }
    let (server, mut rules) = (server?, inline?);
    rules.extend(listed);
    let all = cx
        .rulesets
        .values()
        .filter(|r| r.applies_to_all && r.server == a.server.value);
    rules.extend(all.flat_map(|r| r.rules.iter().cloned()));
    let methods: BTreeSet<McpMethod> = DEFAULT_METHODS
        .iter()
        .filter_map(|m| McpMethod::new(*m).ok())
        .chain(a.methods.iter().map(|m| m.value.clone()))
        .collect();
    let access = ToolAccessIr {
        server: a.server.value.clone(),
        methods,
        rules,
    };
    Some((access, server))
}

/// The schema part of the runtime intent; `ir::build` derives the rest (injected env, tool
/// endpoints, sorting).
fn runtime(agent: AgentKey, a: &AgentDoc) -> RuntimeIntent {
    let binaries: Vec<_> = a.binaries.iter().map(|b| b.value.clone()).collect();
    let egress = a.egress.iter().map(|e| EgressIntent {
        name: e.name.value.clone(),
        host: e.host.value.clone(),
        ports: e.ports.clone(),
        allowed_ips: e.allowed_ips.iter().map(|i| i.value).collect(),
        kind: e.kind.clone(),
        binaries: if e.binaries.is_empty() {
            binaries.clone()
        } else {
            e.binaries.iter().map(|b| b.value.clone()).collect()
        },
    });
    RuntimeIntent {
        agent,
        image: a.image.value.clone(),
        argv: a.command.iter().chain(&a.args).cloned().collect(),
        env: a
            .env
            .iter()
            .map(|(k, v)| (k.value.clone(), v.value.clone()))
            .collect(),
        resources: a.resources,
        restart: a.restart,
        providers: a.providers.iter().map(|p| p.value.clone()).collect(),
        egress: egress.collect(),
        binaries,
        tool_endpoints: Vec::new(),
    }
}
