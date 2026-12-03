//! IR fixture helpers: IR parts built directly (the compiler is M02c) and passed through
//! `build_ir`. The worked examples built from them (`examples_tests`) are committed as JSON under
//! `tests/vectors/decisions/` so the Cedar engine's tests (M02f) read the same IR.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use fort_core::BundleHash;
use fort_core::policy_ir::{
    AgentIr, AgentKey, AgentResources, AskOptions, HealthCheck, JsonPath, McpOptions, McpVersion,
    Outcome, PathSegment, PolicyIr, PredicateIr, PredicateOp, ProjectIr, Quantifier, RestartPolicy,
    RuleIr, RuleOrigin, RuntimeIntent, SourceRef, StepUpRequirement, ToolAccessIr, ToolDeclIr,
    ToolResources, ToolServerIr,
};

use crate::eval::compile_glob;
use crate::ir::{IrParts, build_ir};

/// Parses a validated name; fixtures are static, so a bad one is a test bug.
pub(crate) fn n<T: FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

pub(crate) fn src(file: &str) -> SourceRef {
    SourceRef {
        file: n(file),
        line: 1,
        column: 1,
    }
}

/// `$.a.b`, `$.tags[*]`, `$.items[2].name`: the fixtures' subset of the path grammar.
pub(crate) fn path(text: &str) -> JsonPath {
    let mut segments = Vec::new();
    for part in text.strip_prefix("$.").unwrap().split('.') {
        let (key, rest) = part
            .split_once('[')
            .map_or((part, None), |(k, r)| (k, Some(r)));
        segments.push(PathSegment::Key(key.into()));
        match rest.map(|r| r.trim_end_matches(']')) {
            None => {}
            Some("*") => segments.push(PathSegment::Wildcard),
            Some(i) => segments.push(PathSegment::Index(i.parse().unwrap())),
        }
    }
    JsonPath {
        text: text.into(),
        segments,
    }
}

/// A rule's tools: the declared names it reaches and the patterns as written.
pub(crate) struct Tools {
    names: BTreeSet<String>,
    patterns: Vec<String>,
}

/// Names written out literally are their own patterns.
impl From<BTreeSet<String>> for Tools {
    fn from(names: BTreeSet<String>) -> Self {
        let patterns = names.iter().cloned().collect();
        Self { names, patterns }
    }
}

/// A rule with `each` defaulted as the compiler does: `all` in allow rules, `any` otherwise.
pub(crate) fn rule(
    id: &str,
    outcome: Outcome,
    tools: impl Into<Tools>,
    when: Vec<(&str, PredicateOp)>,
    reason: Option<&str>,
    ask: Option<AskOptions>,
) -> RuleIr {
    let each = if outcome == Outcome::Allow {
        Quantifier::All
    } else {
        Quantifier::Any
    };
    let tools = tools.into();
    let file = id.split('#').next().unwrap();
    let predicates = when
        .into_iter()
        .enumerate()
        .map(|(i, (p, op))| {
            let path = path(p);
            let wildcard = path.segments.contains(&PathSegment::Wildcard);
            PredicateIr {
                index: u16::try_from(i).unwrap(),
                path,
                op,
                each: wildcard.then_some(each),
                source: src(&format!("{file}.yaml")),
            }
        })
        .collect();
    let origin = match file.split('/').collect::<Vec<_>>().as_slice() {
        [_, "rulesets", name] => RuleOrigin::Ruleset {
            name: n(name),
            applies_to_all: *name == "ops-guardrails",
        },
        _ => RuleOrigin::Agent,
    };
    RuleIr {
        id: n(id),
        outcome,
        tools: tools.names.iter().map(|t| n(t)).collect(),
        tool_patterns: tools.patterns.iter().map(|t| n(t)).collect(),
        predicates,
        reason: reason.map(n),
        ask,
        description: String::new(),
        origin,
        source: src(&format!("{file}.yaml")),
    }
}

/// The declared tools of `declared` that match any of `patterns` (`*`, `?`).
pub(crate) fn expand(declared: &[&str], patterns: &[&str]) -> Tools {
    let matchers: Vec<_> = patterns
        .iter()
        .map(|p| compile_glob(&n(p)).unwrap())
        .collect();
    let names = declared
        .iter()
        .filter(|t| matchers.iter().any(|m| m.is_match(t)))
        .map(|t| (*t).to_string())
        .collect();
    Tools {
        names,
        patterns: patterns.iter().map(|p| (*p).to_string()).collect(),
    }
}

pub(crate) fn ask(expiry_mins: u64, run_grant: bool, summary: Option<&str>) -> AskOptions {
    AskOptions {
        expiry: Duration::from_mins(expiry_mins),
        allow_run_grant: run_grant,
        summary: summary.map(String::from),
        step_up: StepUpRequirement::Any,
        required_approvals: 1,
    }
}

pub(crate) fn server(project: &str, name: &str, digest: char, tools: &[&str]) -> ToolServerIr {
    ToolServerIr {
        project: n(project),
        name: n(name),
        description: String::new(),
        image: n(&format!(
            "ghcr.io/acme/{name}@sha256:{}",
            digest.to_string().repeat(64)
        )),
        registry_auth: None,
        listen_port: 8080,
        listen_path: "/mcp".into(),
        command: vec![],
        args: vec![],
        run_as: None,
        allow_root: false,
        env: BTreeMap::new(),
        credentials: vec![],
        backends: vec![],
        resources: ToolResources {
            cpus_milli: 500,
            memory_mb: 256,
            pids: 256,
        },
        health: HealthCheck::Tcp,
        mcp: McpOptions {
            versions: BTreeSet::from([
                McpVersion::V2025_03_26,
                McpVersion::V2025_06_18,
                McpVersion::V2025_11_25,
            ]),
            max_body_bytes: 1_048_576,
        },
        response_headers_timeout: Duration::from_mins(2),
        tools: tools
            .iter()
            .map(|t| {
                let decl = ToolDeclIr {
                    name: n(t),
                    description: String::new(),
                    destructive: false,
                };
                (n(t), decl)
            })
            .collect(),
        source: src(&format!("projects/{project}/tool-servers/{name}.yaml")),
    }
}

/// The ENF-006 default methods.
pub(crate) fn default_methods() -> BTreeSet<fort_core::policy_ir::McpMethod> {
    [
        "initialize",
        "notifications/initialized",
        "notifications/cancelled",
        "tools/list",
        "ping",
    ]
    .iter()
    .map(|m| n(m))
    .collect()
}

pub(crate) fn agent(
    project: &str,
    name: &str,
    digest: char,
    providers: &[&str],
    access: Vec<(&str, Vec<RuleIr>)>,
) -> AgentIr {
    let key = AgentKey {
        project: n(project),
        agent: n(name),
    };
    let binary = format!("/usr/local/bin/{name}");
    AgentIr {
        key: key.clone(),
        description: String::new(),
        labels: BTreeMap::new(),
        runtime: RuntimeIntent {
            agent: key,
            image: n(&format!(
                "ghcr.io/acme/{name}@sha256:{}",
                digest.to_string().repeat(64)
            )),
            argv: vec![binary.clone()],
            env: BTreeMap::new(),
            resources: AgentResources {
                cpus_milli: 1000,
                memory_mb: 1024,
            },
            restart: RestartPolicy::OnFailure,
            binaries: vec![n(&binary)],
            providers: providers.iter().map(|p| n(p)).collect(),
            egress: vec![],
            tool_endpoints: vec![],
        },
        tool_access: access
            .into_iter()
            .map(|(s, rules)| {
                let entry = ToolAccessIr {
                    server: n(s),
                    methods: default_methods(),
                    rules,
                };
                (n(s), entry)
            })
            .collect(),
        source: src(&format!("projects/{project}/agents/{name}.yaml")),
    }
}

pub(crate) fn project(name: &str, servers: Vec<ToolServerIr>, agents: Vec<AgentIr>) -> ProjectIr {
    ProjectIr {
        name: n(name),
        description: String::new(),
        labels: BTreeMap::new(),
        tool_servers: servers.into_iter().map(|s| (s.name.clone(), s)).collect(),
        agents: agents
            .into_iter()
            .map(|a| (a.key.agent.clone(), a))
            .collect(),
        source: src(&format!("projects/{name}/project.yaml")),
    }
}

pub(crate) fn built(projects: Vec<ProjectIr>, bundle: u8) -> PolicyIr {
    build_ir(IrParts {
        source_schema_version: 1,
        bundle_hash: BundleHash::from_bytes([bundle; 32]),
        projects: projects.into_iter().map(|p| (p.name.clone(), p)).collect(),
    })
    .unwrap()
}
