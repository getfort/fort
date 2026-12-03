//! SRE-007: the shipped SRE policy (`examples/sre/policy`) compiles, through the real compiler
//! and the runtime mapping, to the OpenShell policy of design/14 §2.6: the `anthropic` provider's
//! endpoints and the relay endpoint for `ops`, nothing else.
//!
//! `CompiledSandbox` keeps the OpenShell types private (ARC-001), so the test reads its
//! pretty-printed `Debug` text. The generated maps are `HashMap`s, whose order changes per
//! process; [`sorted_debug`] sorts every string-keyed map in that text so the snapshot is stable.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use fort_core::policy_ir::{BackendTarget, EnvName, IpNet, PolicyIr, ProjectName, ServerName};
use fort_core::provider::{
    CredentialMode, ProviderEnv, ProviderId, ProviderKind, ProviderName, ProviderParams,
    ProviderProfiles as _, ProviderRecord, ProviderStatus,
};
use fort_core::runtime::LandlockCompatibility;
use fort_core::toolhost::{BackendHost, ForbiddenDestinations};
use fort_core::{AgentId, BundleHash, Generation, ProjectId};
use fort_openshell::compile::{DeployContext, HostEnv, compile_runtime_policy};
use fort_openshell::profiles::Templates;
use fort_warden_policy::ir::runtime::runtime_intents;
use fort_warden_policy::{BundleSource, CompileEnv, ReferenceEngine, compile};
use ulid::Ulid;

const SRE_TOOLS: [&str; 6] = [
    "get_logs",
    "query_metrics",
    "list_deployments",
    "describe_deployment",
    "restart_deployment",
    "rollback_deployment",
];

/// One line of pretty `Debug` text and, when it opens a block, the lines inside and the one
/// that closes it.
struct Node {
    line: String,
    children: Vec<Node>,
    close: Option<String>,
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn opens(line: &str) -> bool {
    line.ends_with('{') || line.ends_with('[') || line.ends_with('(')
}

/// The nodes at `depth` from `lines[*i]` on, until a line indented less.
fn parse(lines: &[&str], i: &mut usize, depth: usize) -> Vec<Node> {
    let mut out = Vec::new();
    while let Some(line) = lines.get(*i) {
        if indent(line) < depth {
            break;
        }
        assert_eq!(indent(line), depth, "unexpected indent: {line}");
        *i += 1;
        let mut node = Node {
            line: (*line).to_owned(),
            children: Vec::new(),
            close: None,
        };
        if opens(line) {
            node.children = parse(lines, i, depth + 4);
            node.close = Some((*lines.get(*i).expect("a closing line")).to_owned());
            *i += 1;
        }
        out.push(node);
    }
    out
}

/// Sorts the entries of every `{ "key": … }` block; struct fields and lists keep their order.
fn sort(nodes: &mut [Node]) {
    for n in nodes.iter_mut() {
        sort(&mut n.children);
        let map = n.line.ends_with('{')
            && !n.children.is_empty()
            && n.children
                .iter()
                .all(|c| c.line.trim_start().starts_with('"'));
        if map {
            n.children.sort_by_key(render);
        }
    }
}

fn render(n: &Node) -> String {
    let mut s = n.line.clone();
    for c in &n.children {
        s.push('\n');
        s.push_str(&render(c));
    }
    if let Some(close) = &n.close {
        s.push('\n');
        s.push_str(close);
    }
    s
}

/// `{value:#?}` with every string-keyed map sorted.
fn sorted_debug(value: &impl std::fmt::Debug) -> (String, Vec<Node>) {
    let text = format!("{value:#?}");
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    let mut nodes = parse(&lines, &mut i, 0);
    assert_eq!(i, lines.len(), "the whole text parsed");
    sort(&mut nodes);
    let out = nodes.iter().map(render).collect::<Vec<_>>().join("\n");
    (out, nodes)
}

/// The first node, depth first, whose line starts with `prefix` (indentation ignored).
fn find<'a>(nodes: &'a [Node], prefix: &str) -> &'a Node {
    fn go<'a>(nodes: &'a [Node], prefix: &str) -> Option<&'a Node> {
        nodes.iter().find_map(|n| {
            if n.line.trim_start().starts_with(prefix) {
                Some(n)
            } else {
                go(&n.children, prefix)
            }
        })
    }
    go(nodes, prefix).unwrap_or_else(|| panic!("no `{prefix}` in the compiled sandbox"))
}

/// The keys of a map node.
fn keys(n: &Node) -> Vec<String> {
    n.children
        .iter()
        .map(|c| c.line.trim_start().split('"').nth(1).unwrap().to_owned())
        .collect()
}

fn policy_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/sre/policy")
}

/// The real compiler's IR, with the shipped provider profiles.
fn ir() -> PolicyIr {
    let profiles = Templates::new();
    let env = CompileEnv {
        engine: Arc::new(ReferenceEngine),
        provider_hosts: profiles.shipped_hosts(),
        provider_env_names: profiles.shipped_env_names(),
        server: None,
        allow_reserved_projects: false,
    };
    let compiled = compile(&BundleSource::Dir(policy_dir()), &env).unwrap();
    assert!(compiled.warnings.is_empty(), "{:?}", compiled.warnings);
    compiled.ir
}

/// The project's Ready `anthropic` provider, as `fort provider add anthropic` registers it.
fn anthropic() -> ProviderRecord {
    ProviderRecord {
        id: ProviderId::from_ulid(Ulid::from_parts(2, 1)),
        project_id: ProjectId::from_ulid(Ulid::from_parts(1, 2)),
        name: ProviderName::new("anthropic").unwrap(),
        kind: ProviderKind::Anthropic,
        mode: CredentialMode::ApiKey,
        params: ProviderParams::Anthropic {
            auth: fort_core::provider::AnthropicAuth::XApiKey,
        },
        template_version: 1,
        profile_id: "arc-sre-anthropic".to_owned(),
        profile_sha256: [0; 32],
        env: ProviderEnv {
            credential: vec![EnvName::new("ANTHROPIC_API_KEY").unwrap()],
            plain: Vec::new(),
        },
        status: ProviderStatus::Ready {},
    }
}

/// Fixed ids and hashes, so the snapshot is stable; `forbidden` is the real set: the ops
/// backends, the tools subnet and docker0 (PRV-010).
fn ctx(ir: &PolicyIr) -> DeployContext {
    let tools_subnet = IpNet::from_str("172.30.0.0/24").unwrap();
    let docker0 = "172.17.0.1".parse().unwrap();
    let project = ir.projects.get(&ProjectName::new("sre").unwrap()).unwrap();
    let ops = project
        .tool_servers
        .get(&ServerName::new("ops").unwrap())
        .unwrap();
    let tool_backends = ops
        .backends
        .iter()
        .map(|b| {
            let host = match &b.target {
                BackendTarget::Host(host) => BackendHost::Host {
                    host: host.clone(),
                    ports: b.ports.clone(),
                },
                BackendTarget::Cidr(net) => BackendHost::Cidr {
                    net: *net,
                    ports: b.ports.clone(),
                },
            };
            (ops.name.clone(), host)
        })
        .collect();
    DeployContext {
        agent_id: AgentId::from_ulid(Ulid::from_parts(1, 7)),
        generation: Generation::new(1).unwrap(),
        bundle_hash: BundleHash::from_bytes([0xab; 32]),
        host: HostEnv {
            relay_host: "host.openshell.internal".into(),
            relay_port: 7450,
            docker0_ip: docker0,
            tools_subnet,
            middleware_name: "fort-mcp".into(),
            landlock_compatibility: LandlockCompatibility::HardRequirement,
            allow_insecure_http: false,
        },
        providers: BTreeMap::from([(ProviderName::new("anthropic").unwrap(), anthropic())]),
        forbidden: Arc::new(ForbiddenDestinations {
            tool_backends,
            implicit: vec![
                BackendHost::Cidr {
                    net: tools_subnet,
                    ports: None,
                },
                BackendHost::Cidr {
                    net: IpNet::from_str("172.17.0.1/32").unwrap(),
                    ports: None,
                },
            ],
        }),
    }
}

/// Whitespace removed, so a check can span pretty-printed lines.
fn squash(s: &str) -> String {
    s.split_whitespace().collect()
}

/// `arc_llm_anthropic`: the provider's one host and PRV-001's three rules (POL-004).
fn check_llm(rule: &Node) {
    let llm = render(rule);
    assert_eq!(llm.matches("host: ").count(), 1, "{llm}");
    assert!(llm.contains("host: \"api.anthropic.com\""), "{llm}");
    assert!(squash(&llm).contains("ports:[443,]"), "{llm}");
    assert_eq!(llm.matches("L7Rule {").count(), 3, "PRV-001's rules: {llm}");
    for (method, path) in [
        ("POST", "/v1/messages"),
        ("GET", "/api/claude_code/settings"),
        ("GET", "/api/claude_code/policy_limits"),
    ] {
        let want = format!("method:\"{method}\",path:\"{path}\"");
        assert!(squash(&llm).contains(&want), "{want}: {llm}");
    }
}

/// `arc_tools`: the relay endpoint for `ops`, strict MCP, exactly the six tool names, no deny
/// list (POL-005).
fn check_tools(rule: &Node) {
    let tools = render(rule);
    assert_eq!(tools.matches("host: ").count(), 1, "{tools}");
    let flat = squash(&tools);
    for want in [
        "host:\"host.openshell.internal\"",
        "path:\"/tools/ops/mcp\"",
        "allowed_ips:[\"172.17.0.1/32\",]",
        "ports:[7450,]",
        "protocol:\"mcp\"",
        "deny_rules:[],",
        "json_rpc_max_body_bytes:65536,",
        "strict_tool_names:Some(true,)",
        "allow_all_known_mcp_methods:Some(false,)",
    ] {
        assert!(flat.contains(want), "{want}: {tools}");
    }
    let names: String = SRE_TOOLS.map(|t| format!("\"{t}\",")).concat();
    let mut sorted = SRE_TOOLS;
    sorted.sort_unstable();
    let sorted: String = sorted.map(|t| format!("\"{t}\",")).concat();
    assert!(
        flat.contains(&format!("any:[{sorted}]")) || flat.contains(&format!("any:[{names}]")),
        "exactly the six tools: {tools}"
    );
}

/// Exactly one gate entry, failing closed (POL-006).
fn check_gate(gates: &Node) {
    assert_eq!(keys(gates), ["fort"]);
    let gate = render(gates.children.first().unwrap());
    assert!(gate.contains("middleware: \"fort-mcp\""), "{gate}");
    assert!(gate.contains("on_error: \"fail_closed\""), "{gate}");
}

/// Every endpoint enforces and none skips TLS (POL-019); no ops backend is reachable directly
/// (POL-007).
fn check_whole(text: &str) {
    assert_eq!(text.matches("enforcement: ").count(), 2, "{text}");
    assert_eq!(text.matches("enforcement: Enforce,").count(), 2, "{text}");
    assert!(!text.contains("Skip"), "{text}");
    for backend in [
        "k8s-api.internal.example.com",
        "prometheus.monitoring.internal",
        "loki.monitoring.internal",
        "10.20.",
    ] {
        assert!(!text.contains(backend), "{backend}: {text}");
    }
}

#[test]
fn sre_007_compile_snapshot() {
    // contract: SRE-007 (design/14 §2.6; also POL-004, POL-005, POL-006, POL-019 per §7)
    let ir = ir();
    let intents = runtime_intents(&ir);
    let [(key, intent)] = intents.as_slice() else {
        panic!("one agent in the SRE bundle: {intents:?}");
    };
    assert_eq!(key.to_string(), "sre/sre-agent");
    let sandbox = compile_runtime_policy(intent, &ctx(&ir)).unwrap();
    let (text, nodes) = sorted_debug(&sandbox);

    // Only the provider's rule and the relay rule: no egress (`egress: []`).
    let rules = find(&nodes, "network_policies:");
    assert_eq!(keys(rules), ["arc_llm_anthropic", "arc_tools"]);
    check_llm(rules.children.first().unwrap());
    check_tools(rules.children.get(1).unwrap());
    check_gate(find(&nodes, "network_middlewares:"));
    check_whole(&text);

    insta::assert_snapshot!("sre_007_compile_snapshot", text);
}
