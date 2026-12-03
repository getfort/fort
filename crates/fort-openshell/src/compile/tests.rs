use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::Arc;

use fort_core::policy_ir::{
    AccessPreset, AgentKey, AgentName, AgentResources, BinaryPattern, EgressIntent, EgressKind,
    EgressName, EnvName, HostPattern, HttpMethodOrAny, ImageRef, IpNet, McpMethod, McpVersion,
    PathGlob, ProjectName, ProviderName, RestAccess, RestRule, RestartPolicy, RuntimeIntent,
    ServerName, ToolEndpointIntent, ToolName,
};
use fort_core::runtime::LandlockCompatibility;
use fort_core::toolhost::ForbiddenDestinations;
use fort_core::{AgentId, BundleHash, Generation};
use prost_types::value::Kind;
use ulid::Ulid;

use super::filesystem::{BASELINE_READ_ONLY, BASELINE_READ_WRITE};
use super::middleware::policy_shape;
use super::*;
use crate::pb::openshell::sandbox::v1::{NetworkEnforcementMode, NetworkTlsMode};

const PYTHON: &str = "/usr/local/bin/python3.12";
pub(super) const SRE_TOOLS: [&str; 6] = [
    "get_logs",
    "query_metrics",
    "list_deployments",
    "describe_deployment",
    "restart_deployment",
    "rollback_deployment",
];

pub(super) fn ctx() -> DeployContext {
    DeployContext {
        agent_id: AgentId::from_ulid(Ulid::from_parts(1, 7)),
        generation: Generation::new(3).unwrap(),
        bundle_hash: BundleHash::from_bytes([0xab; 32]),
        host: HostEnv {
            relay_host: "host.openshell.internal".into(),
            relay_port: 7450,
            docker0_ip: "172.17.0.1".parse().unwrap(),
            tools_subnet: IpNet::from_str("172.30.0.0/24").unwrap(),
            middleware_name: "fort-mcp".into(),
            landlock_compatibility: LandlockCompatibility::HardRequirement,
            allow_insecure_http: false,
        },
        // `sre()` declares `anthropic`.
        providers: BTreeMap::from([(
            ProviderName::new("anthropic").unwrap(),
            super::providers_tests::anthropic("anthropic"),
        )]),
        forbidden: Arc::new(ForbiddenDestinations {
            tool_backends: Vec::new(),
            implicit: Vec::new(),
        }),
    }
}

pub(super) fn tool(server: &str, prefilter: &[&str], denied: &[&str]) -> ToolEndpointIntent {
    let methods = [
        "initialize",
        "notifications/initialized",
        "notifications/cancelled",
        "tools/list",
        "ping",
    ];
    ToolEndpointIntent {
        server: ServerName::new(server).unwrap(),
        relay_path: format!("/tools/{server}/mcp"),
        mcp_versions: BTreeSet::from([
            McpVersion::V2025_03_26,
            McpVersion::V2025_06_18,
            McpVersion::V2025_11_25,
        ]),
        max_body_bytes: 65_536,
        allowed_methods: methods
            .iter()
            .map(|m| McpMethod::new(*m).unwrap())
            .collect(),
        prefilter_tools: prefilter
            .iter()
            .map(|t| ToolName::new(*t).unwrap())
            .collect(),
        denied_tools: denied.iter().map(|t| ToolName::new(*t).unwrap()).collect(),
    }
}

/// design/14's SRE agent.
pub(super) fn sre() -> RuntimeIntent {
    RuntimeIntent {
        agent: AgentKey {
            project: ProjectName::new("acme").unwrap(),
            agent: AgentName::new("sre-agent").unwrap(),
        },
        image: ImageRef::from_str(&format!("ghcr.io/acme/sre-agent@sha256:{}", "c".repeat(64)))
            .unwrap(),
        argv: vec![PYTHON.into(), "-m".into(), "sre_agent".into()],
        env: BTreeMap::from([(
            EnvName::new("FORT_TOOL_OPS_URL").unwrap(),
            "http://host.openshell.internal:7450/tools/ops/mcp".into(),
        )]),
        resources: AgentResources {
            cpus_milli: 500,
            memory_mb: 512,
        },
        restart: RestartPolicy::OnFailure,
        binaries: vec![BinaryPattern::new(PYTHON).unwrap()],
        providers: BTreeSet::from([ProviderName::new("anthropic").unwrap()]),
        egress: Vec::new(),
        tool_endpoints: vec![tool("ops", &SRE_TOOLS, &[])],
    }
}

fn egress_rest() -> EgressIntent {
    EgressIntent {
        name: EgressName::new("github").unwrap(),
        host: HostPattern::new("api.github.com").unwrap(),
        ports: BTreeSet::from([443]),
        allowed_ips: Vec::new(),
        kind: EgressKind::Rest(RestAccess::Rules(vec![RestRule {
            method: HttpMethodOrAny::Get,
            path: PathGlob::new("/repos/**").unwrap(),
        }])),
        binaries: vec![BinaryPattern::new(PYTHON).unwrap()],
    }
}

pub(super) fn policy(c: &CompiledSandbox) -> &SandboxPolicy {
    c.spec().policy.as_ref().unwrap()
}

/// The policy with its maps sorted, for snapshots.
fn sorted(p: &SandboxPolicy) -> String {
    let rules: BTreeMap<_, _> = p.network_policies.iter().collect();
    let gates: BTreeMap<_, _> = p.network_middlewares.iter().collect();
    format!(
        "version: {}\n{:#?}\n{:#?}\n{:#?}\n{rules:#?}\n{gates:#?}",
        p.version, p.filesystem, p.landlock, p.process
    )
}

#[test]
fn rtm_012_baseline_filesystem() {
    // contract: RTM-012
    let mut c = ctx();
    for (landlock, want) in [
        (LandlockCompatibility::HardRequirement, "hard_requirement"),
        (LandlockCompatibility::BestEffort, "best_effort"),
    ] {
        c.host.landlock_compatibility = landlock;
        let out = compile_runtime_policy(&sre(), &c).unwrap();
        let p = policy(&out);
        let fs = p.filesystem.as_ref().unwrap();
        assert!(!fs.include_workdir);
        assert_eq!(fs.read_only, BASELINE_READ_ONLY.map(str::to_owned));
        assert_eq!(fs.read_write, BASELINE_READ_WRITE.map(str::to_owned));
        assert_eq!(p.landlock.as_ref().unwrap().compatibility, want);
        let proc = p.process.as_ref().unwrap();
        assert!(proc.run_as_user.is_empty() && proc.run_as_group.is_empty());
        assert_eq!(p.version, 1);
    }
}

#[test]
fn pol_005_mcp_versions_and_body_limit() {
    // contract: POL-005
    let mut intent = sre();
    intent
        .tool_endpoints
        .push(tool("github", &["get_issue"], &["delete_repo"]));
    let out = compile_runtime_policy(&intent, &ctx()).unwrap();
    let tools = &policy(&out).network_policies["arc_tools"];
    assert_eq!(tools.endpoints.len(), 2);
    for (e, t) in tools.endpoints.iter().zip(&intent.tool_endpoints) {
        let mcp = e.mcp.as_ref().unwrap();
        let want: Vec<String> = t
            .mcp_versions
            .iter()
            .map(|v| relay::version(*v).to_owned())
            .collect();
        assert_eq!(mcp.versions, want);
        assert_eq!(e.json_rpc_max_body_bytes, 65_536);
        assert_eq!(e.path, t.relay_path);
        assert_eq!(e.allowed_ips, ["172.17.0.1/32"]);
        assert_eq!(e.ports, [7450]);
    }
}

#[test]
fn pol_006_single_gate_entry() {
    // contract: POL-006
    let out = compile_runtime_policy(&sre(), &ctx()).unwrap();
    let p = policy(&out);
    assert_eq!(p.network_middlewares.len(), 1);
    let g = &p.network_middlewares["fort"];
    assert_eq!(
        (g.name.as_str(), g.middleware.as_str()),
        ("fort", "fort-mcp")
    );
    assert_eq!((g.on_error.as_str(), g.order), ("fail_closed", 0));
    let sel = g.endpoints.as_ref().unwrap();
    assert_eq!(sel.include, ["host.openshell.internal"]);
    assert!(sel.exclude.is_empty());
    let cfg = &g.config.as_ref().unwrap().fields;
    let keys: Vec<&str> = cfg.keys().map(String::as_str).collect();
    assert_eq!(keys, ["agent_id", "bundle_hash", "generation", "kind"]);
    assert_eq!(cfg["generation"].kind, Some(Kind::NumberValue(3.0)));
    assert_eq!(
        cfg["bundle_hash"].kind,
        Some(Kind::StringValue("ab".repeat(32)))
    );
    assert_eq!(
        cfg["agent_id"].kind,
        Some(Kind::StringValue(ctx().agent_id.to_string()))
    );
    assert_eq!(cfg["kind"].kind, Some(Kind::StringValue("mcp".into())));
    insta::assert_snapshot!("pol_006_sre_policy", sorted(p));
}

/// POL-019 on one compiled policy; `Err` names the first field that could fail open.
pub(super) fn fail_closed(p: &SandboxPolicy) -> Result<(), String> {
    for (key, rule) in &p.network_policies {
        for e in &rule.endpoints {
            let at = |what: &str| Err(format!("{key} {}: {what}", e.host));
            if e.enforcement != NetworkEnforcementMode::Enforce as i32 {
                return at("enforcement");
            }
            if e.tls == NetworkTlsMode::Skip as i32 || e.allow_uninspected_credentials {
                return at("tls or uninspected credentials");
            }
            if matches!(e.host.as_str(), "*" | "**") {
                return at("host");
            }
            if e.protocol == "mcp" {
                let m = e.mcp.as_ref().ok_or("mcp options")?;
                if m.strict_tool_names != Some(true) || m.allow_all_known_mcp_methods != Some(false)
                {
                    return at("mcp options");
                }
            }
            let globbed = e
                .rules
                .iter()
                .filter_map(|r| r.allow.as_ref())
                .flat_map(|a| a.params.values());
            let denied = e.deny_rules.iter().flat_map(|d| d.params.values());
            if globbed.chain(denied).any(|m| !m.glob.is_empty()) {
                return at("tool names must be exact");
            }
        }
    }
    if p.network_middlewares
        .values()
        .any(|m| m.on_error != "fail_closed")
    {
        return Err("middleware on_error".into());
    }
    Ok(())
}

#[test]
fn pol_019_fail_closed_fields() {
    // contract: POL-019, SEC-003
    let mut intent = sre();
    intent.egress.push(egress_rest());
    intent
        .tool_endpoints
        .push(tool("github", &["get_issue"], &["delete_repo"]));
    let out = compile_runtime_policy(&intent, &ctx()).unwrap();
    assert_eq!(fail_closed(policy(&out)), Ok(()));
    let e = &policy(&out).network_policies["arc_egress_github"].endpoints[0];
    assert_eq!(e.protocol, "rest");
    assert_eq!(e.rules[0].allow.as_ref().unwrap().method, "GET");
}

#[test]
fn pol_019_guard_refuses_unsafe_intent() {
    // contract: POL-019, SEC-003
    let refuses = |f: &dyn Fn(&mut RuntimeIntent)| {
        let mut i = sre();
        i.egress.push(egress_rest());
        f(&mut i);
        matches!(
            compile_runtime_policy(&i, &ctx()),
            Err(CompileError::Limit { .. })
        )
    };
    // `*` alone never reaches the guard either: core `HostPattern` refuses it (the guard is
    // defence in depth for an intent built some other way).
    assert!(HostPattern::new("*").is_err());
    // `**` alone never reaches the guard: core `HostPattern` refuses it.
    assert!(HostPattern::new("**").is_err());
    assert!(refuses(&|i| i.binaries.clear()));
    assert!(refuses(&|i| i.egress[0].binaries.clear()));
    assert!(refuses(&|i| i.tool_endpoints[0].mcp_versions.clear()));
    assert!(refuses(&|i| i.tool_endpoints[0].max_body_bytes = 0));
}

#[test]
fn sec_009_digests_in_compiled_policy() {
    // contract: SEC-009
    let out = compile_runtime_policy(&sre(), &ctx()).unwrap();
    let image = &out.spec().template.as_ref().unwrap().image;
    assert_eq!(
        image,
        &format!("ghcr.io/acme/sre-agent@sha256:{}", "c".repeat(64))
    );
}

#[test]
fn icp_009_compiled_shape_matches_interceptor_rule() {
    // contract: ICP-009
    let out = compile_runtime_policy(&sre(), &ctx()).unwrap();
    let shape = policy_shape(policy(&out), "fort-mcp");
    assert_eq!(
        (
            shape.fort_middleware_entries,
            shape.other_middleware_entries,
            shape.fort_entry_fail_open
        ),
        (1, 0, false)
    );
    let mut p = policy(&out).clone();
    let mut extra = p.network_middlewares["fort"].clone();
    extra.middleware = "other".into();
    p.network_middlewares.insert("x".into(), extra);
    assert_eq!(policy_shape(&p, "fort-mcp").other_middleware_entries, 1);
    let mut p = policy(&out).clone();
    p.network_middlewares.get_mut("fort").unwrap().on_error = "fail_open".into();
    assert!(policy_shape(&p, "fort-mcp").fort_entry_fail_open);
}

#[test]
fn pol_sre_agent_snapshot() {
    let out = compile_runtime_policy(&sre(), &ctx()).unwrap();
    let tools = &policy(&out).network_policies["arc_tools"];
    let allow = tools.endpoints[0]
        .rules
        .last()
        .unwrap()
        .allow
        .as_ref()
        .unwrap();
    assert_eq!(allow.method, "tools/call");
    let names: BTreeSet<&str> = allow.params["name"]
        .any
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(names, SRE_TOOLS.into_iter().collect());
    assert!(
        tools.endpoints[0].deny_rules.is_empty(),
        "no deny rules in the SRE bundle"
    );
    let spec = out.spec();
    let spec_view = format!(
        "name: {}\nlabels: {:#?}\nlog_level: {}\ncommand: {:?}\nproviders: {:?}\ntty: {}\nrestart_policy: {}\ntemplate: {:#?}",
        out.name(),
        out.labels(),
        spec.log_level,
        spec.command,
        spec.providers,
        spec.tty,
        spec.restart_policy,
        spec.template
    );
    insta::assert_snapshot!("sre_agent_spec", spec_view);
}

#[test]
fn rtm_sandbox_name_d19() {
    // Computed independently with Python's hashlib over the same input.
    let c = ctx();
    assert_eq!(c.agent_id.to_string(), "00000000010000000000000007");
    assert_eq!(
        labels::sandbox_name(c.agent_id, c.generation),
        "askcocv5dfvz4qg3thi"
    );
    let next = labels::sandbox_name(c.agent_id, Generation::new(4).unwrap());
    assert_ne!(next, "askcocv5dfvz4qg3thi");
    assert_eq!(next.len(), 19);
    assert!(
        next.starts_with('a')
            && next
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    );
}

#[test]
fn spec_resources_shape_l_g6() {
    let out = compile_runtime_policy(&sre(), &ctx()).unwrap();
    let res = out
        .spec()
        .template
        .as_ref()
        .unwrap()
        .resources
        .as_ref()
        .unwrap();
    let keys: Vec<&str> = res.fields.keys().map(String::as_str).collect();
    assert_eq!(keys, ["limits"]);
    let Some(Kind::StructValue(limits)) = &res.fields["limits"].kind else {
        panic!("limits is a struct");
    };
    assert_eq!(
        limits.fields["cpu"].kind,
        Some(Kind::StringValue("500m".into()))
    );
    assert_eq!(
        limits.fields["memory"].kind,
        Some(Kind::StringValue("512Mi".into()))
    );
}

#[test]
fn spec_restart_mapping() {
    use crate::pb::openshell::v1::SandboxRestartPolicy as P;
    for (r, want) in [
        (RestartPolicy::Never, P::Never),
        (RestartPolicy::OnFailure, P::OnFailure),
        (RestartPolicy::Always, P::Always),
    ] {
        let mut i = sre();
        i.restart = r;
        let out = compile_runtime_policy(&i, &ctx()).unwrap();
        assert_eq!(out.spec().restart_policy, want as i32);
    }
}

#[test]
fn limits_env_and_providers() {
    let over = |f: &dyn Fn(&mut RuntimeIntent)| {
        let mut i = sre();
        f(&mut i);
        let mut c = ctx();
        for p in i.providers.iter().filter(|p| p.as_str() != "anthropic") {
            c.providers
                .insert(p.clone(), super::providers_tests::bare(p.as_str()));
        }
        compile_runtime_policy(&i, &c).err()
    };
    let env = |n: usize| {
        move |i: &mut RuntimeIntent| {
            for k in 0..n {
                i.env
                    .insert(EnvName::new(format!("E{k}")).unwrap(), "v".into());
            }
        }
    };
    assert!(
        over(&env(125)).is_none(),
        "128 entries with the fixture's one and anthropic's two"
    );
    assert!(over(&env(126)).is_some());
    assert!(
        over(&|i| {
            i.env
                .insert(EnvName::new("BIG").unwrap(), "x".repeat(8_193));
        })
        .is_some()
    );
    assert!(
        over(&|i| {
            i.env.insert(EnvName::new("OK").unwrap(), "x".repeat(8_192));
        })
        .is_none()
    );
    let providers = |n: usize| {
        move |i: &mut RuntimeIntent| {
            i.providers = (0..n)
                .map(|k| ProviderName::new(format!("p{k}")).unwrap())
                .collect();
        }
    };
    assert!(over(&providers(32)).is_none());
    assert!(over(&providers(33)).is_some());
}

#[test]
fn limits_policy_size() {
    let mut i = sre();
    let many: Vec<String> = (0..30_000).map(|k| format!("tool_{k:05}")).collect();
    let names: Vec<&str> = many.iter().map(String::as_str).collect();
    i.tool_endpoints = vec![tool("ops", &names, &[])];
    assert!(matches!(
        compile_runtime_policy(&i, &ctx()),
        Err(CompileError::Limit { .. })
    ));
}

#[test]
fn egress_preset_and_tcp() {
    let mut i = sre();
    let mut tcp = egress_rest();
    (tcp.name, tcp.kind) = (EgressName::new("pg").unwrap(), EgressKind::Tcp);
    let mut preset = egress_rest();
    (preset.name, preset.kind) = (
        EgressName::new("ro").unwrap(),
        EgressKind::Rest(RestAccess::Preset(AccessPreset::ReadOnly)),
    );
    i.egress = vec![preset, tcp];
    let out = compile_runtime_policy(&i, &ctx()).unwrap();
    let p = policy(&out);
    let ro = &p.network_policies["arc_egress_ro"].endpoints[0];
    assert_eq!(
        ro.access,
        crate::pb::openshell::sandbox::v1::NetworkAccessPreset::ReadOnly as i32
    );
    assert!(ro.rules.is_empty());
    let pg = &p.network_policies["arc_egress_pg"].endpoints[0];
    assert!(pg.protocol.is_empty() && pg.rules.is_empty());
    assert_eq!(pg.ports, [443]);
}
