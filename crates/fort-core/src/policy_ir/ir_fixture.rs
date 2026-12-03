//! The policy IR fixture shared by the `policy_ir` tests: one project exercising every variant.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::*;
use crate::ids::BundleHash;

pub(super) fn n<T: std::str::FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

pub(super) fn src(line: u32) -> SourceRef {
    SourceRef {
        file: n("projects/sre/agents/sre-agent.yaml"),
        line,
        column: 1,
    }
}

pub(super) fn key() -> AgentKey {
    AgentKey {
        project: n("sre"),
        agent: n("sre-agent"),
    }
}

pub(super) fn rule(
    id: &str,
    outcome: Outcome,
    op: PredicateOp,
    each: Option<Quantifier>,
) -> RuleIr {
    RuleIr {
        id: n(id),
        outcome,
        tools: BTreeSet::from([n("restart_deployment")]),
        tool_patterns: vec![n("restart_*")],
        predicates: vec![PredicateIr {
            index: 0,
            path: JsonPath {
                text: "$.items[*].ns".into(),
                segments: vec![
                    PathSegment::Key("items".into()),
                    PathSegment::Wildcard,
                    PathSegment::Index(3),
                ],
            },
            op,
            each,
            source: src(10),
        }],
        reason: (outcome != Outcome::Allow).then(|| n("change_requires_approval")),
        ask: (outcome == Outcome::Ask).then(|| AskOptions {
            expiry: Duration::from_mins(15),
            allow_run_grant: true,
            summary: Some("restart".into()),
            step_up: StepUpRequirement::Oidc,
            required_approvals: 1,
        }),
        description: String::new(),
        origin: RuleOrigin::Ruleset {
            name: n("ops-guardrails"),
            applies_to_all: true,
        },
        source: src(9),
    }
}

pub(super) fn rules() -> Vec<RuleIr> {
    let set = ScalarSet {
        kind: ValueKind::Str,
        items: vec![Scalar::Str("a".into())],
    };
    vec![
        rule(
            "sre/agents/sre-agent#a",
            Outcome::Allow,
            PredicateOp::Equals(Scalar::Int(1)),
            None,
        ),
        rule(
            "sre/agents/sre-agent#b",
            Outcome::Ask,
            PredicateOp::In(set),
            Some(Quantifier::Any),
        ),
        rule(
            "sre/agents/sre-agent#c",
            Outcome::Deny,
            PredicateOp::Between(Number::Int(1), Number::Dec(Decimal4(25_000))),
            Some(Quantifier::All),
        ),
        rule(
            "sre/agents/sre-agent#d",
            Outcome::Deny,
            PredicateOp::Regex(n("prod-.*")),
            None,
        ),
        rule(
            "sre/agents/sre-agent#e",
            Outcome::Deny,
            PredicateOp::Present,
            None,
        ),
        rule(
            "sre/agents/sre-agent#f",
            Outcome::Deny,
            PredicateOp::NotGlob(n("kube-*")),
            None,
        ),
        rule(
            "sre/agents/sre-agent#g",
            Outcome::Deny,
            PredicateOp::Lte(Number::Dec(Decimal4(-5))),
            None,
        ),
        rule(
            "sre/agents/sre-agent#h",
            Outcome::Deny,
            PredicateOp::NotEquals(Scalar::Bool(true)),
            None,
        ),
    ]
}

pub(super) fn intent() -> RuntimeIntent {
    let image: ImageRef = format!("ghcr.io/acme/sre-agent:1@sha256:{}", "b".repeat(64))
        .parse()
        .unwrap();
    RuntimeIntent {
        agent: key(),
        image,
        argv: vec!["/usr/local/bin/sre-agent".into()],
        env: BTreeMap::from([(n("FORT_AGENT"), "sre/sre-agent".into())]),
        resources: AgentResources {
            cpus_milli: 1000,
            memory_mb: 1024,
        },
        restart: RestartPolicy::OnFailure,
        binaries: vec![n("/usr/local/bin/sre-agent")],
        providers: BTreeSet::from([n("anthropic")]),
        egress: vec![
            EgressIntent {
                name: n("pagerduty"),
                host: n("api.pagerduty.com"),
                ports: BTreeSet::from([443]),
                allowed_ips: vec![n("10.20.0.0/16")],
                kind: EgressKind::Rest(RestAccess::Rules(vec![RestRule {
                    method: HttpMethodOrAny::Any,
                    path: n("/incidents/**"),
                }])),
                binaries: vec![n("/usr/local/bin/sre-agent")],
            },
            EgressIntent {
                name: n("db"),
                host: n("10.0.0.5"),
                ports: BTreeSet::from([5432]),
                allowed_ips: vec![],
                kind: EgressKind::Tcp,
                binaries: vec![],
            },
        ],
        tool_endpoints: vec![ToolEndpointIntent {
            server: n("ops"),
            relay_path: "/tools/ops/mcp".into(),
            mcp_versions: BTreeSet::from([McpVersion::V2025_03_26, McpVersion::V2026_07_28]),
            max_body_bytes: 1_048_576,
            allowed_methods: BTreeSet::from([n("tools/list")]),
            prefilter_tools: BTreeSet::from([n("get_logs")]),
            denied_tools: BTreeSet::new(),
        }],
    }
}

pub(super) fn server() -> ToolServerIr {
    ToolServerIr {
        project: n("sre"),
        name: n("ops"),
        description: String::new(),
        image: format!("ghcr.io/acme/ops:2@sha256:{}", "c".repeat(64))
            .parse()
            .unwrap(),
        registry_auth: Some(n("ghcr-pull")),
        listen_port: 8080,
        listen_path: "/mcp".into(),
        command: vec![],
        args: vec![],
        run_as: Some((10001, 10001)),
        allow_root: false,
        env: BTreeMap::new(),
        credentials: vec![CredentialRef {
            secret: n("ops-kube-token"),
            env: n("KUBE_TOKEN"),
        }],
        backends: vec![
            BackendIr {
                target: BackendTarget::Host(n("k8s.example.com")),
                ports: Some(BTreeSet::from([6443])),
            },
            BackendIr {
                target: BackendTarget::Cidr(n("10.20.0.0/16")),
                ports: None,
            },
        ],
        resources: ToolResources {
            cpus_milli: 500,
            memory_mb: 256,
            pids: 256,
        },
        health: HealthCheck::Http {
            path: "/healthz".into(),
        },
        mcp: McpOptions {
            versions: BTreeSet::from([McpVersion::V2025_06_18]),
            max_body_bytes: 1_048_576,
        },
        response_headers_timeout: Duration::from_mins(2),
        tools: ["get_logs", "restart_deployment"]
            .into_iter()
            .map(|t| {
                (
                    n(t),
                    ToolDeclIr {
                        name: n(t),
                        description: String::new(),
                        destructive: false,
                    },
                )
            })
            .collect(),
        source: src(1),
    }
}

pub(crate) fn fixture() -> PolicyIr {
    let agent = AgentIr {
        key: key(),
        description: String::new(),
        labels: BTreeMap::from([(n("team"), "sre".into())]),
        runtime: intent(),
        tool_access: BTreeMap::from([(
            n("ops"),
            ToolAccessIr {
                server: n("ops"),
                methods: BTreeSet::from([n("tools/list"), n("ping")]),
                rules: rules(),
            },
        )]),
        source: src(1),
    };
    let project = ProjectIr {
        name: n("sre"),
        description: String::new(),
        labels: BTreeMap::new(),
        tool_servers: BTreeMap::from([(n("ops"), server())]),
        agents: BTreeMap::from([(n("sre-agent"), agent)]),
        source: src(1),
    };
    PolicyIr {
        ir_version: IR_VERSION,
        source_schema_version: 1,
        compiler_version: n("fort-warden-policy@0.0.0"),
        bundle_hash: BundleHash::from_bytes([1; 32]),
        ir_hash: IrHash::from_bytes([2; 32]),
        projects: BTreeMap::from([(n("sre"), project)]),
    }
}
