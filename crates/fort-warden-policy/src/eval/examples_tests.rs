//! design/01 worked examples A (§2.5) and B (§2.6) as IR, built from the fixture helpers. Every
//! field the examples write is carried; the rest take the schema defaults.

use std::collections::BTreeSet;

use fort_core::policy_ir::{
    AccessPreset, AgentResources, BackendIr, BackendTarget, CredentialRef, EgressIntent,
    EgressKind, Outcome, PolicyIr, PredicateOp, RestAccess, ToolServerIr,
};

use super::fixture_tests::{agent, ask, built, expand, n, project, rule, server};

fn credential(secret: &str, env: &str) -> CredentialRef {
    CredentialRef {
        secret: n(secret),
        env: n(env),
    }
}

fn host_backend(host: &str, port: u16) -> BackendIr {
    BackendIr {
        target: BackendTarget::Host(n(host)),
        ports: Some(BTreeSet::from([port])),
    }
}

fn mark_destructive(server: &mut ToolServerIr, tools: &[&str]) {
    for t in tools {
        server.tools.get_mut(*t).unwrap().destructive = true;
    }
}

const OPS_TOOLS: &[&str] = &[
    "get_logs",
    "query_metrics",
    "list_deployments",
    "describe_deployment",
    "restart_deployment",
    "rollback_deployment",
    "scale_deployment",
    "delete_pod",
    "delete_deployment",
];

/// design/01 §2.5, worked example A.
#[allow(
    clippy::too_many_lines,
    reason = "fixture data, one rule per statement"
)]
pub(crate) fn example_a() -> PolicyIr {
    use PredicateOp as Op;
    use fort_core::policy_ir::{Number, Scalar, ScalarSet, ValueKind};
    let t = |p: &[&str]| expand(OPS_TOOLS, p);
    let read = "sre/rulesets/ops-read";
    let guard = "sre/rulesets/ops-guardrails";
    let mine = "sre/agents/sre-agent";
    let system = ScalarSet {
        kind: ValueKind::Str,
        items: vec![
            Scalar::Str("kube-public".into()),
            Scalar::Str("kube-system".into()),
        ],
    };
    let rules = vec![
        rule(
            &format!("{read}#allow-reads"),
            Outcome::Allow,
            t(&["list_deployments", "describe_deployment", "query_metrics"]),
            vec![],
            None,
            None,
        ),
        rule(
            &format!("{read}#allow-bounded-logs"),
            Outcome::Allow,
            t(&["get_logs"]),
            vec![(
                "$.tail_lines",
                Op::Between(Number::Int(1), Number::Int(5000)),
            )],
            None,
            None,
        ),
        rule(
            &format!("{read}#allow-default-logs"),
            Outcome::Allow,
            t(&["get_logs"]),
            vec![("$.tail_lines", Op::Absent)],
            None,
            None,
        ),
        rule(
            &format!("{guard}#never-delete"),
            Outcome::Deny,
            t(&["*delete*"]),
            vec![],
            Some("delete_forbidden"),
            None,
        ),
        rule(
            &format!("{guard}#no-scale-to-zero"),
            Outcome::Deny,
            t(&["scale*"]),
            vec![("$.replicas", Op::Lte(Number::Int(0)))],
            Some("scale_to_zero_forbidden"),
            None,
        ),
        rule(
            &format!("{guard}#no-system-namespaces"),
            Outcome::Deny,
            t(&["restart_deployment", "rollback_deployment", "scale*"]),
            vec![("$.namespace", Op::In(system))],
            Some("system_namespace_forbidden"),
            None,
        ),
        rule(
            &format!("{mine}#change-needs-approval"),
            Outcome::Ask,
            t(&["restart_deployment", "rollback_deployment"]),
            vec![],
            Some("change_requires_approval"),
            Some(ask(
                30,
                true,
                Some("Restart or roll back a production deployment"),
            )),
        ),
        rule(
            &format!("{mine}#scale-needs-approval"),
            Outcome::Ask,
            t(&["scale_deployment"]),
            vec![("$.replicas", Op::Between(Number::Int(1), Number::Int(20)))],
            Some("scale_requires_approval"),
            Some(ask(15, false, None)),
        ),
    ];
    let mut sre = agent(
        "sre",
        "sre-agent",
        '2',
        &["anthropic"],
        vec![("ops", rules)],
    );
    sre.runtime.egress.push(EgressIntent {
        name: n("pagerduty"),
        host: n("api.pagerduty.com"),
        ports: BTreeSet::from([443]),
        allowed_ips: vec![],
        kind: EgressKind::Rest(RestAccess::Preset(AccessPreset::ReadOnly)),
        binaries: sre.runtime.binaries.clone(),
    });
    sre.runtime.env.insert(n("LOG_LEVEL"), "info".into());
    sre.description = "Investigates alerts and remediates with human approval".into();
    sre.runtime.image = n(&format!(
        "ghcr.io/spawningpool/fort-examples/sre-agent@sha256:{}",
        "2".repeat(64)
    ));
    sre.runtime.argv = [
        "/usr/local/bin/sre-agent",
        "--mcp-url-env",
        "FORT_TOOL_OPS_URL",
    ]
    .map(String::from)
    .to_vec();
    let mut ops = server("sre", "ops", '1', OPS_TOOLS);
    ops.description = "Kubernetes and observability operations for the prod cluster".into();
    ops.image = n(&format!(
        "ghcr.io/spawningpool/fort-examples/ops-tools@sha256:{}",
        "1".repeat(64)
    ));
    ops.run_as = Some((10001, 10001));
    ops.env.insert(
        n("OPS_ALLOWED_NAMESPACES"),
        "checkout,payments,staging".into(),
    );
    ops.credentials = vec![
        credential("prod-kube-token", "KUBE_TOKEN"),
        credential("grafana-token", "GRAFANA_TOKEN"),
    ];
    ops.backends = vec![
        host_backend("k8s-api.prod.internal.acme.com", 6443),
        host_backend("grafana.internal.acme.com", 443),
        host_backend("loki.internal.acme.com", 443),
        BackendIr {
            target: BackendTarget::Cidr(n("10.20.0.0/16")),
            ports: None,
        },
    ];
    mark_destructive(
        &mut ops,
        &[
            "restart_deployment",
            "rollback_deployment",
            "scale_deployment",
            "delete_pod",
            "delete_deployment",
        ],
    );
    let mut sre_project = project("sre", vec![ops], vec![sre]);
    sre_project.description = "Platform SRE automation".into();
    built(vec![sre_project], 0xa0)
}

const TICKET_TOOLS: &[&str] = &[
    "search_tickets",
    "get_ticket",
    "add_comment",
    "set_priority",
    "close_ticket",
    "delete_ticket",
];

/// design/01 §2.6, worked example B.
#[allow(
    clippy::too_many_lines,
    reason = "fixture data, one rule per statement"
)]
pub(crate) fn example_b() -> PolicyIr {
    use PredicateOp as Op;
    use fort_core::policy_ir::{Scalar, ScalarSet, ValueKind};
    let t = |p: &[&str]| expand(TICKET_TOOLS, p);
    let id = |r: &str| format!("support/agents/support-triage#{r}");
    let str_eq = |s: &str| Op::Equals(Scalar::Str(s.into()));
    let priorities = ScalarSet {
        kind: ValueKind::Str,
        items: ["high", "low", "normal"]
            .iter()
            .map(|s| Scalar::Str((*s).into()))
            .collect(),
    };
    let secret = r"(?is).*(password|api[_-]?key|BEGIN [A-Z ]*PRIVATE KEY).*";
    let rules = vec![
        rule(
            &id("read"),
            Outcome::Allow,
            t(&["search_tickets", "get_ticket"]),
            vec![],
            None,
            None,
        ),
        rule(
            &id("internal-notes"),
            Outcome::Allow,
            t(&["add_comment"]),
            vec![
                ("$.visibility", str_eq("internal")),
                ("$.body", Op::NotRegex(n(secret))),
            ],
            None,
            None,
        ),
        rule(
            &id("public-replies-ask"),
            Outcome::Ask,
            t(&["add_comment"]),
            vec![("$.visibility", str_eq("public"))],
            Some("public_reply_requires_review"),
            Some(ask(120, false, None)),
        ),
        rule(
            &id("triage-priority"),
            Outcome::Allow,
            t(&["set_priority"]),
            vec![
                ("$.priority", Op::In(priorities)),
                ("$.tags[*]", Op::Glob(n("triage-*"))),
            ],
            None,
            None,
        ),
        rule(
            &id("lifecycle-is-human"),
            Outcome::Deny,
            t(&["close_ticket", "delete_ticket"]),
            vec![],
            Some("ticket_lifecycle_is_human_only"),
            None,
        ),
    ];
    let mut triage = agent(
        "support",
        "support-triage",
        '4',
        &["openai"],
        vec![("tickets", rules)],
    );
    triage.runtime.argv = ["/usr/local/bin/python3.12", "-m", "triage.main"]
        .map(String::from)
        .to_vec();
    triage.runtime.binaries = vec![n("/usr/local/bin/python3.12")];
    triage.runtime.resources = AgentResources {
        cpus_milli: 500,
        memory_mb: 512,
    };
    let mut tickets = server("support", "tickets", '3', TICKET_TOOLS);
    tickets.image = n(&format!(
        "ghcr.io/acme/zendesk-mcp@sha256:{}",
        "3".repeat(64)
    ));
    tickets.credentials = vec![credential("zendesk-token", "ZENDESK_TOKEN")];
    tickets.backends = vec![host_backend("acme.zendesk.com", 443)];
    mark_destructive(&mut tickets, &["close_ticket", "delete_ticket"]);
    built(vec![project("support", vec![tickets], vec![triage])], 0xb0)
}
