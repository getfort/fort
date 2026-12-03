//! `examples/sre/policy`, the shipped SRE reference policy (design/14 §2.5), and its CI overlay
//! (`examples/sre/ci/policy`, R82): it validates with no diagnostic, it decides what design/14
//! says (T-POL-SRE), and a direct path to an ops backend is refused (POL-007).
//!
//! The reference evaluator decides here; Cedar's agreement with it is POL-010's suite, and the
//! CLI tests run the same directory through Cedar (`crates/fort-cli/tests/sre_init.rs`).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fort_core::policy_ir::{
    AgentKey, AgentName, BackendTarget, PolicyIr, ProjectName, ProviderName, RuleId, ServerName,
    ToolName,
};
use fort_core::provider::ProviderKind;
use fort_warden_policy::eval::evaluate;
use fort_warden_policy::ir::runtime::runtime_intents;
use fort_warden_policy::{
    BundleSource, CompileEnv, DiagCode, Diagnostic, ReferenceEngine, ToolCallContext,
    VerdictOutcome, compile, validate,
};
use serde_json::{Value, json};

const READS: [&str; 4] = [
    "get_logs",
    "query_metrics",
    "list_deployments",
    "describe_deployment",
];
const CHANGES: [&str; 2] = ["restart_deployment", "rollback_deployment"];
const ALLOWED: [&str; 3] = ["checkout", "payments", "staging"];
const PROTECTED: [&str; 4] = ["kube-system", "kube-public", "fort", "monitoring"];

const READ_RULE: &str = "sre/rulesets/ops-read#reads";
const GUARD_RULE: &str = "sre/rulesets/ops-guardrails#no-protected-namespaces";
const ASK_RULE: &str = "sre/agents/sre-agent#remediation";

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/sre")
}

fn policy_dir() -> PathBuf {
    examples().join("policy")
}

/// The local compile inputs with the shipped `anthropic` profile's host and env name.
fn env() -> CompileEnv {
    CompileEnv {
        engine: Arc::new(ReferenceEngine),
        provider_hosts: vec![(
            ProviderKind::Anthropic,
            "api.anthropic.com".parse().unwrap(),
        )],
        provider_env_names: BTreeSet::from(["ANTHROPIC_API_KEY".parse().unwrap()]),
        server: None,
        allow_reserved_projects: false,
    }
}

/// Every file under `root`, as sorted `/`-separated relative paths.
fn files(root: &Path) -> Vec<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path.strip_prefix(root).unwrap().to_str().unwrap();
                out.push(rel.replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// A fresh copy of `policy/` under the target dir, `name` apart from other tests.
fn copy_policy(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("sre_example_{name}"));
    let _ = fs::remove_dir_all(&dir);
    for rel in files(&policy_dir()) {
        let to = dir.join(&rel);
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::copy(policy_dir().join(&rel), to).unwrap();
    }
    dir
}

/// `policy/` with every `ci/policy/` file replacing the file at the same path (R82).
fn overlaid() -> PathBuf {
    let dir = copy_policy("overlay");
    let ci = examples().join("ci/policy");
    for rel in files(&ci) {
        fs::copy(ci.join(&rel), dir.join(&rel)).unwrap();
    }
    dir
}

fn compiled(dir: &Path) -> PolicyIr {
    match compile(&BundleSource::Dir(dir.to_path_buf()), &env()) {
        Ok(c) => {
            assert!(c.warnings.is_empty(), "{:?}", c.warnings);
            c.ir
        }
        Err(d) => panic!("{d:?}"),
    }
}

fn sre_agent() -> AgentKey {
    AgentKey {
        project: ProjectName::new("sre").unwrap(),
        agent: AgentName::new("sre-agent").unwrap(),
    }
}

fn decide(ir: &PolicyIr, tool: &str, args: &Value) -> VerdictOutcome {
    let agent = sre_agent();
    let server = ServerName::new("ops").unwrap();
    evaluate(
        ir,
        &ToolCallContext {
            agent: &agent,
            server: &server,
            tool,
            arguments: Some(args),
            caller_chain: &[],
        },
    )
}

fn rules(ids: &[RuleId]) -> Vec<&str> {
    ids.iter().map(RuleId::as_str).collect()
}

fn assert_allow(ir: &PolicyIr, tool: &str, args: &Value) {
    match decide(ir, tool, args) {
        VerdictOutcome::Allow { rules: r } => assert_eq!(rules(&r), [READ_RULE], "{tool} {args}"),
        other => panic!("{tool} {args}: want allow, got {other:?}"),
    }
}

fn assert_deny(ir: &PolicyIr, tool: &str, args: &Value, reason: &str, by: &[&str]) {
    match decide(ir, tool, args) {
        VerdictOutcome::Deny {
            rules: r,
            reason: why,
        } => {
            assert_eq!(why.as_str(), reason, "{tool} {args}");
            assert_eq!(rules(&r), by, "{tool} {args}");
        }
        other => panic!("{tool} {args}: want deny {reason}, got {other:?}"),
    }
}

fn assert_ask(ir: &PolicyIr, tool: &str, args: &Value) {
    match decide(ir, tool, args) {
        VerdictOutcome::Ask {
            rules: r,
            reason,
            options,
        } => {
            assert_eq!(rules(&r), [ASK_RULE], "{tool} {args}");
            assert_eq!(reason.as_str(), "change_requires_approval");
            assert_eq!(options.expiry, Duration::from_mins(15));
            assert!(options.allow_run_grant);
            assert_eq!(
                options.summary.as_deref(),
                Some("Restart or roll back a deployment")
            );
        }
        other => panic!("{tool} {args}: want ask, got {other:?}"),
    }
}

fn codes(d: &[Diagnostic]) -> Vec<DiagCode> {
    d.iter().map(|d| d.code).collect()
}

#[test]
fn sre_007_example_validates_clean() {
    // contract: SRE-007 (T-POL-SRE: 0 errors and 0 warnings)
    let d = validate(&BundleSource::Dir(policy_dir()), &env());
    assert!(d.is_empty(), "{d:?}");
}

#[test]
fn sre_007_overlay_validates_clean() {
    // contract: SRE-007 (the `demo.sh --ci` copy validates too, R82)
    let shipped = files(&policy_dir());
    for rel in files(&examples().join("ci/policy")) {
        assert!(
            shipped.contains(&rel),
            "overlay file `{rel}` replaces nothing"
        );
    }
    let dir = overlaid();
    let d = validate(&BundleSource::Dir(dir.clone()), &env());
    assert!(d.is_empty(), "{d:?}");

    let ir = compiled(&dir);
    let project = &ir.projects[&ProjectName::new("sre").unwrap()];
    let ops = &project.tool_servers[&ServerName::new("ops").unwrap()];
    assert_eq!(ops.backends.len(), 1);
    assert_eq!(
        ops.backends[0].target,
        BackendTarget::Cidr("10.96.0.0/12".parse().unwrap())
    );
    assert_eq!(ops.backends[0].ports, Some(BTreeSet::from([443])));

    let intents = runtime_intents(&ir);
    let fake = &intents.iter().find(|(k, _)| *k == sre_agent()).unwrap().1;
    let providers: Vec<&str> = fake.providers.iter().map(ProviderName::as_str).collect();
    assert_eq!(providers, ["fake-anthropic"]);
    assert!(fake.egress.is_empty());
    let real = runtime_intents(&compiled(&policy_dir()));
    let real = &real.iter().find(|(k, _)| *k == sre_agent()).unwrap().1;
    assert_eq!(fake.tool_endpoints, real.tool_endpoints);
}

#[test]
fn sre_001_decision_vectors() {
    // contract: SRE-001 (policy half: design/14 §2.5's decisions, T-POL-SRE; R15)
    let ir = compiled(&policy_dir());
    for tool in READS {
        for ns in ALLOWED {
            assert_allow(&ir, tool, &json!({"namespace": ns, "name": "checkout-api"}));
        }
        // Reads elsewhere, or with no namespace, match no rule.
        assert_deny(
            &ir,
            tool,
            &json!({"namespace": "default"}),
            "no_matching_rule",
            &[],
        );
        assert_deny(&ir, tool, &json!({}), "no_matching_rule", &[]);
    }
    for tool in CHANGES {
        for ns in ALLOWED {
            assert_ask(&ir, tool, &json!({"namespace": ns, "name": "checkout-api"}));
        }
        assert_deny(
            &ir,
            tool,
            &json!({"namespace": "default"}),
            "no_matching_rule",
            &[],
        );
    }
    // Any call naming a protected namespace is denied by the argument rule; deny beats the
    // ask (POL-008).
    for tool in READS.iter().chain(CHANGES.iter()) {
        for ns in PROTECTED {
            let args = json!({"namespace": ns, "name": "coredns"});
            assert_deny(&ir, tool, &args, "protected_namespace", &[GUARD_RULE]);
        }
    }
    // A namespace that is not a string cannot prove it is safe: the deny side holds (POL-016).
    let list = json!({"namespace": ["kube-system"], "name": "coredns"});
    assert_deny(
        &ir,
        "restart_deployment",
        &list,
        "protected_namespace",
        &[GUARD_RULE],
    );
    // No delete or scale tool exists: any other name is undeclared (POL-023).
    for tool in ["delete_deployment", "scale_deployment", "delete_pod"] {
        let args = json!({"namespace": "checkout", "name": "checkout-api"});
        assert_deny(&ir, tool, &args, "unknown_tool", &[]);
    }
    assert_deny(&ir, "get_logs", &json!("x"), "arguments_not_object", &[]);
}

#[test]
fn sre_001_tool_surface_is_six_tools() {
    // contract: SRE-001 (the ops server declares exactly SRE-003's six tools)
    let ir = compiled(&policy_dir());
    let project = &ir.projects[&ProjectName::new("sre").unwrap()];
    let ops = &project.tool_servers[&ServerName::new("ops").unwrap()];
    let destructive: BTreeSet<&str> = ops
        .tools
        .values()
        .filter(|t| t.destructive)
        .map(|t| t.name.as_str())
        .collect();
    let all: BTreeSet<&str> = ops.tools.keys().map(ToolName::as_str).collect();
    let want: BTreeSet<&str> = READS.into_iter().chain(CHANGES).collect();
    assert_eq!(all, want);
    assert_eq!(destructive, CHANGES.into_iter().collect());
}

#[test]
fn sre_007_negative() {
    // contract: POL-007 (design/14 §7: a direct path to an ops backend is refused, E0601)
    let agent = "projects/sre/agents/sre-agent.yaml";
    let entries = [
        "{name: k8s, host: k8s-api.internal.example.com, ports: [443], access: read-only}",
        "{name: net, host: api.example.com, ports: [443], allowed_ips: [10.20.0.0/16], access: read-only}",
    ];
    for (i, entry) in entries.iter().enumerate() {
        let dir = copy_policy(&format!("negative_{i}"));
        let text = fs::read_to_string(dir.join(agent)).unwrap();
        assert!(
            text.contains("\negress: []"),
            "the shipped agent has no egress"
        );
        let text = text.replace("\negress: []", &format!("\negress: [{entry}]"));
        fs::write(dir.join(agent), text).unwrap();
        let d = validate(&BundleSource::Dir(dir), &env());
        assert_eq!(codes(&d), [DiagCode::E0601], "{entry}: {d:?}");
    }
}
