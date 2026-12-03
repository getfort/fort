//! `fort explain agent` (design/16 §2.2): the daemon's card as text and proto3 JSON, `--from`
//! over design/14's policy, and the cross-check that keeps the CLI's converter equal to
//! fort-api's (owner decision M16a 1a, R77).

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::path::PathBuf;
use std::time::Duration;

use fort_core::BundleHash;
use fort_core::policy_ir::{AgentKey, IrHash, Outcome, PolicyIr, PredicateOp, StepUpRequirement};
use fort_proto::v1::{AgentState, ExplainAgentResponse};
use fort_warden_policy::card::{
    AgentCard, AskCard, CARD_VERSION, Condition, EgressCard, OutcomeLine, Posture, ServerCard,
    ToolCard, ToolSummary, agent_card, render_text,
};
use proptest::prelude::*;
use serde_json::Value;
use support::control::agent;
use support::{Fake, config_dir, run};

const ID: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGA";

fn policy_dir(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fort-warden-policy/tests")
        .join(rel)
}

fn sre_fixture() -> PathBuf {
    policy_dir("fixtures/sre-policy")
}

fn vector_ir(name: &str) -> PolicyIr {
    let path = policy_dir(&format!("vectors/decisions/{name}.ir.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn sre_key() -> AgentKey {
    AgentKey {
        project: "sre".parse().unwrap(),
        agent: "sre-agent".parse().unwrap(),
    }
}

/// The JSON as both converters print it.
fn json_of(c: &AgentCard) -> (String, String) {
    let cli = fort_cli::output::json_value(&fort_cli::cmd::explain::convert::card_to_proto(c));
    let api = fort_cli::output::json_value(&fort_api::convert::card::card_to_proto(c));
    let text = |v: Value| serde_json::to_string(&v).unwrap();
    (text(cli.unwrap()), text(api.unwrap()))
}

#[tokio::test]
async fn explain_prints_the_daemon_card() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let ir = vector_ir("example-a");
    let card = agent_card(&ir, &sre_key()).unwrap();
    let response = ExplainAgentResponse {
        card: Some(fort_api::convert::card::card_to_proto(&card)),
        text: render_text(&card, 100),
        generated_time: None,
    };
    fake.ctl(|c| {
        c.agents = vec![agent(ID, "x", AgentState::Running, 1)];
        c.explain = response.clone();
    });
    let r = run(&cfg, "explain agent p/x -o table", "", None).await;
    assert_eq!(
        (r.code, r.out.as_str()),
        (0, response.text.as_str()),
        "{}",
        r.err
    );
    let asked = fake.ctl(|c| c.seen.iter().filter(|(n, _)| n == "ExplainAgent").count());
    assert_eq!(asked, 1);
    assert!(fake.ctl(|c| c.seen.last().unwrap().1.contains(ID)));
    let r = run(&cfg, &format!("explain agent {ID} -o json"), "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let got: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(serde_json::to_string(&got).unwrap(), json_of(&card).1);
    assert_eq!(got["servers"][0]["tools"][0]["tool"], "delete_deployment");
}

/// The JSON of `--from`, hashes redacted (the IR hash names the compiler version).
async fn from_json(cfg: &std::path::Path) -> Value {
    let line = format!(
        "explain agent sre/sre-agent --from {} -o json",
        sre_fixture().display()
    );
    let r = local(cfg, &line).await;
    assert_eq!(r.0, 0, "{}", r.2);
    let mut v: Value = serde_json::from_str(&r.1).unwrap();
    v["bundleHash"] = "sha256:<bundle>".into();
    v["irHash"] = "sha256:<ir>".into();
    v
}

async fn local(cfg: &std::path::Path, line: &str) -> (u8, String, String) {
    let r = run(cfg, line, "", None).await;
    (r.code, r.out, r.err)
}

/// The `restart_deployment` tool of design/16 §3.1's JSON example.
fn doc_tool() -> Value {
    let doc = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/design/16-trust-features.md"),
    )
    .unwrap();
    let start = doc.find("{\"tool\":\"restart_deployment\"").unwrap();
    let end = doc[start..]
        .find("\"otherwise\":\"CARD_OUTCOME_DENY\"}")
        .unwrap();
    let text = &doc[start..start + end + "\"otherwise\":\"CARD_OUTCOME_DENY\"}".len()];
    serde_json::from_str(text).unwrap()
}

// contract: TRU-001
#[tokio::test]
async fn tru_001_card_sre_agent() {
    let cfg = config_dir();
    let v = from_json(&cfg).await;
    let tools = v["servers"][0]["tools"].as_array().unwrap();
    let restart = tools
        .iter()
        .find(|t| t["tool"] == "restart_deployment")
        .unwrap();
    assert_eq!(restart, &doc_tool(), "design/16 §3.1's JSON example");
    insta::assert_snapshot!("sre_card_json", serde_json::to_string_pretty(&v).unwrap());
}

#[tokio::test]
async fn explain_from_prints_the_local_card() {
    let cfg = config_dir();
    let dir = sre_fixture();
    let line = format!(
        "explain agent sre/sre-agent --from {} -o table",
        dir.display()
    );
    let (code, out, err) = local(&cfg, &line).await;
    assert_eq!(code, 0, "{err}");
    let header = format!(
        "Generated from the local policy in {} (bundle ",
        dir.display()
    );
    assert!(out.contains(&header), "{out}");
    assert!(out.contains("). Not hand-written. Not applied.\n"), "{out}");
    assert!(!out.contains("applied policy"), "{out}");
    assert!(
        out.contains("    NEEDS APPROVAL  when namespace is one of: checkout, payments, staging\n")
    );
    // Offline there are no ids, and an unknown agent is not found.
    let (code, _, _) = local(
        &cfg,
        &format!("explain agent {ID} --from {}", dir.display()),
    )
    .await;
    assert_eq!(code, 2);
    let line = format!("explain agent sre/nobody --from {}", dir.display());
    let (code, _, err) = local(&cfg, &line).await;
    assert_eq!(code, 5, "{err}");
}

#[tokio::test]
async fn explain_from_compile_error_exits_1() {
    let cfg = config_dir();
    let bad = support::scratch("explain-bad");
    support::copy(&sre_fixture(), &bad);
    std::fs::write(
        bad.join("projects/sre/rulesets/ops-read.yaml"),
        "kind: Ruleset\nname: [\n",
    )
    .unwrap();
    let line = format!("explain agent sre/sre-agent --from {}", bad.display());
    let (code, out, err) = local(&cfg, &line).await;
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert!(err.contains("error[POL-"), "{err}");
}

fn n<T: std::str::FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

prop_compose! {
    fn line()(o in 0_usize..3, i in 0_u8..40, reason: bool, cond: bool, secs in 1_u64..90_000,
              grant: bool, oidc: bool) -> OutcomeLine {
        let outcome = [Outcome::Allow, Outcome::Ask, Outcome::Deny][o];
        OutcomeLine {
            outcome,
            rule_id: n(&format!("p/agents/a#r{i}")),
            reason: reason.then(|| n(&format!("why_{i}"))),
            conditions: if cond {
                vec![Condition { path: "k".into(), phrase: "k is \"a b\"".into(), op: PredicateOp::Present }]
            } else { vec![] },
            ask: (outcome == Outcome::Ask).then(|| AskCard {
                expiry: Duration::from_secs(secs),
                run_grant_allowed: grant,
                step_up: if oidc { StepUpRequirement::Oidc } else { StepUpRequirement::Any },
                summary: grant.then(|| "sum \u{e9}".to_owned()),
                required_approvals: u8::try_from(secs % 5 + 1).unwrap_or(1),
            }),
        }
    }
}

prop_compose! {
    fn card()(lines in prop::collection::vec(line(), 0..5), s in 0_usize..5, other: bool,
              rest: bool, tcp: bool, destructive: bool) -> AgentCard {
        let summary = [ToolSummary::AlwaysAllowed, ToolSummary::AlwaysNeedsApproval,
            ToolSummary::AlwaysDenied, ToolSummary::Conditional, ToolSummary::NeverAllowed][s];
        let egress = |name: &str| EgressCard {
            name: n(name), host: n("api.example.com"), ports: vec![443, 8443],
            allowed_ips: vec![n("10.1.0.0/16")], access: Some("read-only".into()),
            rules: vec!["GET /a".into()], binaries: vec![n("/usr/bin/curl")],
        };
        AgentCard {
            card_version: CARD_VERSION,
            agent: AgentKey { project: n("p"), agent: n("a") },
            description: "d".into(),
            bundle_hash: BundleHash::from_bytes([3; 32]),
            ir_hash: IrHash::from_bytes([4; 32]),
            default_posture: Posture::Deny,
            providers: vec![n("anthropic")],
            servers: vec![ServerCard {
                server: n("s"), description: String::new(), extra_methods: vec![n("resources/list")],
                tools: vec![ToolCard { tool: n("t"), destructive, summary, lines,
                    otherwise: other.then_some(Outcome::Deny) }],
                undeclared_tools: Outcome::Deny,
            }],
            egress: if rest { vec![egress("r")] } else { vec![] },
            tcp_egress: if tcp { vec![egress("t")] } else { vec![] },
            rule_ids: vec![n("p/agents/a#r1")],
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn explain_converters_agree_generated(c in card()) {
        let (cli, api) = json_of(&c);
        prop_assert_eq!(cli, api);
        prop_assert_eq!(
            fort_cli::cmd::explain::convert::card_to_proto(&c),
            fort_api::convert::card::card_to_proto(&c)
        );
    }
}

#[test]
fn explain_converters_agree() {
    for ir in [vector_ir("example-a"), vector_ir("example-b")] {
        for p in ir.projects.values() {
            for a in p.agents.values() {
                let c = agent_card(&ir, &a.key).unwrap();
                let (cli, api) = json_of(&c);
                assert_eq!(cli, api);
            }
        }
    }
}

/// Copies of the sre policy with the remediation ask needing two approvers.
fn two_person_policy() -> PathBuf {
    fn copy(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let target = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy(&e.path(), &target);
            } else {
                std::fs::copy(e.path(), target).unwrap();
            }
        }
    }
    let dir = std::env::temp_dir().join(format!("fexp{}-two-person", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    copy(&sre_fixture(), &dir);
    let agent = dir.join("projects/sre/agents/sre-agent.yaml");
    let yaml = std::fs::read_to_string(&agent).unwrap();
    let ask = "        ask:\n          expiry: 15m";
    assert!(yaml.contains(ask));
    let yaml = yaml.replace(
        ask,
        "        ask:\n          quorum: 2\n          expiry: 15m",
    );
    std::fs::write(&agent, yaml).unwrap();
    dir
}

// contract: TRU-001
#[tokio::test]
async fn tru_001_card_offline_notes_install_minimum() {
    let cfg = config_dir();
    let note = "An install may require more approvers than this policy says.";
    let line = |d: &std::path::Path| {
        format!(
            "explain agent sre/sre-agent --from {} -o table",
            d.display()
        )
    };

    let dir = two_person_policy();
    let (code, out, err) = local(&cfg, &line(&dir)).await;
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains("needs approval from 2 different people"),
        "{out}"
    );
    assert!(out.contains(note), "{out}");
    let _ = std::fs::remove_dir_all(&dir);

    // The rule says one: no count is shown, and the note still warns of the install minimum.
    let (code, out, err) = local(&cfg, &line(&sre_fixture())).await;
    assert_eq!(code, 0, "{err}");
    assert!(!out.contains("different people"), "{out}");
    assert!(out.contains(note), "{out}");
}
