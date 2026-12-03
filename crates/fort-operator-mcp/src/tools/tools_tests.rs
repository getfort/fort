//! The card's contract tests: the tool list, step-ups that only begin, elicitation delivery,
//! and `stop_all`'s confirmation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::time::Duration;

use fort_config::cli::StepUpFallback;
use fort_proto::v1::{ApprovalState, Principal};
use fort_testkit::mcp_client::{ClientOptions, ElicitAnswer, ElicitSupport};
use serde_json::{Value, json};

use super::harness_tests::{
    AGENT_ID, APPROVAL_ID, BASE_URI, CHALLENGE_ID, COMPLETE_URI, FakeDaemon, INJECTION,
    SECRET_MARKERS, USER_CODE, agent, hits, opts, pretty, start,
};
use super::ledger::export_finding;
use crate::elicit::FIXED_HUMAN_TEXT;

const ALL: [&str; 14] = [
    "approve",
    "deny",
    "explain_agent",
    "explain_denial",
    "get_agent",
    "get_approval",
    "list_agents",
    "list_approvals",
    "policy_diff",
    "query_ledger",
    "stats",
    "stop_agent",
    "stop_all",
    "verify_ledger",
];
const MUTATING: [&str; 4] = ["approve", "deny", "stop_agent", "stop_all"];

// contract: OPM-001
// contract: OPM-003
#[tokio::test]
async fn opm_001_tool_list_snapshot() {
    let h = start(FakeDaemon::new(), ClientOptions::default(), |_| {}).await;
    let tools = h.client.list_tools().await.unwrap();
    let names: BTreeSet<String> = tools.iter().map(|t| t.name.to_string()).collect();
    assert_eq!(names, ALL.iter().map(|s| (*s).to_owned()).collect());
    for t in &tools {
        assert_eq!(
            t.input_schema.get("additionalProperties"),
            Some(&json!(false)),
            "{}",
            t.name
        );
        assert!(t.output_schema.is_some(), "{}", t.name);
        assert!(
            t.description.as_deref().is_some_and(|d| !d.is_empty()),
            "{}",
            t.name
        );
    }
    insta::assert_snapshot!("tool_list", pretty(&serde_json::to_value(&tools).unwrap()));

    let ro = start(FakeDaemon::new(), ClientOptions::default(), |c| {
        c.read_only = true;
    })
    .await;
    let names: BTreeSet<String> = ro
        .client
        .list_tools()
        .await
        .unwrap()
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    let want: BTreeSet<String> = ALL
        .iter()
        .filter(|n| !MUTATING.contains(n))
        .map(|s| (*s).to_owned())
        .collect();
    assert_eq!((names.len(), names), (10, want));
}

#[tokio::test]
async fn explain_agent_returns_text_and_card() {
    use fort_proto::v1::{AgentCard, ExplainAgentResponse};
    let d = FakeDaemon::new();
    *d.explained.lock().unwrap() = ExplainAgentResponse {
        card: Some(AgentCard {
            card_version: 1,
            agent: "sre/sre".into(),
            default_posture: "DENY".into(),
            rule_ids: vec!["sre/agents/sre#r".into()],
            ..AgentCard::default()
        }),
        text: "Agent sre/sre\n".into(),
        generated_time: Some(prost_types::Timestamp {
            seconds: 1_700_000_000,
            nanos: 0,
        }),
    };
    let h = start(d.clone(), ClientOptions::default(), |c| c.read_only = true).await;
    let r = h.ok("explain_agent", json!({"agent": "ops/sre"})).await;
    assert_eq!(
        r,
        json!({
            "card": {"cardVersion": 1, "agent": "sre/sre", "defaultPosture": "DENY",
                     "ruleIds": ["sre/agents/sre#r"]},
            "text": "Agent sre/sre\n",
            "generated_at": "2023-11-14T22:13:20.000Z",
        })
    );
    assert_eq!(h.daemon.calls(), ["list_agents", "explain_agent"]);
    // An over-long text is cut on a character boundary, to 64 KiB and to the result cap.
    d.explained.lock().unwrap().text = "é".repeat(40_000);
    let r = h.ok("explain_agent", json!({"agent": AGENT_ID})).await;
    let text = r["text"].as_str().unwrap();
    assert_eq!(r["truncated"].as_bool(), Some(true));
    let size = serde_json::to_vec(&r).unwrap().len();
    assert!(size <= 65_536 && size > 65_000, "{size}");
    assert!(text.chars().all(|c| c == 'é'));
    let big = start(d.clone(), ClientOptions::default(), |c| {
        c.limits.result_bytes = 1_048_576;
    })
    .await;
    let r = big.ok("explain_agent", json!({"agent": AGENT_ID})).await;
    let text = r["text"].as_str().unwrap();
    assert_eq!((text.len(), r["truncated"].as_bool()), (65_536, Some(true)));
    // No card from the daemon is an error, never an empty card.
    d.explained.lock().unwrap().card = None;
    assert_eq!(
        h.err("explain_agent", json!({"agent": AGENT_ID})).await,
        "internal"
    );
}

// contract: OPM-001
#[tokio::test]
async fn opm_001_approve_only_begins() {
    let url = opts(ElicitSupport::Url, ElicitAnswer::Accept(json!({})));
    let h = start(FakeDaemon::new(), url, |_| {}).await;
    let r = h
        .ok(
            "approve",
            json!({"approval_id": APPROVAL_ID, "scope": "run"}),
        )
        .await;
    assert_eq!(
        (r["status"].as_str(), r["scope"].as_str()),
        (Some("step_up_presented"), Some("run"))
    );
    assert_eq!(h.daemon.calls(), ["get_approval", "begin_decision"]);
    let still = h.daemon.approvals.lock().unwrap()[0].state;
    assert_eq!(still, i32::from(ApprovalState::Pending), "nothing decided");

    let decline = opts(ElicitSupport::Url, ElicitAnswer::Decline);
    let d = start(FakeDaemon::new(), decline, |_| {}).await;
    let lower = APPROVAL_ID.to_ascii_lowercase();
    let r = d.ok("deny", json!({"approval_id": lower})).await;
    assert_eq!(r["status"], "step_up_declined");
    assert_eq!(
        d.daemon.calls(),
        ["get_approval", "begin_decision", "cancel_challenge"]
    );

    // Only a pending approval starts a step-up.
    h.daemon.approvals.lock().unwrap()[0].state = ApprovalState::Approved.into();
    h.daemon.calls.lock().unwrap().clear();
    assert_eq!(
        h.err("approve", json!({"approval_id": APPROVAL_ID})).await,
        "approval_not_pending"
    );
    assert_eq!(h.daemon.calls(), ["get_approval"]);
    assert_eq!(
        h.err("deny", json!({"approval_id": APPROVAL_ID, "scope": "run"}))
            .await,
        "invalid_argument"
    );
}

/// The 17 daemon methods of design/09 §2.3, as the generated client names them.
const DAEMON_METHODS: [&str; 17] = [
    "who_am_i",
    "list_agents",
    "get_agent",
    "stop_agent",
    "stop_all",
    "list_approvals",
    "get_approval",
    "begin_decision",
    "get_challenge",
    "cancel_challenge",
    "query_ledger",
    "verify_range",
    "get_rule",
    "diff_bundle",
    "list_streams",
    "get_stats",
    "explain_agent",
];

fn sources(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            out.push((name, std::fs::read_to_string(&p).unwrap()));
        }
    }
}

// contract: OPM-003
#[test]
fn opm_001_no_completion_rpc() {
    let mut files = Vec::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(files.len() > 20);
    for (name, text) in &files {
        let test = name.ends_with("_tests.rs") || name == "test_support.rs";
        if !test && name != "client.rs" {
            assert!(
                !text.contains("ServiceClient"),
                "{name} reaches the daemon outside client.rs"
            );
        }
    }
    let client = &files.iter().find(|(n, _)| n == "client.rs").unwrap().1;
    let called: BTreeSet<&str> = client
        .split("rpc!(self, ")
        .skip(1)
        .map(|rest| rest.split(',').nth(1).unwrap().trim())
        .collect();
    assert_eq!(called.len(), 17, "{called:?}");
    assert!(
        called.iter().all(|m| DAEMON_METHODS.contains(m)),
        "{called:?}"
    );
}

// contract: OPM-006
#[tokio::test]
async fn opm_006_url_mode_hides_url() {
    let url = opts(ElicitSupport::Url, ElicitAnswer::Accept(json!({})));
    let h = start(FakeDaemon::new(), url, |_| {}).await;
    let r = h.ok("approve", json!({"approval_id": APPROVAL_ID})).await;
    assert_eq!(r["presented_via"], "elicitation_url");
    assert_eq!(
        (r["challenge_id"].as_str(), r["scope"].as_str()),
        (Some(CHALLENGE_ID), Some("once"))
    );
    let e = &h.client.elicitations()[0];
    assert_eq!(
        (e["mode"].as_str(), e["url"].as_str()),
        (Some("url"), Some(COMPLETE_URI))
    );
    assert_eq!(e["elicitationId"], CHALLENGE_ID);
    let message = e["message"].as_str().unwrap();
    assert!(message.contains(&format!("Code:      {USER_CODE}")) && !message.contains("https://"));
    assert!(
        message.contains("\nCall hash: cccccccccccccccc\n"),
        "{message}"
    );
    assert!(message.chars().count() <= 1_500);
    for secret in [BASE_URI, USER_CODE, "idp.example"]
        .iter()
        .chain(&SECRET_MARKERS)
    {
        assert!(hits(&r, secret).is_empty(), "{secret} in the result");
    }
    let r = h.call("approve", json!({"approval_id": APPROVAL_ID})).await;
    assert!(
        !format!("{:?}", r.content).contains(USER_CODE),
        "nor in the text block"
    );

    let decline = opts(ElicitSupport::FormAndUrl, ElicitAnswer::Cancel);
    let d = start(FakeDaemon::new(), decline, |_| {}).await;
    let r = d.ok("approve", json!({"approval_id": APPROVAL_ID})).await;
    assert_eq!(
        (r["status"].as_str(), r["presented_via"].as_str()),
        (Some("step_up_declined"), Some("none"))
    );
    assert_eq!(
        d.client.elicitations()[0]["mode"],
        "url",
        "URL wins over form"
    );
    assert!(d.daemon.calls().contains(&"cancel_challenge".to_owned()));
    assert!(hits(&r, USER_CODE).is_empty());
}

// contract: OPM-006
#[tokio::test]
async fn opm_006_form_mode() {
    let form = opts(
        ElicitSupport::Form,
        ElicitAnswer::Accept(json!({"acknowledged": true})),
    );
    let h = start(FakeDaemon::new(), form, |_| {}).await;
    let r = h.ok("deny", json!({"approval_id": APPROVAL_ID})).await;
    assert_eq!(
        (r["status"].as_str(), r["presented_via"].as_str()),
        (Some("step_up_presented"), Some("elicitation_form"))
    );
    assert_eq!(r["decision"], "deny");
    let e = &h.client.elicitations()[0];
    assert_eq!(e["mode"], "form");
    let message = e["message"].as_str().unwrap();
    assert!(
        message.contains(&format!("\nOpen: {BASE_URI}")),
        "{message}"
    );
    assert!(
        message.contains(&format!("\nCode:      {USER_CODE}")),
        "{message}"
    );
    assert!(message.contains("Request:   DENY"));
    assert_eq!(e["requestedSchema"]["required"], json!(["acknowledged"]));
    for secret in [BASE_URI, USER_CODE].iter().chain(&SECRET_MARKERS) {
        assert!(hits(&r, secret).is_empty(), "{secret} in the result");
    }
}

// contract: OPM-006
#[tokio::test]
async fn opm_fallback_show_code() {
    let h = start(FakeDaemon::new(), ClientOptions::default(), |_| {}).await;
    let r = h.ok("approve", json!({"approval_id": APPROVAL_ID})).await;
    assert_eq!(
        (r["status"].as_str(), r["presented_via"].as_str()),
        (Some("human_action_required"), Some("tool_result"))
    );
    let human = &r["human_action"];
    assert_eq!(
        (
            human["verification_uri"].as_str(),
            human["user_code"].as_str()
        ),
        (Some(BASE_URI), Some(USER_CODE))
    );
    assert_eq!(human["instructions"], FIXED_HUMAN_TEXT);
    assert!(
        hits(&r, COMPLETE_URI).is_empty(),
        "never the _complete form"
    );
    assert!(hits(&r, "user_code=").is_empty());
    assert!(h.client.elicitations().is_empty());
}

// contract: OPM-006
#[tokio::test]
async fn opm_fallback_cli_only() {
    let h = start(FakeDaemon::new(), ClientOptions::default(), |c| {
        c.step_up_fallback = StepUpFallback::CliOnly;
    })
    .await;
    let r = h.ok("approve", json!({"approval_id": APPROVAL_ID})).await;
    assert_eq!(
        (r["status"].as_str(), r["presented_via"].as_str()),
        (Some("use_cli_or_slack"), Some("none"))
    );
    assert!(
        r["next"]
            .as_str()
            .unwrap()
            .contains(&format!("fort approval approve {APPROVAL_ID}"))
    );
    assert_eq!(h.daemon.calls(), ["get_approval"], "no BeginDecision");
    assert!(r.get("challenge_id").is_none() && r.get("human_action").is_none());
}

async fn stop_all_with(answer: Value) -> (String, Vec<String>) {
    let form = opts(ElicitSupport::Form, ElicitAnswer::Accept(answer));
    let h = start(FakeDaemon::new(), form, |_| {}).await;
    let r = h.ok("stop_all", json!({"reason": "drill"})).await;
    (r["status"].as_str().unwrap().to_owned(), h.daemon.calls())
}

// contract: OPM-007
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one block per §3.4 path")]
async fn opm_007_stop_all_confirmation() {
    // Form elicitation: only exactly `STOP ALL` runs it.
    for wrong in [
        json!({"confirm": "stop all"}),
        json!({"confirm": "STOP ALL "}),
        json!({}),
    ] {
        assert_eq!(
            stop_all_with(wrong).await,
            ("cancelled".to_owned(), Vec::new())
        );
    }
    let (status, calls) = stop_all_with(json!({"confirm": "STOP ALL"})).await;
    assert_eq!(
        (status.as_str(), calls),
        ("stopped", vec!["stop_all".to_owned()])
    );
    let declined = opts(ElicitSupport::Form, ElicitAnswer::Decline);
    let d = start(FakeDaemon::new(), declined, |_| {}).await;
    assert_eq!(d.ok("stop_all", json!({})).await["status"], "cancelled");
    assert!(!d.daemon.calls().contains(&"stop_all".to_owned()));

    // No form elicitation: a single-use token bound to the caller.
    let h = start(FakeDaemon::new(), ClientOptions::default(), |_| {}).await;
    let first = h.ok("stop_all", json!({})).await;
    assert_eq!(
        (first["status"].as_str(), first["agents_affected"].as_u64()),
        (Some("confirmation_required"), Some(4))
    );
    let token = first["confirmation"].as_str().unwrap().to_owned();
    assert!(
        token.len() == 26
            && token
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
    );
    assert!(!h.daemon.calls().contains(&"stop_all".to_owned()));
    let r = h.ok("stop_all", json!({"confirmation": token})).await;
    assert_eq!(
        (r["status"].as_str(), r["agents_affected"].as_u64()),
        (Some("stopped"), Some(4))
    );
    assert_eq!(
        h.err("stop_all", json!({"confirmation": token})).await,
        "confirmation_required",
        "reused"
    );

    let late = h.ok("stop_all", json!({})).await["confirmation"]
        .as_str()
        .unwrap()
        .to_owned();
    h.clock.advance(Duration::from_secs(61));
    assert_eq!(
        h.err("stop_all", json!({"confirmation": late})).await,
        "confirmation_required",
        "expired"
    );

    // A token issued to one principal does not work once the credential is another's, even
    // with the same OIDC subject, or none (a service account).
    for (id, subject) in [
        ("01JB8Z5Q3W4X6Y7Z8A9BCDEBOB", "alice"),
        ("01JB8Z5Q3W4X6Y7Z8A9BCDESVC", ""),
    ] {
        let alice = Principal {
            id: "01JB8Z5Q3W4X6Y7Z8A9BCDEALC".into(),
            oidc_subject: "alice".into(),
            ..Principal::default()
        };
        *h.daemon.principal.lock().unwrap() = alice;
        let t = h.ok("stop_all", json!({})).await["confirmation"]
            .as_str()
            .unwrap()
            .to_owned();
        *h.daemon.principal.lock().unwrap() = Principal {
            id: id.into(),
            oidc_subject: subject.into(),
            ..Principal::default()
        };
        assert_eq!(
            h.err("stop_all", json!({"confirmation": t})).await,
            "confirmation_required"
        );
    }
    *h.daemon.principal.lock().unwrap() = Principal::default();
    assert_eq!(
        h.err("stop_all", json!({})).await,
        "internal",
        "no principal id, no token"
    );
    let stops = h.daemon.calls().iter().filter(|c| *c == "stop_all").count();
    assert_eq!(stops, 1, "only the one confirmed call stopped everything");
    assert_eq!(
        h.err("stop_all", json!({"confirmation": "not-a-token"}))
            .await,
        "invalid_argument"
    );
}

// contract: OPM-004
#[test]
fn opm_004_export_details_never_pass_through() {
    // A finding's detail can quote the export (agent-writable): never passed through.
    let finding = fort_ledger::verify::Finding {
        code: "manifest_invalid".into(),
        stream: None,
        seq: Some(3),
        detail: format!("profile `{INJECTION}`"),
    };
    let v = export_finding(&finding);
    assert!(hits(&v, INJECTION).is_empty(), "{v}");
    assert_eq!(
        (v["code"].as_str(), v["seq"].as_u64()),
        (Some("manifest_invalid"), Some(3))
    );
}

#[tokio::test]
async fn list_agents_asks_for_deleted_agents() {
    let h = start(FakeDaemon::new(), ClientOptions::default(), |_| {}).await;
    let deleted = json!({"status": "deleted"});
    assert!(
        h.ok("list_agents", deleted.clone()).await["agents"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let mut gone = agent("01JB8Z5Q3W4X6Y7Z8A9BCDEAG3", "old");
    gone.state = fort_proto::v1::AgentState::Deleted.into();
    h.daemon.agents.lock().unwrap().push(gone);
    let r = h.ok("list_agents", deleted).await;
    assert_eq!(
        r["agents"][0]["status"], "deleted",
        "deleted agents are asked for"
    );
    assert_eq!(
        h.ok("list_agents", json!({})).await["agents"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
