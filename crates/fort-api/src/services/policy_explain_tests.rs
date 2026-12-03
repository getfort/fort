//! `ExplainAgent` through `router()`: the card of the IR the gate enforces, a rules-only apply
//! that changes it with no redeploy (ENF-023), and the errors that are never an empty card.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use fort_core::identity::Permission;
use fort_core::policy_ir::AgentKey;
use fort_proto::v1::{ExplainAgentRequest, ExplainAgentResponse};
use fort_store::repos::AgentRepo;
use fort_store::types::AgentStatus;
use fort_warden_policy::card::{agent_card, render_text};
use tonic::{Code, Status};

use crate::convert::card::card_to_proto;
use crate::services::apply_tests::{admin, apply, parts};
use crate::services::policy_tests::with_ops;
use crate::services::project_tests::{self, agent_id, grant, set_status};
use crate::services::test_world::{Files, World, projects, with_agent, world};

const EXPLAIN: &str = "/fort.v1.PolicyService/ExplainAgent";

/// `sre` with server `ops` and agent `a1`, whose own rule allows `get_logs` in `namespaces`.
fn bundle(namespaces: &str) -> Files {
    let rules = format!(
        "tool_access:\n  - server: ops\n    rulesets: [guard]\n    rules:\n      - id: reads\n        \
         tools: [get_logs]\n        when:\n          - {{ arg: $.namespace, in: [{namespaces}] }}\n        \
         outcome: allow\n"
    );
    with_agent(with_ops(projects(&["sre"]), "sre"), "sre", "a1", &rules)
}

async fn explain(w: &World, p: &str, a: &str) -> Result<ExplainAgentResponse, Status> {
    let agent_id = agent_id(&w.store, p, a).await.to_string();
    w.unary(EXPLAIN, &ExplainAgentRequest { agent_id }).await
}

fn a1() -> AgentKey {
    AgentKey {
        project: "sre".parse().unwrap(),
        agent: "a1".parse().unwrap(),
    }
}

/// The card the gate's loaded IR gives, as the RPC must answer it.
fn from_gate(w: &World) -> (fort_proto::v1::AgentCard, String) {
    let (_, ir) = w.gate.active.lock().unwrap().clone().unwrap();
    let card = agent_card(&ir, &a1()).unwrap();
    (card_to_proto(&card), render_text(&card, 100))
}

// contract: TRU-001
// contract: ENF-023
#[tokio::test]
async fn tru_explain_agent_rpc() {
    let w = admin();
    apply(&w, &bundle("alpha, beta"), "").await.unwrap();
    let got = explain(&w, "sre", "a1").await.unwrap();
    let (card, text) = from_gate(&w);
    assert_eq!(got.card.as_ref(), Some(&card));
    assert_eq!(got.text, text);
    assert!(got.generated_time.is_some());
    assert!(
        got.text.contains("namespace is one of: alpha, beta"),
        "{}",
        got.text
    );

    // A rules-only apply: the card follows the gate's new IR, and nothing is redeployed.
    let id = agent_id(&w.store, "sre", "a1").await;
    let before = AgentRepo::get(&*w.store, id).await.unwrap().unwrap();
    let writes = w.runtime.calls().writes().len();
    let applied = apply(&w, &bundle("alpha, gamma"), "").await.unwrap();
    assert!(!applied.noop);
    let after = explain(&w, "sre", "a1").await.unwrap();
    assert_eq!(after.card, Some(from_gate(&w).0));
    assert_ne!(after.card, got.card);
    assert!(
        after.text.contains("namespace is one of: alpha, gamma"),
        "{}",
        after.text
    );
    let changed: Vec<_> = got
        .text
        .lines()
        .zip(after.text.lines())
        .filter(|(b, a)| b != a)
        .collect();
    assert_eq!(
        changed.len(),
        2,
        "the provenance line and the phrase: {changed:?}"
    );
    let now = AgentRepo::get(&*w.store, id).await.unwrap().unwrap();
    assert_eq!(now.hashes, before.hashes, "intent unchanged");
    assert_eq!(now.generation, before.generation);
    assert_eq!(w.runtime.calls().writes().len(), writes, "no runtime write");

    // The card is the gate's IR, not the store's: change the loaded IR alone.
    {
        let mut slot = w.gate.active.lock().unwrap();
        let (hash, ir) = slot.clone().unwrap();
        let mut ir = (*ir).clone();
        let a = ir
            .projects
            .get_mut("sre")
            .unwrap()
            .agents
            .get_mut("a1")
            .unwrap();
        a.description = "loaded in the gate only".to_owned();
        *slot = Some((hash, Arc::new(ir)));
    }
    let gate_only = explain(&w, "sre", "a1").await.unwrap();
    assert!(
        gate_only.text.contains("loaded in the gate only"),
        "{}",
        gate_only.text
    );
}

// contract: TRU-001
#[tokio::test]
async fn explain_agent_errors_are_never_a_card() {
    // No bundle in the gate: agents exist in the store only.
    let w = world();
    project_tests::apply(&w.store, &["alpha"], &[("alpha", "a1")]).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    let st = explain(&w, "alpha", "a1").await.unwrap_err();
    assert_eq!(
        (parts(&st).0, parts(&st).2.as_str()),
        (Code::FailedPrecondition, "no_active_bundle")
    );

    // The agent is not in the gate's IR (added to the store after the load).
    let w = admin();
    apply(&w, &bundle("alpha"), "").await.unwrap();
    project_tests::apply(&w.store, &["sre"], &[("sre", "late")]).await;
    let st = explain(&w, "sre", "late").await.unwrap_err();
    assert_eq!(
        (parts(&st).0, parts(&st).2.as_str()),
        (Code::FailedPrecondition, "agent_not_in_active_bundle")
    );

    // A deleted agent is not found, though the gate's IR still has it.
    let id = agent_id(&w.store, "sre", "a1").await;
    let req = ExplainAgentRequest {
        agent_id: id.to_string(),
    };
    explain(&w, "sre", "a1").await.unwrap();
    set_status(&w.store, id, AgentStatus::Deleted, 0).await;
    let st = w
        .unary::<ExplainAgentResponse>(EXPLAIN, &req)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::NotFound);
    let unknown = ExplainAgentRequest {
        agent_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGA".to_owned(),
    };
    let st = w
        .unary::<ExplainAgentResponse>(EXPLAIN, &unknown)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::NotFound);
}

#[tokio::test]
async fn explain_agent_needs_agents_read() {
    let w = world();
    project_tests::apply(&w.store, &["alpha"], &[("alpha", "a1")]).await;
    grant(&w, Permission::PolicyRead, &["alpha"]).await;
    let st = explain(&w, "alpha", "a1").await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
}

/// [`bundle`] with `a1`'s own rule asking for `quorum` approvers before `get_logs`.
fn ask_bundle(quorum: u8) -> Files {
    let rules = format!(
        "tool_access:\n  - server: ops\n    rulesets: [guard]\n    rules:\n      - id: reads\n        \
         tools: [get_logs]\n        outcome: ask\n        reason: needs_review\n        \
         ask: {{ quorum: {quorum} }}\n"
    );
    with_agent(with_ops(projects(&["sre"]), "sre"), "sre", "a1", &rules)
}

/// The `CardAsk.required_approvals` of `get_logs`'s ask line.
fn asked(got: &ExplainAgentResponse) -> Vec<u32> {
    let card = got.card.as_ref().unwrap();
    let tools = card.servers.iter().flat_map(|s| &s.tools);
    tools
        .filter(|t| t.tool == "get_logs")
        .flat_map(|t| &t.lines)
        .filter_map(|l| l.ask.as_ref().map(|a| a.required_approvals))
        .collect()
}

// contract: TRU-001
#[tokio::test]
async fn tru_001_card_two_person_line() {
    let w = admin();
    apply(&w, &ask_bundle(2), "").await.unwrap();
    let got = explain(&w, "sre", "a1").await.unwrap();
    assert_eq!(asked(&got), [2]);
    assert!(
        got.text.contains("needs approval from 2 different people"),
        "{}",
        got.text
    );
    apply(&w, &ask_bundle(1), "").await.unwrap();
    let one = explain(&w, "sre", "a1").await.unwrap();
    assert_eq!(asked(&one), [1]);
    assert!(!one.text.contains("different people"), "{}", one.text);
}

// contract: TRU-001
#[tokio::test]
async fn tru_001_card_count_uses_floor() {
    let mut config = fort_config::DaemonConfig::default();
    config.approvals.required_approvals = 2;
    let w = crate::services::test_world::world_config(
        Arc::new(fort_testkit::repos::FakeStore::default()),
        config,
    );
    crate::services::apply_tests::grant_all(&w, 1);
    apply(&w, &ask_bundle(1), "").await.unwrap();
    let got = explain(&w, "sre", "a1").await.unwrap();
    assert_eq!(asked(&got), [2], "the install minimum raises the rule's 1");
    assert!(
        got.text.contains("needs approval from 2 different people"),
        "{}",
        got.text
    );
}
