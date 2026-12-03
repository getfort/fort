//! `Agent.deployed_intent_hash` (SPA-353): the intent hash the live sandbox was created or last
//! updated with, from its `sandboxes` row, beside `intent_hash`, the desired one (design/06 §3.4).

#![allow(clippy::unwrap_used, clippy::panic)]

use fort_core::identity::Permission;
use fort_core::runtime::{IntentHashes, OpId};
use fort_core::{AgentId, BundleHash, SandboxId};
use fort_proto::v1::{
    Agent, GetAgentRequest, GetAgentResponse, ListAgentsRequest, ListAgentsResponse,
};
use fort_store::repos::{AgentRepo, SandboxMapRepo};
use fort_store::types::RecordPolicy;

use super::project_tests::{HASHES, NOW, agent_id, apply, end_sandbox, grant, run_sandbox};
use super::test_world::{World, world};
use crate::convert;

const GET: &str = "/fort.v1.AgentService/GetAgent";
const LIST: &str = "/fort.v1.AgentService/ListAgents";

/// The intent an older apply left on a sandbox that has not loaded the new revision yet.
const OLD: IntentHashes = IntentHashes {
    static_hash: [3; 32],
    network_hash: [4; 32],
    intent_hash: [0xcd; 32],
};

fn prefixed(hash: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    hash.iter().fold(String::from("sha256:"), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The sandbox `sid` takes `hashes`, as the reconciler records a loaded revision (row 11).
fn loaded(sid: &str, bundle: BundleHash, hashes: IntentHashes) -> RecordPolicy {
    RecordPolicy {
        sandbox_id: SandboxId::new(sid).unwrap(),
        policy_version: 2,
        policy_hash: "rev2".to_owned(),
        bundle_hash: bundle,
        hashes,
        op: OpId::from_random([7; 16]),
        now: NOW,
    }
}

async fn get(w: &World, id: AgentId) -> Agent {
    let req = GetAgentRequest {
        agent_id: id.to_string(),
    };
    w.unary::<GetAgentResponse>(GET, &req)
        .await
        .unwrap()
        .agent
        .unwrap()
}

async fn listed(w: &World) -> Vec<Agent> {
    w.unary::<ListAgentsResponse>(LIST, &ListAgentsRequest::default())
        .await
        .unwrap()
        .agents
}

#[tokio::test]
async fn agent_deployed_intent_hash_follows_the_live_sandbox() {
    let w = world();
    let bundle = apply(&w.store, &["alpha"], &[("alpha", "a1")]).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    let a1 = agent_id(&w.store, "alpha", "a1").await;
    run_sandbox(&w.store, a1, bundle, "sbx1").await;

    // Created from the desired intent: the two hashes are equal.
    let a = get(&w, a1).await;
    assert_eq!(a.intent_hash, prefixed(&HASHES.intent_hash));
    assert_eq!(a.deployed_intent_hash, a.intent_hash);

    // The race in the issue: the desired row has the new hash, the sandbox still runs the old
    // intent (its revision has not loaded). The hashes differ, in both RPCs.
    w.store
        .record_policy(loaded("sbx1", bundle, OLD))
        .await
        .unwrap();
    let a = get(&w, a1).await;
    assert_eq!(a.intent_hash, prefixed(&HASHES.intent_hash));
    assert_eq!(a.deployed_intent_hash, prefixed(&OLD.intent_hash));
    assert_ne!(a.deployed_intent_hash, a.intent_hash);
    let all = listed(&w).await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].deployed_intent_hash, prefixed(&OLD.intent_hash));

    // The new revision loads: the sandbox row takes the desired hashes and the two are equal.
    w.store
        .record_policy(loaded("sbx1", bundle, HASHES))
        .await
        .unwrap();
    let a = get(&w, a1).await;
    assert_eq!(a.deployed_intent_hash, a.intent_hash);
}

#[tokio::test]
async fn agent_deployed_intent_hash_is_empty_without_a_live_sandbox() {
    let w = world();
    let bundle = apply(&w.store, &["alpha"], &[("alpha", "a1"), ("alpha", "a2")]).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    let (a1, a2) = (
        agent_id(&w.store, "alpha", "a1").await,
        agent_id(&w.store, "alpha", "a2").await,
    );
    // a1 never had a sandbox; a2's has ended.
    run_sandbox(&w.store, a2, bundle, "sbx2").await;
    end_sandbox(&w.store, "sbx2").await;
    for id in [a1, a2] {
        let a = get(&w, id).await;
        assert_eq!(a.deployed_intent_hash, "", "{}", a.name);
        assert_eq!(a.intent_hash, prefixed(&HASHES.intent_hash), "{}", a.name);
        assert_eq!(a.sandbox_id, "");
    }
}

#[tokio::test]
async fn convert_agent_deployed_intent_hash() {
    let w = world();
    let bundle = apply(&w.store, &["alpha"], &[("alpha", "a1")]).await;
    let a1 = agent_id(&w.store, "alpha", "a1").await;
    run_sandbox(&w.store, a1, bundle, "sbx1").await;
    w.store
        .record_policy(loaded("sbx1", bundle, OLD))
        .await
        .unwrap();
    let rec = AgentRepo::get(&*w.store, a1).await.unwrap().unwrap();
    let live = SandboxMapRepo::live_for_agent(&*w.store, a1)
        .await
        .unwrap()
        .unwrap();

    let with = convert::agent::agent(&rec, Some(&live), None).unwrap();
    let want = prefixed(&OLD.intent_hash);
    assert_eq!(with.deployed_intent_hash, want);
    assert_eq!(want.len(), "sha256:".len() + 64);
    assert_eq!(with.intent_hash, prefixed(&HASHES.intent_hash));
    assert_eq!(with.sandbox_id, "sbx1");

    let without = convert::agent::agent(&rec, None, None).unwrap();
    assert_eq!(without.deployed_intent_hash, "");
    assert_eq!(without.intent_hash, with.intent_hash);
    assert_eq!(without.sandbox_id, "");
}
