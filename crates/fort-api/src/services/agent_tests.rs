//! `AgentService`'s list, get and watch through `router()`, and the agent feed (API-004,
//! API-008). The feed is ticked by hand (`Feed::tick`) except where boot is the point; watches
//! are read message by message through the real layer.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use fort_core::identity::{Permission, Scope};
use fort_core::runtime::OpId;
use fort_core::{AgentId, SandboxId};
use fort_proto::v1::{
    AgentState, GetAgentRequest, GetAgentResponse, ListAgentsRequest, ListAgentsResponse,
    WatchAgentsRequest,
};
use fort_store::repos::SandboxMapRepo;
use fort_store::types::{AgentStatus, RecordPolicy};
use tonic::Code;

use super::agent_feed::Feed;
use super::project_tests::{
    Event, HASHES, NOW, Watch, agent_id, apply, end_sandbox, grant, project_id, run_sandbox,
    set_status,
};
use super::state::Services;
use super::test_world::{World, world};
use crate::error::tests::detail_of;
use crate::pagination::PageCursor;

const LIST: &str = "/fort.v1.AgentService/ListAgents";
const GET: &str = "/fort.v1.AgentService/GetAgent";

fn services(w: &World) -> Arc<Services> {
    w.deps.services_handle().unwrap().0
}

/// `alpha` {a1, a2}, `beta` {b1, b2}, `gamma` {g1, g2}; caller 1 reads `alpha`.
async fn fleet() -> World {
    let w = world();
    let agents = [
        ("alpha", "a1"),
        ("alpha", "a2"),
        ("beta", "b1"),
        ("beta", "b2"),
        ("gamma", "g1"),
        ("gamma", "g2"),
    ];
    apply(&w.store, &["alpha", "beta", "gamma"], &agents).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    w
}

/// Removes every grant caller 1 holds on `project`.
async fn revoke(w: &World, project: &str) {
    let p = project_id(&w.store, project).await;
    w.authz
        .grants
        .lock()
        .unwrap()
        .retain(|(_, _, s)| *s != Scope::Project(p));
}

async fn id(w: &World, p: &str, a: &str) -> String {
    agent_id(&w.store, p, a).await.to_string()
}

/// The upserts' names up to `snapshot_end`, and its resume token.
async fn snapshot(watch: &mut Watch) -> (Vec<String>, String) {
    let mut names = Vec::new();
    loop {
        let m = watch.next().await;
        match m.event.unwrap() {
            Event::Upsert(a) => names.push(a.name),
            Event::SnapshotEnd(_) => return (names, m.resume_token),
            other => panic!("unexpected {other:?}"),
        }
    }
}

fn upsert(e: Option<Event>) -> fort_proto::v1::Agent {
    match e {
        Some(Event::Upsert(a)) => a,
        other => panic!("not an upsert: {other:?}"),
    }
}

fn removed(e: Option<Event>) -> String {
    match e {
        Some(Event::RemovedAgentId(id)) => id,
        other => panic!("not a removal: {other:?}"),
    }
}

async fn list(w: &World, req: &ListAgentsRequest) -> Vec<String> {
    let got: ListAgentsResponse = w.unary(LIST, req).await.unwrap();
    got.agents.into_iter().map(|a| a.name).collect()
}

// contract: API-004
#[tokio::test]
async fn api_004_list_agents_scoped() {
    let w = fleet().await;
    grant(&w, Permission::AgentsRead, &["gamma"]).await;
    assert_eq!(
        list(&w, &ListAgentsRequest::default()).await,
        ["a1", "a2", "g1", "g2"]
    );
    let a1 = agent_id(&w.store, "alpha", "a1").await;
    set_status(&w.store, a1, AgentStatus::Running, 0).await;
    let g2 = agent_id(&w.store, "gamma", "g2").await;
    set_status(&w.store, g2, AgentStatus::Crashed, 0).await;
    let b1 = agent_id(&w.store, "beta", "b1").await;
    set_status(&w.store, b1, AgentStatus::Running, 0).await;
    let running = ListAgentsRequest {
        states: vec![AgentState::Running.into(), AgentState::Crashed.into()],
        ..ListAgentsRequest::default()
    };
    assert_eq!(list(&w, &running).await, ["a1", "g2"]);
    // Paging walks the filtered rows only.
    let mut req = ListAgentsRequest {
        page_size: 1,
        ..ListAgentsRequest::default()
    };
    let mut names = Vec::new();
    loop {
        let got: ListAgentsResponse = w.unary(LIST, &req).await.unwrap();
        names.extend(got.agents.into_iter().map(|a| a.name));
        if got.next_page_token.is_empty() {
            break;
        }
        req.page_token = got.next_page_token;
    }
    assert_eq!(names, ["a1", "a2", "g1", "g2"]);
    // A project the caller can't read is refused, never listed empty.
    let beta = ListAgentsRequest {
        project: "beta".into(),
        ..ListAgentsRequest::default()
    };
    let err = w
        .unary::<ListAgentsResponse>(LIST, &beta)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    // A revoked project's agents leave an open watch.
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    assert_eq!(snapshot(&mut watch).await.0, ["a1", "a2", "g1", "g2"]);
    revoke(&w, "gamma").await;
    w.deps.services_handle().unwrap().rescope_watches();
    let mut gone = vec![
        removed(watch.next().await.event),
        removed(watch.next().await.event),
    ];
    gone.sort();
    let mut want = vec![id(&w, "gamma", "g1").await, g2.to_string()];
    want.sort();
    assert_eq!(gone, want);
    assert!(watch.quiet().await);
}

// contract: API-004
#[tokio::test]
async fn api_004_watch_scope_grant_sends_existing_agents() {
    let w = fleet().await;
    let ids = vec![id(&w, "alpha", "a1").await, id(&w, "beta", "b1").await];
    let req = WatchAgentsRequest {
        agent_ids: ids,
        ..WatchAgentsRequest::default()
    };
    let mut watch = Watch::open(&w, &req).await.unwrap();
    let (names, token) = snapshot(&mut watch).await;
    assert_eq!(names, ["a1"]);
    grant(&w, Permission::AgentsRead, &["beta"]).await;
    w.deps.services_handle().unwrap().rescope_watches();
    // b1 is unchanged, so the feed never publishes it: the rescope reads it; b2 stays filtered.
    let m = watch.next().await;
    assert_eq!(upsert(m.event).name, "b1");
    assert_eq!(
        m.resume_token, token,
        "the last token from before the rescope"
    );
    assert!(watch.quiet().await);
}

// contract: API-004
#[tokio::test]
async fn api_004_watch_resume_then_revoke() {
    let w = fleet().await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    let (names, token) = snapshot(&mut watch).await;
    assert_eq!(names, ["a1", "a2"]);
    drop(watch);
    let resume = WatchAgentsRequest {
        resume_token: token.clone(),
        ..WatchAgentsRequest::default()
    };
    let mut watch = Watch::open(&w, &resume).await.unwrap();
    assert!(watch.quiet().await, "a valid resume sends no snapshot");
    revoke(&w, "alpha").await;
    w.deps.services_handle().unwrap().rescope_watches();
    let (m1, m2) = (watch.next().await, watch.next().await);
    assert_eq!(
        (m1.resume_token.as_str(), m2.resume_token.as_str()),
        (token.as_str(), token.as_str())
    );
    let mut gone = vec![removed(m1.event), removed(m2.event)];
    gone.sort();
    let mut want = vec![id(&w, "alpha", "a1").await, id(&w, "alpha", "a2").await];
    want.sort();
    assert_eq!(gone, want);
    assert!(watch.quiet().await);
}

// contract: API-004
#[tokio::test]
async fn api_004_watch_agents_ids_filter() {
    let w = fleet().await;
    let s = services(&w);
    let mut feed = Feed::seeded(&s).await;
    let ids = vec![id(&w, "alpha", "a1").await, id(&w, "gamma", "g1").await];
    let req = WatchAgentsRequest {
        agent_ids: ids.clone(),
        ..WatchAgentsRequest::default()
    };
    let mut watch = Watch::open(&w, &req).await.unwrap();
    let (names, token) = snapshot(&mut watch).await;
    assert_eq!(names, ["a1"], "g1's project is not authorised");
    for (p, a) in [("alpha", "a1"), ("alpha", "a2"), ("gamma", "g1")] {
        set_status(
            &w.store,
            agent_id(&w.store, p, a).await,
            AgentStatus::Running,
            0,
        )
        .await;
    }
    feed.tick(&s).await;
    assert_eq!(upsert(watch.next().await.event).name, "a1");
    assert!(watch.quiet().await);
    drop(watch);
    let resume = WatchAgentsRequest {
        agent_ids: ids,
        resume_token: token,
        ..WatchAgentsRequest::default()
    };
    let mut watch = Watch::open(&w, &resume).await.unwrap();
    let a1 = upsert(watch.next().await.event);
    assert_eq!(
        (a1.name.as_str(), a1.state),
        ("a1", AgentState::Running.into())
    );
    assert!(
        watch.quiet().await,
        "a2 and g1 are filtered from the replay"
    );
    grant(&w, Permission::AgentsRead, &["gamma"]).await;
    w.deps.services_handle().unwrap().rescope_watches();
    assert_eq!(upsert(watch.next().await.event).name, "g1");
    assert!(watch.quiet().await, "g2 is not a named id");
}

fn record(sid: &str, version: u64, bundle: fort_core::BundleHash) -> RecordPolicy {
    RecordPolicy {
        sandbox_id: SandboxId::new(sid).unwrap(),
        policy_version: version,
        policy_hash: format!("rev{version}"),
        bundle_hash: bundle,
        hashes: HASHES,
        op: OpId::from_random([9; 16]),
        now: NOW,
    }
}

#[tokio::test]
async fn get_agent_shows_live_sandbox() {
    let w = world();
    let bundle = apply(&w.store, &["alpha"], &[("alpha", "a1")]).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    let a1: AgentId = agent_id(&w.store, "alpha", "a1").await;
    run_sandbox(&w.store, a1, bundle, "sbx1").await;
    w.store
        .record_policy(record("sbx1", 4, bundle))
        .await
        .unwrap();
    let req = GetAgentRequest {
        agent_id: a1.to_string(),
    };
    let got: GetAgentResponse = w.unary(GET, &req).await.unwrap();
    let a = got.agent.unwrap();
    assert_eq!(
        (a.sandbox_id.as_str(), a.sandbox_name.as_str()),
        ("sbx1", "sbx1")
    );
    assert_eq!((a.policy_version, a.policy_hash.as_str()), (4, "rev4"));
    assert_eq!((a.state, a.generation), (AgentState::Running.into(), 1));
    // The same `sha256:<hex>` form as `ApplyBundleResponse.bundle_hash` (gate 3 round 3).
    assert_eq!(a.bundle_hash, bundle.prefixed());
    assert_eq!(
        (a.providers, a.tool_servers, a.binaries),
        (
            vec!["anthropic".to_owned()],
            vec!["search".to_owned()],
            vec!["/bin/a".to_owned()]
        )
    );
    assert_eq!(a.intent_hash, format!("sha256:{}", "ab".repeat(32)));
    end_sandbox(&w.store, "sbx1").await;
    let a = w
        .unary::<GetAgentResponse>(GET, &req)
        .await
        .unwrap()
        .agent
        .unwrap();
    assert_eq!(
        (
            a.sandbox_id.as_str(),
            a.sandbox_name.as_str(),
            a.policy_version
        ),
        ("", "", 0)
    );
    assert!(a.policy_hash.is_empty());
}

#[tokio::test]
async fn list_agents_page_boundary_skips_nothing() {
    let w = fleet().await;
    grant(&w, Permission::AgentsRead, &["gamma"]).await;
    // Store pages of 2 cross the hidden `beta` rows; the cut never falls inside one.
    let mut req = ListAgentsRequest {
        page_size: 2,
        ..ListAgentsRequest::default()
    };
    let mut pages = Vec::new();
    loop {
        let got: ListAgentsResponse = w.unary(LIST, &req).await.unwrap();
        pages.push(got.agents.into_iter().map(|a| a.name).collect::<Vec<_>>());
        if got.next_page_token.is_empty() {
            break;
        }
        req.page_token = got.next_page_token;
    }
    assert_eq!(pages, [vec!["a1", "a2"], vec!["g1", "g2"]]);
}

#[tokio::test]
async fn list_agents_altered_token_is_page_token_invalid() {
    let w = fleet().await;
    let req = ListAgentsRequest {
        page_size: 1,
        ..ListAgentsRequest::default()
    };
    let got: ListAgentsResponse = w.unary(LIST, &req).await.unwrap();
    assert!(!got.next_page_token.is_empty());
    // A well-formed cursor around a store token the store never issued.
    let altered = PageCursor {
        method: LIST.to_owned(),
        fingerprint: fingerprint(&req),
        last_key: "not-a-store-token".to_owned(),
    };
    let bad = ListAgentsRequest {
        page_token: altered.encode(),
        ..req
    };
    let err = w.unary::<ListAgentsResponse>(LIST, &bad).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
    assert_eq!(
        detail_of(&err).code,
        fort_proto::v1::ErrorCode::PageTokenInvalid as i32
    );
}

fn fingerprint(req: &ListAgentsRequest) -> [u8; 16] {
    use prost::Message as _;
    crate::authz::decode::fingerprint("fort.v1.ListAgentsRequest", &req.encode_to_vec()).unwrap()
}

#[path = "agent_feed_tests.rs"]
mod feed;

// contract: API-004
#[tokio::test]
async fn api_004_watch_revoked_during_creation() {
    // Gate 3 round 4: a binding revoked after the layer read the scope but before the watch
    // subscribed (so its rescope is missed) still hides the project: the handler re-reads the
    // scope once subscribed.
    let w = fleet().await;
    let alpha = project_id(&w.store, "alpha").await;
    let next = *w.authz.listed.lock().unwrap() + 1;
    let grant = (1, Permission::AgentsRead, Scope::Project(alpha));
    *w.authz.revoke_after.lock().unwrap() = Some((next, grant));
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    let (names, _) = snapshot(&mut watch).await;
    assert!(
        names.is_empty(),
        "nothing of the revoked project: {names:?}"
    );
    let mut feed = Feed::seeded(&services(&w)).await;
    let a1 = agent_id(&w.store, "alpha", "a1").await;
    set_status(&w.store, a1, AgentStatus::Running, 0).await;
    feed.tick(&services(&w)).await;
    assert!(watch.quiet().await, "no update of the revoked project");
}

// contract: API-004
#[tokio::test]
async fn api_004_watch_deleted_while_away_then_revoked() {
    // Gate 3 round 6: a1 is deleted while the client is away and before the feed publishes it;
    // the resumed watch still counts a1 as held, so revoking the project removes it too.
    let w = fleet().await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    let (_, token) = snapshot(&mut watch).await;
    drop(watch);
    let a1 = agent_id(&w.store, "alpha", "a1").await;
    set_status(&w.store, a1, AgentStatus::Deleted, 0).await;
    let resume = WatchAgentsRequest {
        resume_token: token,
        ..WatchAgentsRequest::default()
    };
    let mut watch = Watch::open(&w, &resume).await.unwrap();
    assert!(watch.quiet().await, "a valid resume sends no snapshot");
    revoke(&w, "alpha").await;
    w.deps.services_handle().unwrap().rescope_watches();
    let mut gone = vec![
        removed(watch.next().await.event),
        removed(watch.next().await.event),
    ];
    gone.sort();
    let mut want = vec![a1.to_string(), id(&w, "alpha", "a2").await];
    want.sort();
    assert_eq!(gone, want);
}
