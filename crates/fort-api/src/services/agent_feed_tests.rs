//! The agent feed (API-008): removals, partial scans, the boot seed, and the external changes
//! it publishes. Ticked by hand (`Feed::tick`) except where boot is the point.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Duration;

use async_trait::async_trait;
use fort_core::AgentId;
use fort_core::identity::Permission;
use fort_core::runtime::IntentHashes;
use fort_proto::v1::{AgentState, StopScope, WatchAgentsRequest};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, SandboxMapRepo};
use fort_store::types::{
    AgentQuery, AgentRecord, AgentStatus, AgentTransition, BeginGeneration, PageOf, RestartWrite,
    RuntimeOp,
};
use tokio_util::sync::CancellationToken;

use super::super::agent_feed::Feed;
use super::super::project_tests::{Event, Watch, agent_id, apply, grant, run_sandbox, set_status};
use super::super::state::ServiceTasks;
use super::super::test_world::{Faults, Method, world};
use super::{fleet, record, removed, services, snapshot, upsert};

// contract: API-008
#[tokio::test]
async fn agent_feed_publishes_removal() {
    let w = fleet().await;
    let s = services(&w);
    let mut feed = Feed::seeded(&s).await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    snapshot(&mut watch).await;
    let mut away = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    let (_, token) = snapshot(&mut away).await;
    drop(away);
    let a2 = agent_id(&w.store, "alpha", "a2").await;
    set_status(&w.store, a2, AgentStatus::Deleted, 0).await;
    feed.tick(&s).await;
    assert_eq!(removed(watch.next().await.event), a2.to_string());
    let resume = WatchAgentsRequest {
        resume_token: token,
        ..WatchAgentsRequest::default()
    };
    let mut back = Watch::open(&w, &resume).await.unwrap();
    assert_eq!(
        removed(back.next().await.event),
        a2.to_string(),
        "kept in the ring"
    );
}

// contract: API-008
#[tokio::test]
async fn agent_feed_partial_scan_removes_nothing() {
    let w = world();
    let names: Vec<String> = (0..502).map(|i| format!("a{i:03}")).collect();
    let agents: Vec<(&str, &str)> = names.iter().map(|n| ("alpha", n.as_str())).collect();
    apply(&w.store, &["alpha"], &agents).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    let s = services(&w);
    let mut feed = Feed::seeded(&s).await;
    let (first, last) = (
        agent_id(&w.store, "alpha", "a000").await,
        agent_id(&w.store, "alpha", "a501").await,
    );
    let req = WatchAgentsRequest {
        agent_ids: vec![first.to_string(), last.to_string()],
        ..WatchAgentsRequest::default()
    };
    let mut watch = Watch::open(&w, &req).await.unwrap();
    assert_eq!(snapshot(&mut watch).await.0, ["a000", "a501"]);
    set_status(&w.store, first, AgentStatus::Running, 0).await;
    set_status(&w.store, last, AgentStatus::Deleted, 0).await;
    // The scan's second page fails: what was read is published, nothing is removed.
    w.faults.fail(Method::ListAgents, 1, StoreError::Io);
    feed.tick(&s).await;
    assert_eq!(upsert(watch.next().await.event).name, "a000");
    assert!(watch.quiet().await);
    feed.tick(&s).await;
    assert_eq!(removed(watch.next().await.event), last.to_string());
}

// contract: API-008
#[tokio::test]
async fn agent_feed_seeded_before_serving() {
    let w = world();
    let names: Vec<String> = (0..300).map(|i| format!("a{i:03}")).collect();
    let agents: Vec<(&str, &str)> = names.iter().map(|n| ("alpha", n.as_str())).collect();
    apply(&w.store, &["alpha"], &agents).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    let cancel = CancellationToken::new();
    let handle = w.deps.services_handle().unwrap();
    ServiceTasks::spawn(&handle, cancel.clone()).await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    assert_eq!(snapshot(&mut watch).await.0.len(), 300);
    // Ticks run (1 s while watched); none floods the 256-slot hub.
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert!(watch.quiet().await);
    let a7 = agent_id(&w.store, "alpha", "a007").await;
    set_status(&w.store, a7, AgentStatus::Running, 0).await;
    handle.0.feed.notify_one();
    assert_eq!(upsert(watch.next().await.event).name, "a007");
    cancel.cancel();
}

// contract: API-008
#[tokio::test]
async fn agent_feed_publishes_external_changes() {
    let w = fleet().await;
    let s = services(&w);
    let mut feed = Feed::seeded(&s).await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    snapshot(&mut watch).await;
    let a1 = agent_id(&w.store, "alpha", "a1").await;
    set_status(&w.store, a1, AgentStatus::Crashed, 0).await;
    feed.tick(&s).await;
    let got = upsert(watch.next().await.event);
    assert_eq!(
        (got.name.as_str(), got.state),
        ("a1", AgentState::Crashed.into())
    );
    w.stops.agents.lock().unwrap().insert(a1);
    feed.tick(&s).await;
    assert_eq!(
        upsert(watch.next().await.event).stop_scope,
        StopScope::Agent as i32
    );
    feed.tick(&s).await;
    assert!(watch.quiet().await, "an unchanged agent is not sent again");
}

// contract: API-008
#[tokio::test]
async fn agent_feed_publishes_restart_count() {
    let w = fleet().await;
    let s = services(&w);
    let mut feed = Feed::seeded(&s).await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    snapshot(&mut watch).await;
    let a2 = agent_id(&w.store, "alpha", "a2").await;
    set_status(&w.store, a2, AgentStatus::Pending, 3).await;
    feed.tick(&s).await;
    let got = upsert(watch.next().await.event);
    assert_eq!((got.name.as_str(), got.restart_count), ("a2", 3));
}

// contract: API-008
#[tokio::test]
async fn agent_feed_publishes_policy_record() {
    let w = world();
    let bundle = apply(&w.store, &["alpha"], &[("alpha", "a1")]).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    let s = services(&w);
    let mut feed = Feed::seeded(&s).await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    snapshot(&mut watch).await;
    let a1 = agent_id(&w.store, "alpha", "a1").await;
    run_sandbox(&w.store, a1, bundle, "sbx1").await;
    feed.tick(&s).await;
    let got = upsert(watch.next().await.event);
    assert_eq!((got.sandbox_id.as_str(), got.policy_version), ("sbx1", 0));
    w.store
        .record_policy(record("sbx1", 7, bundle))
        .await
        .unwrap();
    feed.tick(&s).await;
    let got = upsert(watch.next().await.event);
    assert_eq!((got.policy_version, got.policy_hash.as_str()), (7, "rev7"));
}

/// `ListAgents` faults for the feed's partial-scan test; every other call passes through.
#[async_trait]
impl AgentRepo for Faults {
    async fn list(&self, q: AgentQuery) -> Result<PageOf<AgentRecord>, StoreError> {
        self.check(Method::ListAgents)?;
        AgentRepo::list(&*self.inner, q).await
    }

    async fn get(&self, id: AgentId) -> Result<Option<AgentRecord>, StoreError> {
        AgentRepo::get(&*self.inner, id).await
    }

    async fn desired_all(&self) -> Result<Vec<AgentRecord>, StoreError> {
        AgentRepo::desired_all(&*self.inner).await
    }

    async fn transition(&self, t: AgentTransition) -> Result<AgentRecord, StoreError> {
        self.inner.transition(t).await
    }

    async fn begin_generation(
        &self,
        b: BeginGeneration,
    ) -> Result<(AgentRecord, RuntimeOp), StoreError> {
        self.inner.begin_generation(b).await
    }

    async fn refresh_intent_hashes(
        &self,
        updates: &[(AgentId, IntentHashes)],
    ) -> Result<u32, StoreError> {
        self.inner.refresh_intent_hashes(updates).await
    }

    async fn request_restart(&self, r: RestartWrite) -> Result<(), StoreError> {
        self.inner.request_restart(r).await
    }
}

// contract: API-008
#[tokio::test]
async fn agent_feed_removes_an_agent_it_never_saw() {
    // Gate 3 round 2: an agent created after the feed's last scan reaches a watch through its
    // own snapshot, then is deleted before the next scan; the removal still arrives.
    let w = world();
    let s = services(&w);
    let mut feed = Feed::seeded(&s).await;
    apply(&w.store, &["alpha"], &[("alpha", "a1"), ("alpha", "a3")]).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    let (shown, _) = snapshot(&mut watch).await;
    assert!(shown.iter().any(|n| n == "a3"), "the snapshot shows a3");
    let a3 = agent_id(&w.store, "alpha", "a3").await;
    set_status(&w.store, a3, AgentStatus::Deleted, 0).await;
    feed.tick(&s).await;
    let mut seen = Vec::new();
    while seen.len() < 2 {
        seen.push(watch.next().await.event);
    }
    let gone = Some(Event::RemovedAgentId(a3.to_string()));
    assert!(seen.contains(&gone), "a3's removal arrives: {seen:?}");
}
