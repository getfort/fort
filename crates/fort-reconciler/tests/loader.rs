//! The loaders over the testkit fakes: RTM-002 end to end, and the two tiers of reads.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

mod support;

use fort_core::approval::StopScope;
use fort_core::runtime::RuntimeError;
use fort_core::toolhost::{ToolServerId, ToolServerStatus};
use fort_reconciler::model::{
    Governance, Loader, ProviderCache, Readiness, STOP_POLL, STOP_READ_BUDGET,
};
use fort_reconciler::plan::{Action, AgentPlan, converged, plan};
use fort_store::error::StoreError;
use fort_store::repos::ToolServerRepo;
use fort_store::types::{
    PageOf, SealedBlob, SpecRefresh, TimestampMs, ToolServerQuery, ToolServerRecord,
};
use fort_testkit::RuntimeMethod;
use support::harness::World;
use support::{at, cfg};

fn loader<'a>(w: &'a World, cache: &'a ProviderCache) -> Loader<'a> {
    Loader {
        deps: &w.deps,
        providers: cache,
        toolhost_adopted: false,
    }
}

/// Registers provider `anthropic` in the agent's workspace.
async fn provider(w: &World, ws: &fort_core::runtime::WorkspaceRef) {
    use fort_core::runtime::Runtime as _;
    let reg = fort_core::provider::ProviderRegistration {
        name: fort_core::policy_ir::ProviderName::new("anthropic").unwrap(),
        profile_id: "anthropic".to_owned(),
        labels: std::collections::BTreeMap::new(),
        credentials: std::collections::BTreeMap::new(),
        refresh: None,
        request_id: fort_core::runtime::OpId::from_random([5; 16]),
    };
    w.runtime
        .register_provider(ws, reg, fort_core::runtime::OpId::from_random([5; 16]))
        .await
        .unwrap();
}

#[tokio::test]
async fn rtm_002_converged_plans_no_writes() {
    // contract: RTM-002
    let w = World::new();
    let a = w.agent().await;
    let sbx = w.deploy(&a).await;
    provider(&w, &sbx.workspace).await;
    let cache = ProviderCache::new(std::time::Duration::from_secs(30));
    let writes_before = w.runtime.calls().writes().len();
    for _ in 0..3 {
        let (d, o) = loader(&w, &cache).agent(a.id).await.unwrap().unwrap();
        assert!(converged(&d, &o), "{o:?}");
        assert_eq!(plan(&d, &o, at(1_000), &cfg()), AgentPlan::default());
    }
    assert_eq!(
        w.runtime.calls().writes().len(),
        writes_before,
        "loading writes nothing"
    );
}

#[tokio::test]
async fn state_runtime_info_failure_leaves_governance_unknown_but_stops() {
    let w = World::new();
    let a = w.agent().await;
    w.deploy(&a).await;
    w.runtime.fail_next(
        RuntimeMethod::Info,
        RuntimeError::Unavailable {
            retry_after: std::time::Duration::ZERO,
        },
        1,
    );
    w.runtime.fail_next(
        RuntimeMethod::GetAgent,
        RuntimeError::Unavailable {
            retry_after: std::time::Duration::ZERO,
        },
        1,
    );
    *w.stops.0.lock().unwrap() = Some(StopScope::All);
    let cache = ProviderCache::new(std::time::Duration::from_secs(30));
    let (d, o) = loader(&w, &cache).agent(a.id).await.unwrap().unwrap();
    assert_eq!(
        (o.governance, o.readiness),
        (Governance::Unknown, Readiness::Unknown)
    );
    let p = plan(&d, &o, at(1_000), &cfg());
    assert!(p.actions.contains(&Action::Stop), "{p:?}");
}

#[tokio::test]
async fn state_missing_provider_is_observed_not_an_error() {
    let w = World::new();
    let a = w.agent().await;
    w.deploy(&a).await;
    let cache = ProviderCache::new(std::time::Duration::from_secs(30));
    let (_, o) = loader(&w, &cache).agent(a.id).await.unwrap().unwrap();
    assert!(!o.providers_present, "NotFound means absent");
    assert_eq!(o.readiness, Readiness::Known);
}

#[tokio::test]
async fn state_tools_ready_uses_live_toolhost() {
    let w = World::new();
    let a = w.agent().await;
    let cache = ProviderCache::new(std::time::Duration::from_secs(30));
    let (d, o) = loader(&w, &cache).agent(a.id).await.unwrap().unwrap();
    // No tool endpoints in this agent's intent: ready; a dependency the host does not know
    // (status None) is covered by the pure planner tests through `tools_ready = false`.
    assert!(o.tools_ready && d.tool_deps.is_empty());
}

#[tokio::test(start_paused = true)]
async fn state_stop_is_planned_while_readiness_reads_hang() {
    // STP-006: the Stop is planned within 5 s, whatever the gateway's read latency.
    let w = World::new();
    let a = w.agent().await;
    w.deploy(&a).await;
    w.runtime.set_latency(std::time::Duration::from_secs(30));
    *w.stops.0.lock().unwrap() = Some(StopScope::All);
    let cache = ProviderCache::new(std::time::Duration::from_secs(30));
    let started = tokio::time::Instant::now();
    let loaded = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        loader(&w, &cache).agent(a.id),
    )
    .await;
    let (d, o) = loaded.expect("loaded within 5 s").unwrap().unwrap();
    assert!(started.elapsed() <= STOP_READ_BUDGET);
    assert_eq!(o.readiness, Readiness::Unknown);
    let p = plan(&d, &o, at(1_000), &cfg());
    assert!(p.actions.contains(&Action::Stop), "{p:?}");
}

#[tokio::test(start_paused = true)]
async fn state_stop_engaged_during_a_load_ends_its_reads() {
    // STP-006: a stop that arrives while a load is waiting on the gateway is planned at once.
    let w = World::new();
    let a = w.agent().await;
    w.deploy(&a).await;
    w.runtime.set_latency(std::time::Duration::from_secs(30));
    let cache = ProviderCache::new(std::time::Duration::from_secs(30));
    let l = loader(&w, &cache);
    let load = l.agent(a.id);
    let engage = async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        *w.stops.0.lock().unwrap() = Some(StopScope::All);
        tokio::time::Instant::now()
    };
    let (loaded, engaged) = tokio::join!(
        tokio::time::timeout(std::time::Duration::from_secs(5), load),
        engage
    );
    let (d, o) = loaded.expect("loaded within 5 s").unwrap().unwrap();
    assert!(engaged.elapsed() <= STOP_POLL, "ended at the next check");
    assert_eq!(
        (d.stop, o.readiness),
        (Some(StopScope::All), Readiness::Unknown)
    );
    let p = plan(&d, &o, at(1_000), &cfg());
    assert!(p.actions.contains(&Action::Stop), "{p:?}");
}

/// A tool-server repository whose `desired_all` answers after `1`.
struct SlowToolServers(std::sync::Arc<fort_testkit::FakeStore>, std::time::Duration);

#[async_trait::async_trait]
impl ToolServerRepo for SlowToolServers {
    async fn list(&self, q: ToolServerQuery) -> Result<PageOf<ToolServerRecord>, StoreError> {
        self.0.list(q).await
    }
    async fn desired_all(&self) -> Result<Vec<ToolServerRecord>, StoreError> {
        tokio::time::sleep(self.1).await;
        ToolServerRepo::desired_all(&*self.0).await
    }
    async fn set_status(
        &self,
        id: &ToolServerId,
        s: &ToolServerStatus,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.0.set_status(id, s, now).await
    }
    async fn set_rev(
        &self,
        id: &ToolServerId,
        rev: u32,
        container: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.0.set_rev(id, rev, container, now).await
    }
    async fn set_relay_token(
        &self,
        id: &ToolServerId,
        t: &SealedBlob,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.0.set_relay_token(id, t, now).await
    }
    async fn refresh_spec_hashes(&self, rows: &[SpecRefresh]) -> Result<u32, StoreError> {
        self.0.refresh_spec_hashes(rows).await
    }
}

#[tokio::test(start_paused = true)]
async fn state_stop_is_planned_while_the_tool_server_read_hangs() {
    // STP-006: the tool-server lookup is a readiness read, inside the stop budget.
    let mut w = World::new();
    let a = w.agent().await;
    w.deploy(&a).await;
    let slow = SlowToolServers(w.store.clone(), std::time::Duration::from_secs(30));
    w.deps.tool_servers = std::sync::Arc::new(slow);
    *w.stops.0.lock().unwrap() = Some(StopScope::All);
    let cache = ProviderCache::new(std::time::Duration::from_secs(30));
    let started = tokio::time::Instant::now();
    let loaded = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        loader(&w, &cache).agent(a.id),
    )
    .await;
    let (d, o) = loaded.expect("loaded within 5 s").unwrap().unwrap();
    assert!(started.elapsed() <= STOP_READ_BUDGET);
    assert_eq!(o.readiness, Readiness::Unknown);
    let p = plan(&d, &o, at(1_000), &cfg());
    assert!(p.actions.contains(&Action::Stop), "{p:?}");
}

#[tokio::test(start_paused = true)]
async fn state_slow_reads_without_a_stop_are_waited_for() {
    let w = World::new();
    let a = w.agent().await;
    w.deploy(&a).await;
    w.runtime.set_latency(std::time::Duration::from_secs(30));
    let cache = ProviderCache::new(std::time::Duration::from_secs(30));
    let (_, o) = loader(&w, &cache).agent(a.id).await.unwrap().unwrap();
    assert_eq!(
        (o.governance, o.readiness),
        (Governance::Governed, Readiness::Known),
        "no budget without a stop"
    );
}
