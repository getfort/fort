//! A probe run's sandbox (design/06 §3.10, R74/R102): left alone while its run is live, and
//! quarantined once the run ends, with no relist (a live probe's discovery is looked at again).
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::gate::AgentIds;
use fort_core::runtime::{ApplyId, WorkspaceRef};
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, ProjectId};
use fort_store::StoreError;
use fort_store::repos::ProbeRepo;
use fort_store::types::{ProbeIds, ProbeRows, StoredBundle, TimestampMs};
use fort_testkit::RuntimeMethod;
use support::adopt_world::sandbox;
use support::exec::{ExecWorld, within};

/// Probe runs a test can end.
struct Runs(Mutex<Vec<ProbeIds>>);

#[async_trait]
impl ProbeRepo for Runs {
    async fn put_bundle(&self, _: &StoredBundle) -> Result<(), StoreError> {
        Ok(())
    }
    async fn create_rows(&self, _: &ProbeRows, _: TimestampMs) -> Result<ProbeIds, StoreError> {
        Err(StoreError::NotFound)
    }
    async fn remove_rows(&self, _: &ProbeIds, _: TimestampMs) -> Result<(), StoreError> {
        Ok(())
    }
    async fn leftovers(&self) -> Result<Vec<ProbeIds>, StoreError> {
        Ok(self.0.lock().unwrap().clone())
    }
}

// contract: RTM-014 (a probe sandbox is left alone while its run is live and quarantined once
// the run's rows are gone, although its listing never changed)
#[tokio::test(start_paused = true)]
async fn rtm_014_a_probe_sandbox_is_quarantined_once_its_run_ends() {
    let mut x = ExecWorld::new();
    let run = ApplyId::from_ulid(ulid::Ulid::from_parts(9, 1));
    let runs = Arc::new(Runs(Mutex::new(vec![ProbeIds {
        probe_id: run,
        project: ProjectId::from_ulid(ulid::Ulid::from_parts(9, 2)),
        tool_server: ToolServerId::from_ulid(ulid::Ulid::from_parts(9, 3)),
        agents: AgentIds::default(),
    }])));
    x.w.deps.probes = runs.clone();
    let mut probe = sandbox(AgentId::from_ulid(ulid::Ulid::from_parts(9, 4)), &[]);
    probe.sandbox.workspace = WorkspaceRef::new("fort-probe").unwrap();
    probe
        .labels
        .insert("fort.io/probe".to_owned(), run.to_string());
    let key = format!("fort-probe/{}", probe.sandbox.name.as_str());
    x.runtime.inner.oob_add(probe);
    let _h = x.spawn();
    let stopped = || x.runtime.entered(RuntimeMethod::Stop).contains(&key);
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!stopped(), "its run is live");
    runs.0.lock().unwrap().clear();
    within(
        Duration::from_secs(30),
        "quarantined once the run ended",
        async || stopped(),
    )
    .await;
}
