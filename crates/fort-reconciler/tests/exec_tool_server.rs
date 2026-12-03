//! The tool-server step (design/06 §3.8): a tool host that answers `NotWanted` (SPA-462,
//! design/10 §3) ends the step as done, since the apply that changed or removed the row queued
//! its own; any other error is retried with backoff. No registered contract ID covers this
//! (ARC-018).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::ConfigDuration;
use fort_core::ProjectId;
use fort_core::policy_ir::{HealthCheck, McpOptions, ProjectName, ServerName, ToolResources};
use fort_core::runtime::ProjectState;
use fort_core::toolhost::{SpecHash, ToolServerId, ToolServerName, ToolServerStatus};
use fort_reconciler::{QueueKey, Reconciler};
use fort_store::repos::{ProjectRepo, ToolServerRepo};
use fort_store::types::{Desired, DesiredToolServer, SpecRefresh};
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostError, ToolServerSpec};
use tokio::sync::broadcast;

mod support;

use support::at;
use support::harness::World;

/// Counts `ensure` calls and answers each with `NotWanted`, or else `DockerUnavailable`.
struct Answering {
    calls: AtomicU32,
    not_wanted: bool,
}

#[async_trait]
impl ToolHost for Answering {
    async fn ensure(&self, _: &ToolServerSpec) -> Result<ToolServerStatus, ToolHostError> {
        self.calls.fetch_add(1, SeqCst);
        Err(if self.not_wanted {
            ToolHostError::NotWanted
        } else {
            ToolHostError::DockerUnavailable
        })
    }
    async fn remove(&self, _: &ToolServerId) -> Result<(), ToolHostError> {
        Ok(())
    }
    async fn status(&self, _: &ToolServerId) -> Option<ToolServerStatus> {
        None
    }
    async fn adopt(&self, _: &[ToolServerSpec]) -> Result<Vec<ToolServerStatus>, ToolHostError> {
        Ok(Vec::new())
    }
    fn endpoint(&self, _: &ProjectId, _: &ToolServerName) -> EndpointLookup {
        EndpointLookup::Unknown
    }
    fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus> {
        broadcast::channel(1).1
    }
}

fn spec(id: ToolServerId, project: ProjectId) -> ToolServerSpec {
    ToolServerSpec {
        id,
        project,
        name: ToolServerName::new("ops").unwrap(),
        image: format!("ghcr.io/acme/ops:1@sha256:{}", "a".repeat(64))
            .parse()
            .unwrap(),
        registry_auth: None,
        port: 8080,
        path: "/mcp".into(),
        command: Vec::new(),
        args: Vec::new(),
        run_as: None,
        allow_root: false,
        env: BTreeMap::new(),
        credentials: Vec::new(),
        backends: Vec::new(),
        resources: ToolResources {
            cpus_milli: 100,
            memory_mb: 64,
            pids: 32,
        },
        health: HealthCheck::Tcp,
        mcp: McpOptions {
            versions: BTreeSet::new(),
            max_body_bytes: 1024,
        },
        response_headers_timeout: Duration::from_secs(5),
        probe: None,
    }
}

/// Applies `proj/ops` with a real stored spec in a ready project, runs the reconciler for a
/// minute (resync far off), and returns how often it called `ensure`.
async fn ensures(not_wanted: bool) -> u32 {
    let mut w = World::new();
    let nil = ulid::Ulid::nil();
    let placeholder = spec(ToolServerId::from_ulid(nil), ProjectId::from_ulid(nil));
    let server = DesiredToolServer {
        project: ProjectName::new("proj").unwrap(),
        name: ServerName::new("ops").unwrap(),
        image: placeholder.image.clone(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        spec_hash: SpecHash::from_bytes([7; 32]),
        desired: Desired::Present,
    };
    w.commit(1, Desired::Present, Vec::new(), vec![server])
        .await;
    let row = w.store.desired_all().await.unwrap().remove(0);
    let refresh = SpecRefresh {
        id: row.id,
        spec_json: serde_json::to_string(&spec(row.id, row.project_id)).unwrap(),
        spec_version: 1,
        spec_hash: row.spec_hash,
    };
    w.store.refresh_spec_hashes(&[refresh]).await.unwrap();
    let ready = ProjectState::Ready;
    w.store
        .set_state(row.project_id, ready, "", at(0))
        .await
        .unwrap();
    w.deps.config.resync_interval = ConfigDuration::from_mins(10);
    let host = Arc::new(Answering {
        calls: AtomicU32::new(0),
        not_wanted,
    });
    w.deps.toolhost = host.clone();
    let handle = Reconciler::spawn(w.deps);
    handle.enqueue(QueueKey::ToolServer(row.id));
    tokio::time::sleep(Duration::from_mins(1)).await;
    host.calls.load(SeqCst)
}

#[tokio::test(start_paused = true)]
async fn tool_server_not_wanted_is_done() {
    assert_eq!(ensures(true).await, 1, "done: no retry");
    assert!(ensures(false).await > 1, "any other error is retried");
}
