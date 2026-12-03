// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use async_trait::async_trait;
use fort_core::ProjectId;
use fort_core::toolhost::{ToolServerId, ToolServerName, ToolServerStatus};
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostError, ToolServerSpec};
use tokio::sync::broadcast;

use super::AdoptGate;

fn id() -> ToolServerId {
    ToolServerId::from_ulid(ulid::Ulid::from_parts(1, 7))
}

#[tokio::test]
async fn adopt_gate_refuses_until_open() {
    // `ensure` and `remove` answer `DockerUnavailable` before `open()` and reach the inner host
    // after it; `endpoint` passes through throughout (§1a).
    let inner = Arc::new(Adopting::default());
    let gate = AdoptGate::new(inner.clone());
    let (project, name) = (
        ProjectId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        ToolServerName::new("ops").unwrap(),
    );
    assert!(matches!(
        gate.remove(&id()).await,
        Err(ToolHostError::DockerUnavailable)
    ));
    assert!(matches!(
        gate.endpoint(&project, &name),
        EndpointLookup::Unknown
    ));
    assert_eq!(
        inner.removes.load(Ordering::SeqCst),
        0,
        "held before adoption"
    );
    gate.open();
    assert!(gate.remove(&id()).await.is_ok());
    assert_eq!(
        inner.removes.load(Ordering::SeqCst),
        1,
        "reaches the host after adoption"
    );
    assert_eq!(inner.ensures.load(Ordering::SeqCst), 0);
}

/// A spec named `name`, as the reconciler stores it.
fn spec(name: &str) -> ToolServerSpec {
    use fort_core::policy_ir::{HealthCheck, McpOptions};
    ToolServerSpec {
        id: ToolServerId::from_ulid(ulid::Ulid::generate()),
        project: ProjectId::from_ulid(ulid::Ulid::from_parts(1, 2)),
        name: ToolServerName::new(name).unwrap(),
        image: format!("ghcr.io/acme/{name}:1@sha256:{}", "a".repeat(64))
            .parse()
            .unwrap(),
        registry_auth: None,
        port: 8080,
        path: "/mcp".into(),
        command: Vec::new(),
        args: Vec::new(),
        run_as: None,
        allow_root: false,
        env: std::collections::BTreeMap::new(),
        credentials: Vec::new(),
        backends: Vec::new(),
        resources: fort_toolhost::Resources {
            cpus_milli: 500,
            memory_mb: 256,
            pids: 128,
        },
        health: HealthCheck::Tcp,
        mcp: McpOptions {
            versions: std::collections::BTreeSet::new(),
            max_body_bytes: 1 << 20,
        },
        response_headers_timeout: std::time::Duration::from_secs(30),
        probe: None,
    }
}

/// Commits apply `n`, declaring each `(spec, desired)` as a tool server of project `acme`.
async fn declare(
    store: &fort_testkit::FakeStore,
    n: u128,
    servers: &[(&ToolServerSpec, fort_store::types::Desired)],
) {
    use crate::startup::tests::seed;
    let rows = servers
        .iter()
        .map(|(s, desired)| fort_store::types::DesiredToolServer {
            project: fort_core::policy_ir::ProjectName::new("acme").unwrap(),
            name: fort_core::policy_ir::ServerName::new(s.name.as_str()).unwrap(),
            image: s.image.to_string().parse().unwrap(),
            spec_json: serde_json::to_string(s).unwrap(),
            spec_version: 1,
            spec_hash: fort_core::toolhost::SpecHash::from_bytes([7; 32]),
            desired: *desired,
        })
        .collect();
    let bundle = seed::bundle(u8::try_from(n).unwrap(), fort_core::policy_ir::IR_VERSION);
    seed::activate_with(store, n, bundle, rows).await;
}

/// Counts the calls that reach it and records what adoption is given; fails the first
/// `failures` adoptions. `endpoint` always answers `Unknown`.
#[derive(Default)]
struct Adopting {
    failures: AtomicU32,
    adopted: std::sync::Mutex<Vec<Vec<String>>>,
    ensures: AtomicU32,
    removes: AtomicU32,
}

#[async_trait]
impl ToolHost for Adopting {
    async fn ensure(&self, _spec: &ToolServerSpec) -> Result<ToolServerStatus, ToolHostError> {
        self.ensures.fetch_add(1, Ordering::SeqCst);
        Err(ToolHostError::Store)
    }
    async fn remove(&self, _id: &ToolServerId) -> Result<(), ToolHostError> {
        self.removes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn status(&self, _id: &ToolServerId) -> Option<ToolServerStatus> {
        None
    }
    async fn adopt(&self, d: &[ToolServerSpec]) -> Result<Vec<ToolServerStatus>, ToolHostError> {
        let names = d.iter().map(|s| s.name.as_str().to_owned()).collect();
        self.adopted.lock().unwrap().push(names);
        let left = self.failures.load(Ordering::SeqCst);
        if left > 0 {
            self.failures.store(left - 1, Ordering::SeqCst);
            return Err(ToolHostError::DockerUnavailable);
        }
        Ok(Vec::new())
    }
    fn endpoint(&self, _p: &ProjectId, _n: &ToolServerName) -> EndpointLookup {
        EndpointLookup::Unknown
    }
    fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus> {
        broadcast::channel(1).1
    }
}

/// Runs the adopt task until it has made `calls` attempts (tokio time is paused).
async fn attempts(host: &Adopting, calls: usize) {
    for _ in 0..10_000 {
        if host.adopted.lock().unwrap().len() >= calls {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("adoption made fewer than {calls} attempts");
}

#[tokio::test(start_paused = true)]
async fn tool_deploys_held_until_adoption() {
    // While adoption fails (Docker unreachable at start), a tool `ensure` through the gate never
    // reaches the host, so nothing is created beside a container not yet adopted; once
    // adoption succeeds the gate opens.
    let store = Arc::new(fort_testkit::FakeStore::new());
    declare(
        &store,
        1,
        &[(&spec("ops"), fort_store::types::Desired::Present)],
    )
    .await;
    let host = Arc::new(Adopting {
        failures: AtomicU32::new(3),
        ..Adopting::default()
    });
    let gate = AdoptGate::new(host.clone());
    let (cancel, tasks) = (
        tokio_util::sync::CancellationToken::new(),
        tokio_util::task::TaskTracker::new(),
    );
    let deferred = Arc::new(super::super::reconciler::Deferred::default());
    let done = super::adopt(
        host.clone(),
        store,
        gate.clone(),
        deferred,
        cancel.clone(),
        &tasks,
    );
    attempts(&host, 2).await;
    assert!(matches!(
        gate.ensure(&spec("ops")).await,
        Err(ToolHostError::DockerUnavailable)
    ));
    assert_eq!(
        host.ensures.load(Ordering::SeqCst),
        0,
        "a deploy ran before adoption"
    );
    done.await.unwrap();
    assert_eq!(
        host.adopted.lock().unwrap().len(),
        4,
        "three failures, then success"
    );
    let _ = gate.ensure(&spec("ops")).await;
    assert_eq!(
        host.ensures.load(Ordering::SeqCst),
        1,
        "held after adoption succeeded"
    );
    cancel.cancel();
}

#[tokio::test(start_paused = true)]
async fn restart_never_recreates_a_removed_tool_server() {
    use fort_store::types::Desired::{Absent, Present};
    // A removal interrupted by a restart leaves the row `Absent`: adoption is never given it,
    // so it is never re-linked or recreated; its container, if any, is an orphan to adoption.
    let store = Arc::new(fort_testkit::FakeStore::new());
    let (ops, gone) = (spec("ops"), spec("gone"));
    declare(&store, 1, &[(&ops, Present), (&gone, Present)]).await;
    declare(&store, 2, &[(&ops, Present), (&gone, Absent)]).await;
    let host = Arc::new(Adopting::default());
    let gate = AdoptGate::new(host.clone());
    let (cancel, tasks) = (
        tokio_util::sync::CancellationToken::new(),
        tokio_util::task::TaskTracker::new(),
    );
    let deferred = Arc::new(super::super::reconciler::Deferred::default());
    super::adopt(host.clone(), store, gate, deferred, cancel, &tasks)
        .await
        .unwrap();
    assert_eq!(*host.adopted.lock().unwrap(), vec![vec!["ops".to_owned()]]);
    assert_eq!(host.ensures.load(Ordering::SeqCst), 0);
}
