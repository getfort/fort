//! The tool host against a real Docker daemon (design/10 §7 "Integration"): Linux only, with
//! `fort-tools` reachable from the host. `cargo nextest run -p fort-toolhost --features docker-it`.
//!
//! One test runs every scenario in turn: `adopt` lists every fortd-managed container and removes
//! the ones it does not want, so parallel scenarios would remove each other's. Each scenario's
//! containers are removed afterwards, pass or fail. The daemon must run no other fortd.

#![cfg(feature = "docker-it")]
// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod support;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bollard::query_parameters::{ListContainersOptions, RemoveContainerOptions};
use fort_core::TimestampMs;
use fort_core::policy_ir::HealthCheck;
use fort_testkit::{FakeLedger, FakeStore, TestClock};
use fort_toolhost::container::bollard::{API_VERSION, BollardDocker};
use fort_toolhost::{
    DockerToolHost, EndpointLookup, NetProbe, ToolHost, ToolHostDeps, ToolServerSpec,
    ToolServerState as S, ToolServerStatus, ToolhostConfig,
};
use support::host::{XorKek, seed};
use support::{MapSecrets, spec};
use tokio::sync::broadcast;

/// busybox 1.37.0, by its multi-arch index digest; `httpd` runs as nobody.
const BUSYBOX: &str = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

/// One tool server on the real daemon, its rows in a fake store.
struct Real {
    store: Arc<FakeStore>,
    secrets: Arc<MapSecrets>,
    spec: ToolServerSpec,
    host: DockerToolHost,
}

impl Real {
    async fn new() -> Self {
        let store = Arc::new(FakeStore::new());
        let mut s = spec();
        s.image = BUSYBOX.parse().unwrap();
        (s.command, s.args) = (
            vec!["httpd".into()],
            vec![
                "-f".into(),
                "-p".into(),
                "8080".into(),
                "-h".into(),
                "/".into(),
            ],
        );
        (s.run_as, s.port, s.health) = (Some((65534, 65534)), 8080, HealthCheck::Tcp);
        let row = seed(&store, &s).await;
        (s.id, s.project) = (row.id, row.project_id);
        let secrets = Arc::new(MapSecrets::sample());
        let host = Self::host(&store, &secrets).await;
        Self {
            store,
            secrets,
            spec: s,
            host,
        }
    }

    async fn host(store: &Arc<FakeStore>, secrets: &Arc<MapSecrets>) -> DockerToolHost {
        let config = ToolhostConfig::default();
        let docker = BollardDocker::connect(&config)
            .await
            .expect("Docker reachable");
        DockerToolHost::new(ToolHostDeps {
            docker: Arc::new(docker),
            secrets: secrets.clone(),
            kek: Arc::new(XorKek),
            tool_servers: store.clone(),
            projects: store.clone(),
            bundles: store.clone(),
            ledger: Arc::new(FakeLedger::new()),
            clock: Arc::new(TestClock::new(TimestampMs::from_millis(0))),
            health: Arc::new(NetProbe),
            config,
        })
    }

    /// fortd restarted: a new host over the same rows and daemon; containers keep running.
    async fn restart(&mut self) {
        self.host = Self::host(&self.store, &self.secrets).await;
    }
}

/// A raw client at the same pinned API version as `BollardDocker` (Docker 28 refuses bollard's
/// own default).
fn client() -> bollard::Docker {
    let socket = ToolhostConfig::default().docker_socket;
    let path = socket.to_str().unwrap();
    bollard::Docker::connect_with_unix(path, 30, API_VERSION).unwrap()
}

/// The next status satisfying `f`, within two minutes of real time.
async fn until(
    rx: &mut broadcast::Receiver<ToolServerStatus>,
    f: impl Fn(&ToolServerStatus) -> bool,
) -> ToolServerStatus {
    let wait = async {
        loop {
            let s = rx.recv().await.unwrap();
            if f(&s) {
                return s;
            }
        }
    };
    tokio::time::timeout(Duration::from_mins(2), wait)
        .await
        .expect("status within 2 min")
}

async fn healthy(r: &Real) -> ToolServerStatus {
    let mut rx = r.host.subscribe();
    r.host.ensure(&r.spec).await.unwrap();
    until(&mut rx, |s| s.state == S::Healthy).await
}

/// This tool server's containers on the daemon, by id.
async fn ids(r: &Real) -> Vec<String> {
    let filters = HashMap::from([(
        "label".to_owned(),
        vec![format!("fort.io/tool-server={}", r.spec.id)],
    )]);
    let opts = ListContainersOptions {
        all: true,
        filters: Some(filters),
        ..ListContainersOptions::default()
    };
    let list = client().list_containers(Some(opts)).await.unwrap();
    list.into_iter().filter_map(|c| c.id).collect()
}

async fn started_at(cid: &str) -> String {
    let c = client().inspect_container(cid, None).await.unwrap();
    c.state.unwrap().started_at.unwrap()
}

async fn start_and_health(r: &mut Real) {
    let s = healthy(r).await;
    assert!(
        matches!(r.host.endpoint(&r.spec.project, &r.spec.name), EndpointLookup::Healthy(a) if Some(a) == s.endpoint)
    );
}

async fn restart_after_kill(r: &mut Real) {
    let s = healthy(r).await;
    let cid = s.container_id.unwrap();
    let mut rx = r.host.subscribe();
    client().kill_container(&cid, None).await.unwrap();
    let s = until(&mut rx, |s| s.state == S::Healthy && s.restarts >= 1).await;
    assert_eq!(
        s.container_id.as_deref(),
        Some(cid.as_str()),
        "the same rev restarted"
    );
}

async fn adopt_without_restart(r: &mut Real) {
    let cid = healthy(r).await.container_id.unwrap();
    let before = started_at(&cid).await;
    r.restart().await;
    let mut rx = r.host.subscribe();
    r.host.adopt(std::slice::from_ref(&r.spec)).await.unwrap();
    let s = until(&mut rx, |s| s.state == S::Healthy).await;
    assert_eq!(s.container_id.as_deref(), Some(cid.as_str()));
    assert_eq!(started_at(&cid).await, before, "never restarted");
}

async fn secret_rotation_replaces(r: &mut Real) {
    let old = healthy(r).await.container_id.unwrap();
    r.secrets.bump("kube-token");
    let mut rx = r.host.subscribe();
    r.host.ensure(&r.spec).await.unwrap();
    let s = until(&mut rx, |s| {
        s.state == S::Healthy && s.container_id.as_deref() != Some(old.as_str())
    })
    .await;
    let new = s.container_id.unwrap();
    let wait = async {
        while ids(r).await.contains(&old) {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(90), wait)
        .await
        .expect("the old rev drained and went");
    assert_eq!(ids(r).await, [new]);
}

// contract: TLH-002
// contract: TLH-011
async fn inspect_hardening(r: &mut Real) {
    let cid = healthy(r).await.container_id.unwrap();
    let c = client().inspect_container(&cid, None).await.unwrap();
    let hc = c.host_config.unwrap();
    assert!(
        hc.port_bindings.unwrap_or_default().is_empty(),
        "no port bindings"
    );
    let nets = c.network_settings.unwrap().networks.unwrap();
    assert_eq!(nets.keys().collect::<Vec<_>>(), ["fort-tools"]);
    assert_eq!(hc.privileged, Some(false));
    assert_eq!(hc.readonly_rootfs, Some(true));
    assert_eq!(hc.cap_drop, Some(vec!["ALL".to_owned()]));
    assert!(
        hc.security_opt
            .unwrap()
            .iter()
            .any(|o| o.starts_with("no-new-privileges"))
    );
    assert!(hc.binds.unwrap_or_default().is_empty() && hc.mounts.unwrap_or_default().is_empty());
    assert_eq!(c.config.unwrap().user.as_deref(), Some("65534:65534"));
    assert!(hc.nano_cpus.unwrap_or(0) > 0 && hc.memory.unwrap_or(0) > 0);
    assert!(hc.pids_limit.unwrap_or(0) > 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn docker_it_scenarios() {
    type Scenario =
        for<'a> fn(
            &'a mut Real,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;
    let scenarios: [(&str, Scenario); 5] = [
        ("start and health", |r| Box::pin(start_and_health(r))),
        ("restart after kill", |r| Box::pin(restart_after_kill(r))),
        ("adopt without restart", |r| {
            Box::pin(adopt_without_restart(r))
        }),
        ("secret rotation replaces", |r| {
            Box::pin(secret_rotation_replaces(r))
        }),
        ("inspect hardening", |r| Box::pin(inspect_hardening(r))),
    ];
    let mut failed = Vec::new();
    for (name, run) in scenarios {
        let mut r = Real::new().await;
        // A panic inside the scenario is caught so the cleanup always runs.
        let outcome = tokio::spawn(async move { run(&mut r).await }).await;
        if let Err(e) = outcome {
            failed.push(format!("{name}: {e}"));
        }
        cleanup().await;
    }
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Removes every `arc-tool-acme-ops-*` container (the sample spec's names), whatever a scenario
/// left, pass or fail.
async fn cleanup() {
    let filters = HashMap::from([("name".to_owned(), vec!["arc-tool-acme-ops-".to_owned()])]);
    let opts = ListContainersOptions {
        all: true,
        filters: Some(filters),
        ..ListContainersOptions::default()
    };
    let rm = RemoveContainerOptions {
        force: true,
        ..RemoveContainerOptions::default()
    };
    for c in client().list_containers(Some(opts)).await.unwrap() {
        if let Some(id) = c.id {
            let _ = client().remove_container(&id, Some(rm.clone())).await;
        }
    }
}
