//! Wires the toolhost component: the forbidden set (M12b1, design/10 §3.10, R88) and the tool
//! host (M12b3c, design/10 §3.6 step 1).

use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use fort_config::DaemonConfig;
use fort_core::ledger::DurableSink;
use fort_core::policy_ir::PolicyIr;
use fort_core::toolhost::{ToolServerId, ToolServerName, ToolServerStatus};
use fort_core::{Clock, ProjectId};
use fort_store::repos::{BundleRepo, ProjectRepo, ToolSecretRepo, ToolServerRepo};
use fort_toolhost::container::Docker;
use fort_toolhost::container::bollard::BollardDocker;
use fort_toolhost::forbidden::{ForbiddenCache, SystemInterfaces};
use fort_toolhost::{
    DockerToolHost, EndpointLookup, FileKek, HealthProbe, NetProbe, SealedSecrets, SecretRecords,
    ToolHost, ToolHostDeps, ToolHostError, ToolSecrets, ToolServerSpec,
};
use tokio::sync::broadcast;

/// The stores and sinks the tool host runs against; `startup.rs` (M08i) opens them.
pub(crate) struct ToolHostInputs {
    pub(crate) config: Arc<DaemonConfig>,
    pub(crate) tool_servers: Arc<dyn ToolServerRepo>,
    pub(crate) projects: Arc<dyn ProjectRepo>,
    pub(crate) bundles: Arc<dyn BundleRepo>,
    pub(crate) secret_repo: Arc<dyn ToolSecretRepo>,
    pub(crate) secret_records: Arc<dyn SecretRecords>,
    pub(crate) ledger: Arc<dyn DurableSink>,
    pub(crate) clock: Arc<dyn Clock>,
    /// `None` in the binary (`BollardDocker::connect`); `Some` in the in-process tests, which
    /// pass `fort_testkit::docker::FakeDocker`.
    pub(crate) docker: Option<Arc<dyn Docker>>,
    /// `None` in the binary: the real network probe (`NetProbe`). The in-process tests pass a
    /// probe that replaces it; it is never skipped.
    pub(crate) health: Option<Arc<dyn HealthProbe>>,
}

/// The host, and with a usable KEK and Docker, the concrete host and its secret store.
pub(crate) struct ToolHostParts {
    /// What the reconciler (through `AdoptGate`) and the relay use.
    pub(crate) host: Arc<dyn ToolHost>,
    /// `ToolApi`'s operations; `None` with the refusing host.
    pub(crate) docker: Option<Arc<DockerToolHost>>,
    /// The one secret store, shared with `ToolSecretApi`; `None` with the refusing host.
    pub(crate) secrets: Option<Arc<dyn ToolSecrets>>,
}

/// The `ToolHost` that `ReconcilerDeps` holds. A KEK that is missing, unreadable, or not a
/// `0600` regular file owned by fortd, or a Docker that cannot be reached, gives a host that
/// refuses every `ensure` (tool servers not started; the relay answers 503) instead of failing
/// start-up (design/10 §3.6 step 1). It recovers only on a fortd restart.
pub(crate) async fn build(i: ToolHostInputs) -> ToolHostParts {
    match prerequisites(&i.config, i.docker.clone()).await {
        Ok((kek, docker)) => {
            let secrets: Arc<dyn ToolSecrets> = Arc::new(SealedSecrets::new(
                i.secret_repo.clone(),
                kek.clone(),
                i.secret_records.clone(),
            ));
            let host = Arc::new(DockerToolHost::new(deps(i, kek, docker, secrets.clone())));
            ToolHostParts {
                host: host.clone(),
                docker: Some(host),
                secrets: Some(secrets),
            }
        }
        Err(refusing) => ToolHostParts {
            host: Arc::new(refusing),
            docker: None,
            secrets: None,
        },
    }
}

/// The KEK and Docker, or the refusing host that stands in for a missing one.
async fn prerequisites(
    config: &DaemonConfig,
    injected: Option<Arc<dyn Docker>>,
) -> Result<(Arc<FileKek>, Arc<dyn Docker>), Refusing> {
    let kek = load_kek(&config.secrets.kek_path).map_err(|why| {
        tracing::error!("tool host unavailable: tool-secrets KEK {why}");
        Refusing::new(|| ToolHostError::SecretStore)
    })?;
    let docker: Arc<dyn Docker> = match injected {
        Some(d) => d,
        None => Arc::new(
            BollardDocker::connect(&config.toolhost)
                .await
                .map_err(|_| {
                    tracing::error!("tool host unavailable: Docker not reachable");
                    Refusing::new(|| ToolHostError::DockerUnavailable)
                })?,
        ),
    };
    Ok((Arc::new(kek), docker))
}

/// The health probe a host uses: the injected one, else the real network probe.
pub(crate) fn probe(health: Option<Arc<dyn HealthProbe>>) -> Arc<dyn HealthProbe> {
    health.unwrap_or_else(|| Arc::new(NetProbe))
}

pub(crate) fn deps(
    i: ToolHostInputs,
    kek: Arc<FileKek>,
    docker: Arc<dyn Docker>,
    secrets: Arc<dyn ToolSecrets>,
) -> ToolHostDeps {
    ToolHostDeps {
        docker,
        secrets,
        kek,
        tool_servers: i.tool_servers,
        projects: i.projects,
        bundles: i.bundles,
        ledger: i.ledger,
        clock: i.clock,
        health: probe(i.health),
        config: i.config.toolhost.clone(),
    }
}

/// The KEK, only from a regular file (not a symlink) of mode exactly `0600` owned by this
/// process's effective uid (design/10 §5); the error says why, never the path or the key.
fn load_kek(path: &Path) -> Result<FileKek, &'static str> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| "not readable")?;
    let uid = effective_uid().ok_or("not checked: own uid unknown")?;
    // `symlink_metadata` does not follow links: a symlink, socket or FIFO is not `is_file`.
    let regular = meta.file_type().is_file();
    if !regular || meta.permissions().mode() & 0o7777 != 0o600 || meta.uid() != uid {
        return Err("has the wrong type, mode or owner (want a 0600 file owned by fort)");
    }
    FileKek::load(path).map_err(|_| "not loaded")
}

/// This process's effective uid: the owner of a pipe it creates. `std` exposes no `geteuid`,
/// and `nix` is reserved to other crates (ARC-017). `keys.rs` shares it.
pub(crate) fn effective_uid() -> Option<u32> {
    let (read, _write) = std::io::pipe().ok()?;
    let meta = File::from(OwnedFd::from(read)).metadata().ok()?;
    Some(meta.uid())
}

/// A tool host that runs nothing: every write fails with `error`, nothing is ever served.
struct Refusing {
    error: fn() -> ToolHostError,
    events: broadcast::Sender<ToolServerStatus>,
}

impl Refusing {
    fn new(error: fn() -> ToolHostError) -> Self {
        Self {
            error,
            events: broadcast::channel(1).0,
        }
    }
}

#[async_trait]
impl ToolHost for Refusing {
    async fn ensure(&self, _: &ToolServerSpec) -> Result<ToolServerStatus, ToolHostError> {
        Err((self.error)())
    }

    async fn remove(&self, _: &ToolServerId) -> Result<(), ToolHostError> {
        Err((self.error)())
    }

    async fn status(&self, _: &ToolServerId) -> Option<ToolServerStatus> {
        None
    }

    async fn adopt(&self, _: &[ToolServerSpec]) -> Result<Vec<ToolServerStatus>, ToolHostError> {
        Err((self.error)())
    }

    fn endpoint(&self, _: &ProjectId, _: &ToolServerName) -> EndpointLookup {
        EndpointLookup::Unknown
    }

    fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus> {
        self.events.subscribe()
    }
}

/// The forbidden-set cache over the real host interfaces, rebuilt from the active bundle's IR.
/// `startup.rs` (M08i) calls it before `Reconciler::spawn` and hands the cache to the API and
/// the adapter (design/10 §3.10 call point 1).
#[allow(dead_code)] // called by startup.rs (M08i)
pub(crate) fn forbidden_cache(
    config: &Arc<DaemonConfig>,
    active: Option<&PolicyIr>,
) -> Arc<ForbiddenCache> {
    let cache = ForbiddenCache::new(config.clone(), Arc::new(SystemInterfaces::new()));
    cache.rebuild(active);
    Arc::new(cache)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::SocketAddr;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::time::Duration;

    use fort_core::policy_ir::{HealthCheck, McpOptions};

    use fort_core::ActorRef;
    use fort_core::ledger::ToolsRecord;
    use fort_core::toolhost::SecretName;
    use fort_core::{ProjectId, TimestampMs};
    use fort_testkit::{FakeLedger, FakeStore, TestClock};
    use fort_toolhost::forbidden::build_forbidden;
    use fort_toolhost::{BackendHost, Resources, SecretError};

    use super::*;

    /// Secret writes never go through the tool host's store.
    struct NoRecords;

    impl SecretRecords for NoRecords {
        fn set(
            &self,
            _: &ProjectId,
            _: &SecretName,
            _: u32,
            _: &ActorRef,
        ) -> Result<ToolsRecord, SecretError> {
            Err(SecretError::NotFound)
        }

        fn deleted(
            &self,
            _: &ProjectId,
            _: &SecretName,
            _: &ActorRef,
        ) -> Result<ToolsRecord, SecretError> {
            Err(SecretError::NotFound)
        }
    }

    /// A scratch directory of this test process, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("fortd-toolhost-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// A valid 32-byte KEK at `mode`.
        fn kek(&self, mode: u32) -> PathBuf {
            let path = self.0.join("toolsecrets.kek");
            std::fs::write(&path, [7u8; 32]).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn inputs(kek: PathBuf, socket: PathBuf) -> ToolHostInputs {
        let mut config = DaemonConfig::default();
        config.secrets.kek_path = kek;
        config.toolhost.docker_socket = socket;
        let store = Arc::new(FakeStore::new());
        ToolHostInputs {
            config: Arc::new(config),
            tool_servers: store.clone(),
            projects: store.clone(),
            bundles: store.clone(),
            secret_repo: store,
            secret_records: Arc::new(NoRecords),
            ledger: Arc::new(FakeLedger::new()),
            clock: Arc::new(TestClock::new(TimestampMs::from_millis(0))),
            docker: None,
            health: None,
        }
    }

    fn spec() -> ToolServerSpec {
        ToolServerSpec {
            id: ToolServerId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            project: ProjectId::from_ulid(ulid::Ulid::from_parts(1, 2)),
            name: ToolServerName::new("ops").unwrap(),
            image: format!("ghcr.io/acme/ops@sha256:{}", "a".repeat(64))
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
            resources: Resources {
                cpus_milli: 500,
                memory_mb: 256,
                pids: 128,
            },
            health: HealthCheck::Tcp,
            mcp: McpOptions {
                versions: BTreeSet::new(),
                max_body_bytes: 1 << 20,
            },
            response_headers_timeout: Duration::from_secs(30),
            probe: None,
        }
    }

    /// Every write of `host` fails with `want`, and nothing is ever served.
    async fn refuses(host: &dyn ToolHost, want: fn(&ToolHostError) -> bool) {
        let id = ToolServerId::from_ulid(ulid::Ulid::from_parts(1, 1));
        assert!(host.ensure(&spec()).await.is_err_and(|e| want(&e)));
        assert!(host.remove(&id).await.is_err_and(|e| want(&e)));
        assert!(host.adopt(&[]).await.is_err_and(|e| want(&e)));
        assert_eq!(host.status(&id).await, None);
        let name = ToolServerName::new("ops").unwrap();
        let project = ProjectId::from_ulid(ulid::Ulid::from_parts(1, 2));
        assert_eq!(host.endpoint(&project, &name), EndpointLookup::Unknown);
    }

    #[tokio::test]
    async fn build_without_kek_refuses_every_ensure() {
        let dir = Scratch::new("nokek");
        let host = build(inputs(dir.0.join("missing.kek"), dir.0.join("docker.sock"))).await;
        refuses(&*host.host, |e| matches!(e, ToolHostError::SecretStore)).await;
    }

    #[tokio::test]
    async fn build_with_open_kek_mode_refuses() {
        for mode in [0o644, 0o640, 0o400, 0o700] {
            let dir = Scratch::new(&format!("mode{mode:o}"));
            let host = build(inputs(dir.kek(mode), dir.0.join("docker.sock"))).await;
            refuses(&*host.host, |e| matches!(e, ToolHostError::SecretStore)).await;
        }
    }

    #[tokio::test]
    async fn build_with_kek_symlink_refuses() {
        let dir = Scratch::new("symlink");
        let real = dir.kek(0o600);
        let link = dir.0.join("link.kek");
        symlink(&real, &link).unwrap();
        let host = build(inputs(link, dir.0.join("docker.sock"))).await;
        refuses(&*host.host, |e| matches!(e, ToolHostError::SecretStore)).await;
    }

    #[tokio::test]
    async fn build_with_unreachable_docker_refuses() {
        // A good KEK, and no Docker behind the socket path.
        let dir = Scratch::new("nodocker");
        let host = build(inputs(dir.kek(0o600), dir.0.join("docker.sock"))).await;
        refuses(&*host.host, |e| {
            matches!(e, ToolHostError::DockerUnavailable)
        })
        .await;
    }

    #[test]
    fn forbidden_cache_is_built_from_system_interfaces() {
        let mut config = DaemonConfig::default();
        config.openshell.docker0_ip = "172.17.0.1".into();
        let config = Arc::new(config);
        let cache = forbidden_cache(&config, None);
        let want = build_forbidden(&config, None, &SystemInterfaces::new());
        assert_eq!(cache.current(), want);
        // Built from the config, not a forbid-everything stand-in.
        let all = "0.0.0.0/0".parse().unwrap();
        let everything = BackendHost::Cidr {
            net: all,
            ports: None,
        };
        assert!(!cache.current().set.implicit.contains(&everything));
    }
    /// The host's dependencies as `build` makes them, with `health` as given.
    fn probe_deps(dir: &Scratch, health: Option<Arc<dyn HealthProbe>>) -> ToolHostDeps {
        let mut i = inputs(dir.kek(0o600), dir.0.join("docker.sock"));
        i.health = health;
        let kek = Arc::new(load_kek(&i.config.secrets.kek_path).unwrap());
        let secrets: Arc<dyn ToolSecrets> = Arc::new(SealedSecrets::new(
            i.secret_repo.clone(),
            kek.clone(),
            i.secret_records.clone(),
        ));
        deps(
            i,
            kek,
            Arc::new(fort_testkit::docker::FakeDocker::new()),
            secrets,
        )
    }

    /// A loopback address with a listener behind it, and one with nothing.
    async fn open_and_closed() -> (tokio::net::TcpListener, SocketAddr, SocketAddr) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = closed.local_addr().unwrap();
        (listener, open, closed)
    }

    #[tokio::test]
    async fn production_tool_host_probe_is_the_network_probe() {
        // `health: None` through the production `deps`: the real probe. A refusing stub fails
        // the listening case, an always-healthy stub fails the closed one.
        let dir = Scratch::new("probe-none");
        let d = probe_deps(&dir, None);
        let (_listener, open, closed) = open_and_closed().await;
        let t = Duration::from_secs(2);
        assert!(d.health.check(open, &HealthCheck::Tcp, "tok", t).await);
        assert!(!d.health.check(closed, &HealthCheck::Tcp, "tok", t).await);
    }

    #[tokio::test]
    async fn injected_health_probe_replaces_it_and_unhealthy_stays_unhealthy() {
        struct Unhealthy;

        #[async_trait]
        impl HealthProbe for Unhealthy {
            async fn check(&self, _: SocketAddr, _: &HealthCheck, _: &str, _: Duration) -> bool {
                false
            }
        }

        // At an address where the real probe says healthy, the injected probe's answer wins.
        let dir = Scratch::new("probe-injected");
        let d = probe_deps(&dir, Some(Arc::new(Unhealthy)));
        let (_listener, open, _) = open_and_closed().await;
        let t = Duration::from_secs(2);
        assert!(!d.health.check(open, &HealthCheck::Tcp, "tok", t).await);
    }
}
