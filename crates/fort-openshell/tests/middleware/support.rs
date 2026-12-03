//! A running shell on `127.0.0.1:0` with a `MockSupervisor`, a gate that records what it sees,
//! and a registry that answers a set deployment state.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::gate::GateConfig;
use fort_core::gate::{
    AgentIds, DeploymentState, EgressRequest, GateDecision, GateError, GateRegistry, ProbeTap,
    ToolCallGate,
};
use fort_core::policy_ir::PolicyIr;
use fort_core::runtime::ApplyId;
use fort_core::{AgentId, AgentRef, BundleHash, Generation, ProjectId, SandboxId, TimestampMs};
use fort_openshell::middleware::{
    JwksCheck, JwksMonitor, KeyReload, MiddlewareConfig, MiddlewareDeps, MiddlewareShell,
};
use fort_testkit::clock::TestClock;
use fort_testkit::fake_jwks::{FakeJwksServer, SERVER_NAME, URL};
use fort_testkit::supervisor::{MockSupervisor, TempDir, TestPki, TokenMinter};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// 2026-10-31T00:00:00Z.
pub const NOW: TimestampMs = TimestampMs::from_millis(1_793_404_800_000);
pub const SANDBOX: &str = "079b980c-e9b0-4bdf-8a6e-b44302c378e3";
pub const AGENT: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH";
pub const BUNDLE: &str = "aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0";

/// A gate answering `decision` after `delay`, keeping the last request. With `hold`, its first
/// call signals `entered` and waits for `release` (deterministic in-flight tests, no sleeping).
pub struct RecordingGate {
    pub decision: GateDecision,
    pub delay: Duration,
    pub seen: Mutex<Option<EgressRequest>>,
    pub hold: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
}

#[async_trait]
impl ToolCallGate for RecordingGate {
    async fn evaluate(&self, r: EgressRequest) -> GateDecision {
        *self.seen.lock().unwrap() = Some(r);
        let hold = self.hold.lock().unwrap().take();
        if let Some((entered, release)) = hold {
            entered.notify_one();
            release.notified().await;
        }
        tokio::time::sleep(self.delay).await;
        self.decision.clone()
    }
}

impl RecordingGate {
    pub fn seen(&self) -> Option<EgressRequest> {
        self.seen.lock().unwrap().clone()
    }
}

/// A registry whose `deployment` answers a set state.
pub struct FakeRegistry(pub DeploymentState);

#[async_trait]
impl GateRegistry for FakeRegistry {
    async fn load_bundle(
        &self,
        _: BundleHash,
        _: ApplyId,
        _: Arc<PolicyIr>,
        _: Arc<AgentIds>,
    ) -> Result<(), GateError> {
        Ok(())
    }
    async fn load_probe_bundle(
        &self,
        _: ProjectId,
        _: BundleHash,
        _: Arc<PolicyIr>,
        _: Arc<AgentIds>,
        _: Arc<dyn ProbeTap>,
    ) -> Result<(), GateError> {
        Ok(())
    }
    async fn unload_probe_bundle(&self) {}
    fn active(&self) -> Option<(BundleHash, Arc<PolicyIr>)> {
        None
    }
    async fn stage_deployment(
        &self,
        _: &AgentRef,
        _: Generation,
        _: BundleHash,
        _: Option<SandboxId>,
    ) -> Result<(), GateError> {
        Ok(())
    }
    async fn bind_sandbox(
        &self,
        _: SandboxId,
        _: AgentId,
        _: Generation,
        _: BundleHash,
    ) -> Result<(), GateError> {
        Ok(())
    }
    async fn commit_deployment(&self, _: AgentId, _: Generation, _: BundleHash) {}
    async fn end_sandbox(&self, _: SandboxId) {}
    async fn remove_agent(&self, _: AgentId) {}
    fn deployment(&self, _: AgentId, _: Generation, _: BundleHash) -> DeploymentState {
        self.0
    }
}

/// How to start the shell.
pub struct Options {
    pub decision: GateDecision,
    pub delay: Duration,
    pub state: DeploymentState,
    pub jwt_required: bool,
    pub drain_timeout_ms: u64,
    /// Hold the gate's first call (see [`RecordingGate`]).
    pub hold: bool,
    /// A gateway JWKS cross-check against this fake, with this timeout (`Harness::monitor`).
    pub jwks: Option<(FakeJwksServer, Duration)>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            decision: GateDecision::deny(fort_core::reason::codes::FAIL_INTERNAL),
            delay: Duration::ZERO,
            state: DeploymentState::Staged,
            jwt_required: true,
            drain_timeout_ms: 5000,
            hold: false,
            jwks: None,
        }
    }
}

/// A shell under test.
pub struct Harness {
    pub sup: MockSupervisor,
    pub gate: Arc<RecordingGate>,
    pub clock: Arc<TestClock>,
    pub shutdown: CancellationToken,
    pub served: JoinHandle<Result<(), fort_openshell::middleware::MiddlewareError>>,
    pub reload: KeyReload,
    /// The shell's accept-loop beat (OPS-012).
    pub accept: fort_core::Heartbeat,
    pub addr: SocketAddr,
    pub pki: TestPki,
    pub dir: TempDir,
    /// `(entered, release)` of the held first gate call.
    pub held: Option<(Arc<Notify>, Arc<Notify>)>,
    /// The JWKS cross-check of `Options::jwks`.
    pub monitor: Option<JwksMonitor>,
}

pub fn config(dir: &TempDir, pki: &TestPki, minter: &TokenMinter, o: &Options) -> GateConfig {
    let (pem, kid) = minter.write_files(dir.path()).unwrap();
    let mut gate = GateConfig::default();
    gate.tls_cert_path.clone_from(&pki.cert_path);
    gate.tls_key_path.clone_from(&pki.key_path);
    gate.jwt.public_key_path = pem;
    gate.jwt.kid_path = kid;
    gate.jwt.required = o.jwt_required;
    gate.drain_timeout = fort_config::ConfigDuration::from_millis(o.drain_timeout_ms);
    gate
}

/// The shell's dependencies: a recording gate, a test clock and a fake registry.
pub fn deps(o: &Options) -> (MiddlewareDeps, Arc<RecordingGate>, Arc<TestClock>) {
    let gate = Arc::new(RecordingGate {
        decision: o.decision.clone(),
        delay: o.delay,
        seen: Mutex::new(None),
        hold: Mutex::new(
            o.hold
                .then(|| (Arc::new(Notify::new()), Arc::new(Notify::new()))),
        ),
    });
    let clock = Arc::new(TestClock::new(NOW));
    let deps = MiddlewareDeps {
        gate: gate.clone(),
        registry: Arc::new(FakeRegistry(o.state)),
        clock: clock.clone(),
    };
    (deps, gate, clock)
}

impl Harness {
    pub async fn start(o: Options) -> Self {
        let dir = TempDir::new().unwrap();
        let pki = TestPki::new(dir.path()).unwrap();
        let minter = TokenMinter::new("dfdd53eaa35cfc91").unwrap();
        let gate_cfg = config(&dir, &pki, &minter, &o);
        let (deps, gate, clock) = deps(&o);
        let held = gate.hold.lock().unwrap().clone();
        let shell = MiddlewareShell::new(MiddlewareConfig { gate: gate_cfg }, deps).unwrap();
        let reload = shell.key_reload();
        let accept = shell.accept_beat();
        let monitor = o.jwks.as_ref().map(|(fake, timeout)| {
            let ca = fake.write_ca(dir.path()).unwrap();
            let check = JwksCheck::new(URL, &ca, SERVER_NAME, *timeout)
                .unwrap()
                .with_dialer(Arc::new(fake.clone()));
            shell.jwks_monitor(check)
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let served = tokio::spawn(shell.start(listener, shutdown.clone()).unwrap());
        let sup = MockSupervisor::connect(addr, &pki, minter).await.unwrap();
        Self {
            sup,
            gate,
            clock,
            shutdown,
            served,
            reload,
            accept,
            addr,
            pki,
            dir,
            held,
            monitor,
        }
    }
}
