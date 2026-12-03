//! The gate's JWKS cross-check in the daemon (design/02 §2.4; SPA-339, SPA-467): its address, its
//! start after the gateway first answers, its cadence, its signals on `/metrics`, and the rule that
//! it never changes a decision. A `FakeJwksServer` serving the fake gateway's own certificate is
//! dialled in memory; the paused-clock tests call `gate::run` and `jwks::spawn` directly.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_config::DaemonConfig;
use fort_core::gate::{
    AgentIds, DeploymentState, EgressRequest, GateDecision, GateError, GateRegistry, ProbeTap,
    ToolCallGate,
};
use fort_core::policy_ir::PolicyIr;
use fort_core::runtime::{ApplyId, Runtime};
use fort_core::{AgentId, AgentRef, BundleHash, Generation, ProjectId, SandboxId};
use fort_testkit::TestClock;
use fort_testkit::fake_jwks::{FakeJwksServer, Mode, jwks_body};
use fort_testkit::runtime::{FakeRuntime, RuntimeMethod};
use fort_testkit::supervisor::{MockSupervisor, entry, tool_call};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::seed::{self, Seeded};
use super::support::{Install, now, stop};
use crate::wiring::WiringError;
use crate::wiring::gate::{self, RunInputs};
use crate::wiring::jwks;

/// A gate that denies every call: `gate::run` needs one, the JWKS tests never reach it.
struct DenyAll;

#[async_trait]
impl ToolCallGate for DenyAll {
    async fn evaluate(&self, _: EgressRequest) -> GateDecision {
        GateDecision::deny(fort_core::reason::codes::FAIL_INTERNAL)
    }
}

#[async_trait]
impl GateRegistry for DenyAll {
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
        DeploymentState::Staged
    }
}

/// `gate::run`'s inputs over `DenyAll`, with the check dialling `dial` when given.
fn inputs<'a>(
    barrier: &'a watch::Receiver<bool>,
    shutdown: CancellationToken,
    tasks: &'a TaskTracker,
    dial: Option<Arc<dyn fort_openshell::middleware::Dial>>,
) -> RunInputs<'a> {
    RunInputs {
        calls: Arc::new(DenyAll),
        registry: Arc::new(DenyAll),
        clock: Arc::new(TestClock::new(now())),
        barrier,
        shutdown,
        tasks,
        jwks_dial: dial,
    }
}

fn config(install: &Install) -> DaemonConfig {
    DaemonConfig::clone(&install.config())
}

/// A malformed `openshell.ca_cert` makes `gate::run` fail with the check's key error, and bind
/// nothing: the gate's listener is still free afterwards.
async fn stopped_by_ca(what: &str, write: impl FnOnce(&std::path::Path)) {
    let install = Install::new().await;
    let mut cfg = config(&install);
    let ca = install.path("tls/jwks-bad-ca.pem");
    write(&ca);
    cfg.openshell.ca_cert = ca;
    let (_tx, barrier) = watch::channel(false);
    let tasks = TaskTracker::new();
    let run = gate::run(
        &cfg,
        inputs(&barrier, CancellationToken::new(), &tasks, None),
    );
    match run {
        Err(WiringError::Key { component, reason }) => {
            assert_eq!(component, "gate_jwks", "{what}: {reason}");
            assert!(reason.contains("jwks-bad-ca.pem"), "{what}: {reason}");
        }
        Err(other) => panic!("{what}: {other}"),
        Ok(_) => panic!("{what}: gate::run succeeded"),
    }
    std::net::TcpListener::bind(cfg.gate.listen).unwrap_or_else(|e| panic!("{what}: bound: {e}"));
}

// contract: ENF-014 (a check that cannot be built stops the gate's wiring, before anything binds)
#[tokio::test]
async fn jwks_missing_ca_stops_gate_run() {
    stopped_by_ca("missing", |_| {}).await;
}

#[tokio::test]
async fn jwks_malformed_ca_stops_gate_run() {
    stopped_by_ca("no certificate", |p| {
        std::fs::write(p, "not a certificate").unwrap();
    })
    .await;
    stopped_by_ca("not a certificate", |p| {
        std::fs::write(
            p,
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
    })
    .await;
}

// contract: ENF-014 (the check goes where the daemon's gateway is, not to a fixed place)
#[tokio::test]
async fn jwks_check_dials_the_configured_endpoint() {
    let install = Install::new().await;
    let mut cfg = config(&install);
    for (endpoint, url, target) in [
        (
            "https://127.0.0.1:41999",
            "https://127.0.0.1:41999/.well-known/jwks.json",
            ("127.0.0.1", 41999),
        ),
        (
            "https://127.0.0.1:41999/",
            "https://127.0.0.1:41999/.well-known/jwks.json",
            ("127.0.0.1", 41999),
        ),
        (
            "https://[::1]:7",
            "https://[::1]:7/.well-known/jwks.json",
            ("::1", 7),
        ),
        (
            "https://gateway.internal",
            "https://gateway.internal/.well-known/jwks.json",
            ("gateway.internal", 443),
        ),
    ] {
        cfg.openshell.endpoint = endpoint.to_owned();
        let check = jwks::check(&cfg).unwrap();
        assert_eq!(check.url(), url, "{endpoint}");
        assert_eq!(
            check.dial_target(),
            (target.0.to_owned(), target.1),
            "{endpoint}"
        );
    }
}

/// The info poll's period in these tests, and the margin a paused sleep needs.
const POLL: Duration = Duration::from_secs(10);
const MS2: Duration = Duration::from_millis(2);

/// Lets every runnable task run: in-memory streams, no real I/O to wait for.
async fn settle() {
    for _ in 0..500 {
        tokio::task::yield_now().await;
    }
}

/// A monitor over the install's gate key files, with the check dialling `fake`, and a runtime
/// whose `info()` fails `fails` times before it answers.
struct Rig {
    monitor: Option<fort_openshell::middleware::JwksMonitor>,
    runtime: Arc<dyn Runtime>,
    fake: FakeJwksServer,
    _install: Install,
    _hold: (watch::Sender<bool>, TaskTracker),
}

async fn rig(interval: Duration, fails: u32) -> Rig {
    let install = Install::new().await;
    let fake = install.jwks_fake(Mode::Serve(install.jwks_current()));
    let mut cfg = config(&install);
    cfg.gate.jwt.jwks_check_interval = fort_config::ConfigDuration::from_secs(interval.as_secs());
    let (tx, barrier) = watch::channel(false);
    let tasks = TaskTracker::new();
    let dial: Arc<dyn fort_openshell::middleware::Dial> = Arc::new(fake.clone());
    let run = gate::run(
        &cfg,
        inputs(&barrier, CancellationToken::new(), &tasks, Some(dial)),
    )
    .unwrap();
    let runtime = FakeRuntime::new(Arc::new(TestClock::new(now())));
    runtime.fail_next(
        RuntimeMethod::Info,
        fort_core::runtime::RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        },
        fails,
    );
    Rig {
        monitor: Some(run.jwks),
        runtime: Arc::new(runtime),
        fake,
        _install: install,
        _hold: (tx, tasks),
    }
}

// contract: ENF-014 (the check starts when the gateway first answers, not before)
#[tokio::test]
async fn jwks_check_waits_for_the_first_info_success() {
    let mut r = rig(Duration::from_mins(3), 2).await;
    tokio::time::pause();
    let jobs = TaskTracker::new();
    let cancel = CancellationToken::new();
    jwks::spawn(
        r.monitor.take().unwrap(),
        r.runtime.clone(),
        POLL,
        cancel.clone(),
        &jobs,
    );
    settle().await;
    assert_eq!(r.fake.connections(), 0, "info() failed once: no check yet");
    // A sleep's deadline rounds up to the next millisecond, so each step takes 2 ms more.
    tokio::time::advance(POLL + MS2).await;
    settle().await;
    assert_eq!(r.fake.connections(), 0, "info() failed twice: no check yet");
    tokio::time::advance(POLL + MS2).await;
    settle().await;
    assert_eq!(
        r.fake.connections(),
        1,
        "info() answered: one check, at once"
    );
    cancel.cancel();
}

// contract: ENF-014 (the cadence is the configured interval, not a constant)
#[tokio::test]
async fn jwks_check_repeats_at_the_configured_interval() {
    let mut r = rig(Duration::from_mins(3), 0).await;
    tokio::time::pause();
    let (jobs, cancel) = (TaskTracker::new(), CancellationToken::new());
    jwks::spawn(
        r.monitor.take().unwrap(),
        r.runtime.clone(),
        POLL,
        cancel.clone(),
        &jobs,
    );
    settle().await;
    assert_eq!(r.fake.connections(), 1, "a check at once");
    tokio::time::advance(Duration::from_millis(180_000 - 2)).await;
    settle().await;
    assert_eq!(r.fake.connections(), 1, "none 2 ms before the interval");
    tokio::time::advance(MS2 + MS2).await;
    settle().await;
    assert_eq!(r.fake.connections(), 2, "one at the interval");
    tokio::time::advance(Duration::from_mins(3) + MS2).await;
    settle().await;
    assert_eq!(r.fake.connections(), 3, "and one more");
    cancel.cancel();
}

// contract: ENF-014 (the check ends with the daemon)
#[tokio::test]
async fn jwks_check_ends_at_shutdown() {
    let mut r = rig(Duration::from_mins(3), 0).await;
    tokio::time::pause();
    let (jobs, cancel) = (TaskTracker::new(), CancellationToken::new());
    jwks::spawn(
        r.monitor.take().unwrap(),
        r.runtime.clone(),
        POLL,
        cancel.clone(),
        &jobs,
    );
    settle().await;
    assert_eq!(r.fake.connections(), 1);
    cancel.cancel();
    jobs.close();
    jobs.wait().await;
    tokio::time::advance(Duration::from_mins(10)).await;
    settle().await;
    assert_eq!(r.fake.connections(), 1, "no connection after shutdown");
}

/// `GET /metrics` from `addr`.
async fn metrics(addr: SocketAddr) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.0\r\nHost: fort\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

/// The value of the sample line starting `name`.
fn sample(text: &str, name: &str) -> Option<i64> {
    let line = text.lines().find(|l| l.starts_with(name))?;
    line.rsplit(' ').next()?.parse().ok()
}

const MISMATCH: &str = "fort_gate_jwks_mismatch_total";
const FAILED: &str = "fort_gate_jwks_check_failed_total";
const COMPARED: &str = "fort_gate_jwks_last_compared_timestamp_seconds";
const DEGRADED: &str = "fort_degraded{reason=\"gate_jwks_mismatch\"}";

/// Starts the daemon over `fake`, waits (real time, up to 5 s) until `/metrics` shows a check's
/// result (`ready`), and returns the daemon with that scrape.
async fn started(
    install: &Install,
    fake: &FakeJwksServer,
    ready: impl Fn(&str) -> bool,
) -> (crate::startup::Running, String) {
    let running = install
        .start_with(install.jwks_options(fake))
        .await
        .unwrap();
    for _ in 0..100 {
        let text = metrics(running.cfg.metrics.listen).await;
        if ready(&text) {
            return (running, text);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "no check result on /metrics: {}",
        metrics(running.cfg.metrics.listen).await
    );
}

fn counted(name: &'static str) -> impl Fn(&str) -> bool {
    move |t| sample(t, name).is_some_and(|v| v > 0)
}

// contract: ENF-014 (a match reads as a match, and says when it compared)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jwks_match_shows_zero_gauge_and_a_compared_time() {
    let install = Install::new().await;
    let fake = install.jwks_fake(Mode::Serve(install.jwks_current()));
    let (running, text) = started(&install, &fake, counted(COMPARED)).await;
    assert_eq!(sample(&text, DEGRADED), Some(0), "{text}");
    assert!(sample(&text, COMPARED).unwrap() > 0, "{text}");
    assert_eq!(
        (sample(&text, MISMATCH), sample(&text, FAILED)),
        (Some(0), Some(0))
    );
    stop(running).await;
}

// contract: ENF-014 (a gateway that cannot be reached is counted, not read as a verdict)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jwks_unreachable_counts_failed_and_keeps_the_gauge() {
    let install = Install::new().await;
    let fake = install.jwks_fake(Mode::Unreachable);
    let (running, text) = started(&install, &fake, counted(FAILED)).await;
    assert_eq!(sample(&text, DEGRADED), Some(0), "{text}");
    assert_eq!(sample(&text, MISMATCH), Some(0), "{text}");
    stop(running).await;
}

// contract: ENF-014 (0 is "never compared", not "verified": it stays 0 while no check could compare)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jwks_last_compared_is_zero_until_a_check_compares() {
    let install = Install::new().await;
    let fake = install.jwks_fake(Mode::Unreachable);
    let (running, text) = started(&install, &fake, counted(FAILED)).await;
    assert_eq!(sample(&text, COMPARED), Some(0), "{text}");
    assert_eq!(sample(&text, DEGRADED), Some(0), "{text}");
    stop(running).await;
}

// contract: ENF-014 (the daemon's check goes through the dial it was given)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jwks_dial_reaches_the_monitor() {
    let install = Install::new().await;
    let fake = install.jwks_fake(Mode::Serve(install.jwks_current()));
    let (running, _) = started(&install, &fake, counted(COMPARED)).await;
    assert_eq!(
        fake.connections(),
        1,
        "the first check went through the test dial"
    );
    stop(running).await;
}

// contract: ENF-014 (one CA and one name serve the runtime channel and the JWKS check)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jwks_check_and_runtime_share_the_gateway_ca_and_name() {
    let install = Install::new().await;
    let fake = install.jwks_fake(Mode::Serve(install.jwks_current()));
    let (running, text) = started(&install, &fake, counted(COMPARED)).await;
    assert_eq!(sample(&text, DEGRADED), Some(0), "{text}");
    assert_eq!(
        *running.readiness.borrow(),
        fort_api::Readiness::Ready,
        "the runtime channel to the same gateway is up"
    );
    stop(running).await;
}

/// The (allow, reason code) of two calls, one from the seeded sandbox and one from an unknown
/// one, with the daemon started over `fake`, after `ready` shows on `/metrics`.
async fn decisions(mode: Mode, ready: impl Fn(&str) -> bool) -> (Vec<(bool, String)>, String) {
    let install = Install::new().await;
    install.cycle().await;
    let s = Seeded::open(&install.path("data")).await;
    let d = seed::deployed(&s.store, fort_core::policy_ir::IR_VERSION).await;
    s.close().await;
    let fake = install.jwks_fake(mode);
    let (running, text) = started(&install, &fake, ready).await;
    let mut sup =
        MockSupervisor::connect(running.cfg.gate.listen, &install.gate_pki, install.minter())
            .await
            .unwrap();
    let generation = u32::try_from(d.generation.get()).unwrap();
    let agent = d.agent.id.to_string();
    let bundle = d.bundle.to_string();
    let calls = [
        tool_call(seed::SANDBOX, entry(&agent, generation, &bundle)),
        tool_call(
            "99999999-2222-4333-8444-555555555555",
            entry(&agent, generation, &bundle),
        ),
    ];
    let mut out = Vec::new();
    for call in &calls {
        let o = sup.evaluate(call, now()).await.unwrap();
        out.push((o.allow, o.reason_code));
    }
    stop(running).await;
    (out, text)
}

// contract: ENF-011, ENF-014 (a check's outcome is not an input to a decision)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jwks_mismatch_shows_on_metrics_and_decisions_are_unchanged() {
    // The control: the gateway cannot be reached, so the check compares nothing.
    let (control, text) = decisions(Mode::Unreachable, counted(FAILED)).await;
    assert_eq!(sample(&text, DEGRADED), Some(0), "{text}");
    // The same calls with a gateway whose JWKS differs from the key files.
    let other = jwks_body(&[("kid-1", [3; 32])]);
    let (with_mismatch, text) = decisions(Mode::Serve(other), counted(MISMATCH)).await;
    assert_eq!(sample(&text, DEGRADED), Some(1), "{text}");
    assert_eq!(sample(&text, MISMATCH), Some(1), "{text}");
    assert_eq!(
        with_mismatch, control,
        "a decision changed with the mismatch"
    );
    // The unknown sandbox's call is a deny in both runs, so the comparison is not vacuous.
    assert!(control.iter().any(|(allow, _)| !allow), "{control:?}");
}
