//! A shell under `MockGateway` with either the real guard over fakes (`FakeLedger`,
//! `FakeStore`, `TestClock`, `WriteIntents`) or a `ScriptedGuard` that hangs, panics, blocks
//! or records.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::ConfigDuration;
use fort_core::TimestampMs;
use fort_core::control_plane::{
    CommittedOp, ControlPlaneGuard, ControlPlaneOp, GuardDecision, RuntimePrincipal,
};
use fort_core::ledger::StreamRef;
use fort_core::ledger_payload::EntryBody;
use fort_core::runtime::OpId;
use fort_core::write_intent::{WriteIntent, WriteIntents, WriteKind};
use fort_openshell::interceptor::InterceptorConfig;
use fort_testkit::gateway::MockGateway;
use fort_testkit::supervisor::{TempDir, TokenMinter};
use fort_testkit::{FakeLedger, FakeStore, TestClock};
use fort_warden_gate::control_plane::GuardLimits;
use fort_warden_gate::{ControlPlaneGuardImpl, GuardDeps};
use tokio::sync::{Notify, mpsc};

/// 2026-10-31T00:00:00Z.
pub const NOW: TimestampMs = TimestampMs::from_millis(1_793_404_800_000);
/// fortd's pinned operator fingerprint.
pub const PINNED: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
pub const KID: &str = "dfdd53eaa35cfc91";

/// What a scripted guard does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    /// Answers `Allow` at once.
    Allow,
    /// Blocks its thread (not the timer), then allows: the handler resumes after its deadline
    /// with the answer already there.
    Block(Duration),
    /// Panics.
    Panic,
    /// The first `n` calls never return.
    Hang(usize),
    /// Each call signals `entered`, then waits for `release`.
    Gate,
}

/// A guard that follows a [`Script`] and records what it saw.
pub struct ScriptedGuard {
    pub script: Script,
    pub checks: Mutex<Vec<ControlPlaneOp>>,
    pub commits: Mutex<Vec<(CommittedOp, RuntimePrincipal)>>,
    pub finished: AtomicBool,
    pub calls: AtomicUsize,
    /// One flag per hung call, set when its future is dropped.
    pub dropped: Mutex<Vec<Arc<AtomicBool>>>,
    pub entered: Notify,
    pub release: Notify,
}

impl ScriptedGuard {
    pub fn new(script: Script) -> Arc<Self> {
        Arc::new(Self {
            script,
            checks: Mutex::new(Vec::new()),
            commits: Mutex::new(Vec::new()),
            finished: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
            dropped: Mutex::new(Vec::new()),
            entered: Notify::new(),
            release: Notify::new(),
        })
    }

    async fn act(&self) {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        match self.script {
            Script::Block(d) => std::thread::sleep(d),
            Script::Panic => panic!("scripted guard panic"),
            Script::Hang(k) if n < k => {
                let flag = Arc::new(AtomicBool::new(false));
                self.dropped.lock().unwrap().push(Arc::clone(&flag));
                let _guard = DropFlag(flag);
                std::future::pending::<()>().await;
            }
            Script::Allow | Script::Hang(_) => {}
            Script::Gate => {
                self.entered.notify_one();
                self.release.notified().await;
            }
        }
        self.finished.store(true, Ordering::SeqCst);
    }

    pub fn checks(&self) -> Vec<ControlPlaneOp> {
        self.checks.lock().unwrap().clone()
    }

    pub fn commits(&self) -> Vec<(CommittedOp, RuntimePrincipal)> {
        self.commits.lock().unwrap().clone()
    }

    pub fn dropped(&self) -> Vec<bool> {
        let flags = self.dropped.lock().unwrap();
        flags.iter().map(|f| f.load(Ordering::SeqCst)).collect()
    }
}

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl ControlPlaneGuard for ScriptedGuard {
    async fn check(&self, op: ControlPlaneOp, _: RuntimePrincipal) -> GuardDecision {
        self.checks.lock().unwrap().push(op);
        self.act().await;
        GuardDecision::Allow
    }

    async fn committed(&self, op: CommittedOp, caller: RuntimePrincipal) {
        self.act().await;
        self.commits.lock().unwrap().push((op, caller));
    }
}

/// The real guard, signalling each finished `committed()`.
pub struct Real {
    pub guard: Arc<ControlPlaneGuardImpl>,
    pub intents: Arc<WriteIntents>,
    pub ledger: FakeLedger,
    pub clock: TestClock,
    done: mpsc::UnboundedSender<()>,
}

#[async_trait]
impl ControlPlaneGuard for Real {
    async fn check(&self, op: ControlPlaneOp, caller: RuntimePrincipal) -> GuardDecision {
        self.guard.check(op, caller).await
    }

    async fn committed(&self, op: CommittedOp, caller: RuntimePrincipal) {
        self.guard.committed(op, caller).await;
        let _ = self.done.send(());
    }
}

impl Real {
    /// Registers the intent fortd would register before the write.
    pub fn intent(&self, kind: WriteKind, id: OpId, workspace: &str, target: &str, fp: &str) {
        self.intents
            .register(WriteIntent {
                kind,
                request_id: id,
                workspace: workspace.into(),
                target: target.into(),
                fingerprint: fp.into(),
                sandbox_id: String::new(),
                registered_at: fort_core::time::MonotonicInstant(0),
            })
            .unwrap();
    }

    /// Every ledger entry, in order.
    pub fn entries(&self) -> Vec<(StreamRef, EntryBody)> {
        let records = self.ledger.records();
        records
            .into_iter()
            .map(|r| (*r.stream(), r.body().clone()))
            .collect()
    }
}

/// The real guard over fakes, and the receiver of its `committed()` completions.
pub fn real() -> (Arc<Real>, mpsc::UnboundedReceiver<()>) {
    let clock = TestClock::new(NOW);
    let intents = Arc::new(WriteIntents::new(
        WriteIntents::DEFAULT_TTL,
        WriteIntents::DEFAULT_CAPACITY,
        Arc::new(clock.clone()),
    ));
    let (ledger, store) = (FakeLedger::new(), Arc::new(FakeStore::new()));
    let guard = ControlPlaneGuardImpl::new(GuardDeps {
        pinned: BTreeSet::from([PINNED.to_owned()]),
        intents: Arc::clone(&intents),
        middleware_name: "fort-mcp".into(),
        ledger: Arc::new(ledger.clone()),
        sandboxes: store.clone(),
        ops: store.clone(),
        clock: Arc::new(clock.clone()),
        limits: GuardLimits::default(),
    })
    .unwrap();
    let (done, rx) = mpsc::unbounded_channel();
    let real = Real {
        guard: Arc::new(guard),
        intents,
        ledger,
        clock,
        done,
    };
    (Arc::new(real), rx)
}

/// A running shell and its gateway.
pub struct Harness {
    pub gw: MockGateway,
    _dir: TempDir,
}

impl Harness {
    /// The shell with `guard`, its configuration bent by `tweak`.
    pub async fn start(
        guard: Arc<dyn ControlPlaneGuard>,
        clock: TestClock,
        tweak: impl FnOnce(&mut InterceptorConfig),
    ) -> Self {
        let dir = TempDir::new().unwrap();
        let minter = TokenMinter::new(KID).unwrap();
        let mut cfg = MockGateway::config(&dir, &minter).unwrap();
        tweak(&mut cfg);
        let gw = MockGateway::start_with(cfg, minter, guard, Arc::new(clock))
            .await
            .unwrap();
        Self { gw, _dir: dir }
    }

    /// The shell with a scripted guard.
    pub async fn scripted(script: Script) -> (Self, Arc<ScriptedGuard>) {
        let guard = ScriptedGuard::new(script);
        let h = Self::start(guard.clone(), TestClock::new(NOW), |_| {}).await;
        (h, guard)
    }
}

/// Sets the handler budget.
pub fn budget(cfg: &mut InterceptorConfig, ms: u64) {
    cfg.interceptor.handler_budget = ConfigDuration::from_millis(ms);
}

/// Waits (up to 5 s) until `cond` holds.
pub async fn eventually(mut cond: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("condition not reached in 5 s");
}

/// Op id `n` as a string (a version-4 UUID).
pub fn op_id(n: u8) -> OpId {
    OpId::from_random([n; 16])
}
