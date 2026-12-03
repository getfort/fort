use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::control_plane::{CommittedOp, RuntimePrincipal};
use fort_testkit::TestClock;
use fort_testkit::supervisor::{TempDir, TokenMinter};

use super::*;
use crate::interceptor::{audit, routes};
use crate::middleware::keys;
use crate::pb::openshell::gateway_interceptor::v1::ValidateEvaluation;

/// Answers `Allow` a second after it is asked.
struct Slow;

#[async_trait]
impl ControlPlaneGuard for Slow {
    async fn check(&self, _: ControlPlaneOp, _: RuntimePrincipal) -> GuardDecision {
        tokio::time::sleep(Duration::from_secs(1)).await;
        GuardDecision::Allow
    }
    async fn committed(&self, _: CommittedOp, _: RuntimePrincipal) {}
}

fn service(dir: &TempDir) -> Service {
    service_with(dir, Arc::new(Slow))
}

fn service_with(dir: &TempDir, guard: Arc<dyn ControlPlaneGuard>) -> Service {
    let minter = TokenMinter::new("k1").unwrap();
    let (pem, kid) = minter.write_files(dir.path()).unwrap();
    let verifier = || Verifier {
        key: crate::interceptor::auth::shared(keys::load(&pem, &kid).unwrap()),
        issuer: "openshell-gateway:fort".into(),
        audience: String::new(),
        leeway: Duration::from_secs(30),
        max_lifetime: Duration::from_hours(1),
        required: false,
        cache: Mutex::new(VecDeque::new()),
    };
    let stats = Arc::new(Stats::default());
    let (queue, _rx) = audit::channel(Arc::clone(&stats));
    let cfg = InterceptorConfig {
        interceptor: fort_config::interceptor::InterceptorConfig::default(),
    };
    let shared = Shared {
        cfg,
        guard,
        clock: Arc::new(TestClock::new(fort_core::TimestampMs::from_millis(0))),
        profiles: super::super::profiles::ProfileCache::new(Arc::new(
            super::super::testing::SentinelOnly,
        )),
        validate: verifier(),
        audit: verifier(),
        queue,
        stats,
    };
    Service {
        role: InstanceRole::Validate,
        shared: Arc::new(shared),
        beats: crate::beats::ServerBeats::fresh(),
    }
}

// contract: ICP-006 (I24: the budget runs from receipt; the answer comes within 110 ms)
#[tokio::test(start_paused = true)]
async fn budget_runs_from_receipt() {
    let dir = TempDir::new().unwrap();
    let svc = service(&dir);
    let e = InterceptorEvaluation {
        interceptor_name: "fort".into(),
        binding_id: routes::binding_id(InstanceRole::Validate, "DeleteSandbox"),
        service: routes::SERVICE.into(),
        method: "DeleteSandbox".into(),
        principal: HashMap::new(),
        phase: Some(Phase::Validate(ValidateEvaluation {
            proposed_operation: Some(prost_types::Struct::default()),
            current_state: None,
        })),
    };
    let started = tokio::time::Instant::now();
    let r = svc.evaluate(Request::new(e)).await.unwrap().into_inner();
    let elapsed = started.elapsed();
    assert!(!r.allowed);
    assert_eq!(r.reason, "fort: guard_timeout");
    assert!(elapsed <= Duration::from_millis(110), "{elapsed:?}");
    assert!(elapsed >= Duration::from_millis(100), "{elapsed:?}");
}

// contract: OPS-012 (the handlers' beat is held while an evaluation runs)
#[tokio::test(start_paused = true)]
async fn heartbeat_interceptor_evaluation_holds_the_beat() {
    use fort_core::Heartbeat;

    let dir = TempDir::new().unwrap();
    let mut svc = service(&dir);
    svc.beats.requests =
        Heartbeat::with_clock(Arc::new(crate::beats::tests::TokioClock::new()), true);
    let beat = svc.beats.requests.clone();
    let svc = Arc::new(svc);
    assert_eq!(beat.age(), Duration::ZERO, "idle is fresh");
    let e = InterceptorEvaluation {
        interceptor_name: "fort".into(),
        binding_id: routes::binding_id(InstanceRole::Validate, "DeleteSandbox"),
        service: routes::SERVICE.into(),
        method: "DeleteSandbox".into(),
        principal: HashMap::new(),
        phase: Some(Phase::Validate(ValidateEvaluation {
            proposed_operation: Some(prost_types::Struct::default()),
            current_state: None,
        })),
    };
    let running = Arc::clone(&svc);
    let call = tokio::spawn(async move { running.evaluate(Request::new(e)).await });
    // The guard is slow (one second) and the budget is 100 ms: mid-flight the beat is busy.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(beat.age(), Duration::from_millis(50));
    call.await.unwrap().unwrap();
    assert_eq!(
        beat.age(),
        Duration::ZERO,
        "idle again once the answer is made"
    );
}

/// A guard that blocks its thread (not the runtime's timer) until told, as a synchronous call
/// into a wedged dependency would.
struct Wedged(Arc<(Mutex<bool>, std::sync::Condvar)>);

#[async_trait::async_trait]
impl ControlPlaneGuard for Wedged {
    async fn check(&self, _: ControlPlaneOp, _: RuntimePrincipal) -> GuardDecision {
        let (open, cv) = &*self.0;
        let mut open = open.lock().unwrap();
        while !*open {
            open = cv.wait(open).unwrap();
        }
        GuardDecision::Allow
    }
    async fn committed(&self, _: CommittedOp, _: RuntimePrincipal) {}
}

/// Lets a [`Wedged`] guard go, on drop too.
struct Release(Arc<(Mutex<bool>, std::sync::Condvar)>);

impl Release {
    fn open(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        self.open();
    }
}

// contract: OPS-012 (a guard wedged past the handler's deadline keeps the beat stale: the
// answer was made at the deadline, but the work never finished)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heartbeat_interceptor_blocking_guard_stays_stale() {
    use fort_core::Heartbeat;

    let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
    // However the test ends, the blocked thread is let go (a failed assertion must not hang the
    // runtime's shutdown).
    let release = Release(Arc::clone(&gate));
    let dir = TempDir::new().unwrap();
    let mut svc = service_with(&dir, Arc::new(Wedged(Arc::clone(&gate))));
    svc.beats.requests = Heartbeat::on_demand();
    let beat = svc.beats.requests.clone();
    let e = InterceptorEvaluation {
        interceptor_name: "fort".into(),
        binding_id: routes::binding_id(InstanceRole::Validate, "DeleteSandbox"),
        service: routes::SERVICE.into(),
        method: "DeleteSandbox".into(),
        principal: HashMap::new(),
        phase: Some(Phase::Validate(ValidateEvaluation {
            proposed_operation: Some(prost_types::Struct::default()),
            current_state: None,
        })),
    };
    let r = svc.evaluate(Request::new(e)).await.unwrap().into_inner();
    assert_eq!(
        r.reason, "fort: guard_timeout",
        "the handler answered at its deadline"
    );
    // The handler is done, the guard's thread is not: the beat's age keeps growing.
    let first = beat.age();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let later = beat.age();
    assert!(
        later >= first + Duration::from_millis(250),
        "{first:?} then {later:?}"
    );
    // The guard finishes: the work is over and the beat is fresh again.
    release.open();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(beat.age() < Duration::from_millis(250), "{:?}", beat.age());
}
