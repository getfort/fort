use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::ledger::payload::EntryKind;
use fort_core::reason::codes;
use fort_core::signal::{Signal, SignalOutcome};
use fort_warden_policy::EngineFailure;
use tracing_subscriber::fmt::MakeWriter;

use super::support::{Mode, ScriptSignal, World, call, post};
use crate::test_support::sandbox;

const LIST: &str = "list_deployments";

/// Poisons `m` by panicking while holding it.
fn poison<T: Send>(m: &Mutex<T>) {
    std::thread::scope(|s| {
        let held = s.spawn(|| {
            let _guard = m.lock();
            panic!("poisoning the lock on purpose");
        });
        assert!(held.join().is_err());
    });
    assert!(m.is_poisoned());
}

// contract: ENF-011
#[tokio::test]
async fn enf_011_fault_injection() {
    let w = World::new().await;
    let list = call(LIST, "{}");
    // The engine fails: `arc_fail_policy_<failure>`, never an allow.
    let failures = [
        (EngineFailure::Eval, codes::FAIL_POLICY_EVAL),
        (EngineFailure::Request, codes::FAIL_POLICY_REQUEST),
        (EngineFailure::Internal, codes::FAIL_POLICY_INTERNAL),
        (EngineFailure::Unsupported, codes::FAIL_POLICY_UNSUPPORTED),
    ];
    for (failure, code) in failures {
        *w.engine.mode.lock().unwrap() = Mode::Fail(failure);
        assert_eq!(w.eval(post(1, &list)).await, code.as_str());
    }
    *w.engine.mode.lock().unwrap() = Mode::Reference;
    // The ledger writer stopped.
    w.ledger.fail_next_append(1);
    let unavailable = codes::FAIL_LEDGER_UNAVAILABLE;
    let unavailable = unavailable.as_str();
    assert_eq!(w.eval(post(1, &list)).await, unavailable);
    // The limiter's reservation of every refused decision was released.
    let reserved = w.limiter.reserved.load(Ordering::SeqCst);
    assert_eq!(w.limiter.released.lock().unwrap().len() as u64, reserved);
    // Poisoned admission locks: decisions go on, the caps still hold, nothing is allowed wrongly.
    let adm = &w.gate.admission;
    poison(&adm.inflight);
    poison(&adm.overload);
    assert_eq!(w.eval(post(1, &list)).await, "allow");
    let delete = call("delete_pod", r#"{"name":"a","namespace":"checkout"}"#);
    assert_eq!(w.eval(post(1, &delete)).await, "arc_deny_delete_forbidden");
    let cfg = w.gate.deps().config.clone();
    let held: Vec<_> = (0..cfg.max_inflight_per_sandbox)
        .map(|_| adm.admit(&sandbox(1), &cfg).unwrap())
        .collect();
    let overloaded = codes::FAIL_OVERLOADED;
    let overloaded = overloaded.as_str();
    assert_eq!(w.eval(post(1, &list)).await, overloaded);
    drop(held);
    assert_eq!(adm.total.load(Ordering::SeqCst), 0);
    w.gate.flush_overload();
    let summaries = w.ledger.kinds().into_iter();
    let summaries = summaries.filter(|k| *k == EntryKind::GateOverload);
    assert_eq!(summaries.count(), 1, "the summary of the refusals");
}

/// Collects everything the fmt layer writes.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Capture {
    type Writer = Self;
    fn make_writer(&self) -> Self {
        self.clone()
    }
}

const SECRETS: [&str; 6] = [
    "ARG-SECRET-1",
    "ARG-SECRET-2",
    "BODY-SECRET-3",
    "TOKEN-SECRET-4",
    "HEADER-SECRET-5",
    "QUERY-SECRET-6",
];

/// Every event at trace level, for this thread, into the returned capture.
fn capture_logs() -> (Capture, tracing::subscriber::DefaultGuard) {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(capture.clone())
        .finish();
    (capture, tracing::subscriber::set_default(subscriber))
}

/// A request from sandbox `n` carrying a bearer token and a secret header value.
fn with_secrets(n: u8, body: &str) -> fort_core::gate::EgressRequest {
    let mut r = post(n, body);
    let headers = [
        ("authorization", "Bearer TOKEN-SECRET-4"),
        ("x-api-key", "HEADER-SECRET-5"),
    ];
    r.headers
        .extend(headers.map(|(k, v)| (k.to_owned(), v.to_owned())));
    r
}

// contract: ENF-013
#[tokio::test]
async fn enf_013_log_scrub() {
    let (capture, _default) = capture_logs();
    let stop = SignalOutcome::Stop { reason: None };
    let signal = ScriptSignal::new("guard", vec![(Duration::ZERO, SignalOutcome::Error)]);
    let stopper = ScriptSignal::new("stopper", Vec::new());
    let signals: Vec<Arc<dyn Signal>> = vec![signal, Arc::clone(&stopper) as Arc<dyn Signal>];
    let w = World::build(signals, |_| {}).await;
    let secret = with_secrets;
    let allowed = call(LIST, r#"{"namespace":"ARG-SECRET-1"}"#);
    let denied = call("delete_pod", r#"{"name":"ARG-SECRET-2","namespace":"x"}"#);
    let malformed = r#"{"jsonrpc":"2.0","id":"BODY-SECRET-3","#;
    let mut outcomes = Vec::new();
    // Ask (the signal errors), allow, deny, a parse error, an unknown sandbox.
    for (n, body) in [(1, &allowed), (1, &allowed), (1, &denied)] {
        outcomes.push(w.eval(secret(n, body)).await);
    }
    outcomes.push(w.eval(secret(1, malformed)).await);
    outcomes.push(w.eval(secret(3, &allowed)).await);
    // A query on the target, an engine failure, backpressure, a signal stop.
    let mut query = secret(1, &allowed);
    query.target.query = "token=QUERY-SECRET-6".into();
    outcomes.push(w.eval(query).await);
    *w.engine.mode.lock().unwrap() = Mode::Fail(EngineFailure::Eval);
    outcomes.push(w.eval(secret(1, &allowed)).await);
    w.ledger.set_backpressure(true);
    outcomes.push(w.eval(secret(1, &allowed)).await);
    w.gate.flush_overload();
    w.ledger.set_backpressure(false);
    stopper
        .script
        .lock()
        .unwrap()
        .push_back((Duration::ZERO, stop));
    outcomes.push(w.eval(secret(1, &allowed)).await);
    let expected = [
        "ask",
        "allow",
        "arc_deny_delete_forbidden",
        "arc_deny_mcp_json",
        "arc_deny_sandbox_unknown",
        "arc_deny_mcp_query",
        "arc_fail_policy_eval",
        "arc_fail_ledger_backpressure",
        "arc_stop_signal_stopper",
    ];
    assert_eq!(outcomes, expected);
    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("gate decision"), "the capture works: {logs}");
    for s in SECRETS {
        assert!(!logs.contains(s), "{s} leaked into the logs:\n{logs}");
    }
}

// contract: ENF-015
#[tokio::test(start_paused = true)]
async fn enf_015_deadline() {
    let timeout = codes::FAIL_TIMEOUT;
    let timeout = timeout.as_str();
    let list = call(LIST, "{}");
    // 1. A signal slower than the deadline: cut at the deadline.
    let slow = ScriptSignal::new("slow", vec![(Duration::from_mins(1), SignalOutcome::None)]);
    let signals: Vec<Arc<dyn Signal>> = vec![slow];
    let w = World::build(signals, |c| {
        c.deadline = Duration::from_millis(100);
        c.signal_budget = Duration::from_secs(10);
    })
    .await;
    let start = tokio::time::Instant::now();
    assert_eq!(w.eval(post(1, &list)).await, timeout);
    assert_eq!(start.elapsed(), Duration::from_millis(100));
    assert_eq!(w.engine_calls(), 0);
    assert_eq!(w.gate.admission.total.load(Ordering::SeqCst), 0);
    // 2. A request already past its deadline is not evaluated.
    let w = World::new().await;
    w.clock.advance(Duration::from_millis(400));
    assert_eq!(w.eval(post(1, &list)).await, timeout);
    assert_eq!(w.engine_calls(), 0);
    // 3. Synchronous work past the deadline: the late allow is discarded, and the limiter's
    // reservation released.
    let w = World::new().await;
    *w.engine.mode.lock().unwrap() = Mode::Late(Duration::from_millis(500));
    assert_eq!(w.eval(post(1, &list)).await, timeout);
    assert_eq!(w.engine_calls(), 1);
    assert_eq!(w.limiter.reserved.load(Ordering::SeqCst), 1);
    assert_eq!(*w.limiter.released.lock().unwrap(), vec![1]);
}
