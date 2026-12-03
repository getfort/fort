use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ActorRef;
use fort_core::approval::StopSwitch;
use fort_core::approval::{StopReason, StopTarget, StopVia};
use fort_core::signal::{Signal, SignalOutcome};
use fort_warden_policy::EngineFailure;
use proptest::prelude::*;

use super::support::{Limit, Mode, ScriptSignal, World, call, post};
use crate::test_support::agent;

const LIST: (&str, &str) = ("list_deployments", "{}");
const RESTART: (&str, &str) = (
    "restart_deployment",
    r#"{"name":"api","namespace":"checkout"}"#,
);
const DELETE: (&str, &str) = ("delete_pod", r#"{"name":"api-1","namespace":"checkout"}"#);

fn body((tool, args): (&str, &str)) -> String {
    call(tool, args)
}

async fn with_signals(signals: Vec<Arc<ScriptSignal>>) -> World {
    let signals = signals.into_iter().map(|s| s as Arc<dyn Signal>).collect();
    World::build(signals, |_| {}).await
}

fn ask(reason: &str) -> SignalOutcome {
    SignalOutcome::Ask {
        reason: reason.into(),
    }
}

// contract: ENF-004 (an error or a timeout raises to ask; a policy deny stays a deny)
#[tokio::test(start_paused = true)]
async fn enf_004_signal_error_raises_to_ask() {
    let slow = Duration::from_secs(5);
    let script = vec![
        (Duration::ZERO, SignalOutcome::Error),
        (slow, SignalOutcome::None),
        (Duration::ZERO, ask("risky")),
        (Duration::ZERO, SignalOutcome::Error),
    ];
    let s = ScriptSignal::new("detector", script);
    let w = with_signals(vec![Arc::clone(&s)]).await;
    // Error, then a timeout (slower than the 50 ms budget), then ask: each allow becomes ask.
    for _ in 0..3 {
        assert_eq!(w.eval(post(1, &body(LIST))).await, "ask");
    }
    // A policy deny stays a deny.
    let delete = w.eval(post(1, &body(DELETE))).await;
    assert_eq!(delete, "arc_deny_delete_forbidden");
    // Script done (`None`): the allow stands.
    assert_eq!(w.eval(post(1, &body(LIST))).await, "allow");
    assert_eq!(s.assessed.load(Ordering::SeqCst), 5);
}

// contract: ENF-004 (a signal's stop engages the stop switch before the call is answered)
// contract: ENF-011 (a stop the switch refuses still denies)
#[tokio::test]
async fn enf_004_signal_stop_engages_stop() {
    let reason = StopReason::sanitized("loop detected");
    let stop = SignalOutcome::Stop { reason };
    let s = ScriptSignal::new("loop_guard", vec![(Duration::ZERO, stop.clone())]);
    let w = with_signals(vec![s]).await;
    let first = w.eval(post(1, &body(LIST))).await;
    assert_eq!(first, "arc_stop_signal_loop_guard");
    {
        let calls = w.stops.calls.lock().unwrap();
        let [(target, by, via, reason)] = calls.as_slice() else {
            panic!("one stop expected, got {}", calls.len());
        };
        assert_eq!(*target, StopTarget::Agent(agent()));
        assert_eq!(*by, ActorRef::system());
        assert_eq!(*via, StopVia::Signal);
        let text = reason.as_ref().map(StopReason::as_str);
        assert_eq!(text, Some("signal loop_guard: loop detected"));
    }
    // The signal now answers `None`, but the agent is stopped until a human releases it.
    assert_eq!(w.eval(post(1, &body(LIST))).await, "arc_stop_agent");
    assert_eq!(w.engine_calls(), 0);
    // A stop switch that refuses: the call is denied all the same, and the failure counted.
    let s = ScriptSignal::new("loop_guard", vec![(Duration::ZERO, stop)]);
    let w = with_signals(vec![s]).await;
    w.stops.fail.store(true, Ordering::SeqCst);
    let refused = w.eval(post(1, &body(LIST))).await;
    assert_eq!(refused, "arc_stop_signal_loop_guard");
    let failures = &w.gate.admission.signal_stop_failures;
    assert_eq!(failures.load(Ordering::SeqCst), 1);
    assert_eq!(w.engine_calls(), 0);
}

// contract: STP-001 (a stop engaged while a call is in flight denies that call)
#[tokio::test(start_paused = true)]
async fn stp_001_stop_during_evaluation_denies() {
    // A signal that takes 30 ms and finds nothing; the agent is stopped at 10 ms.
    let slow = vec![(Duration::from_millis(30), SignalOutcome::None)];
    let w = with_signals(vec![ScriptSignal::new("slow", slow)]).await;
    let by = ActorRef::system();
    let stop_at_10ms = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        w.stops
            .stop(StopTarget::Agent(agent()), &by, StopVia::Api, None)
            .await
            .unwrap();
    };
    let (decided, ()) = tokio::join!(w.eval(post(1, &body(LIST))), stop_at_10ms);
    assert_eq!(decided, "arc_stop_agent");
    // A global stop during the call is refused the same way, as `arc_stop_all`.
    let slow = vec![(Duration::from_millis(30), SignalOutcome::None)];
    let w = with_signals(vec![ScriptSignal::new("slow", slow)]).await;
    let stop_all = async {
        tokio::time::sleep(Duration::from_millis(10)).await;
        w.stops
            .stop(StopTarget::All, &by, StopVia::Api, None)
            .await
            .unwrap();
    };
    let (decided, ()) = tokio::join!(w.eval(post(1, &body(LIST))), stop_all);
    assert_eq!(decided, "arc_stop_all");
}

/// How strong an outcome is: allow < ask < deny.
fn rank(outcome: &str) -> u8 {
    match outcome {
        "allow" => 0,
        "ask" => 1,
        _ => 2,
    }
}

fn signal_outcome(kind: u8) -> SignalOutcome {
    match kind {
        0 => SignalOutcome::None,
        1 => ask("x"),
        2 => SignalOutcome::Error,
        _ => SignalOutcome::Stop { reason: None },
    }
}

/// One adversarial case: signals (kind, delay in ms), the policy's verdict, the limiter.
fn adversarial(signals: &[(u8, u64)], policy: u8, limit: Limit) -> Result<(), TestCaseError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    rt.block_on(async {
        let scripted: Vec<Arc<ScriptSignal>> = signals
            .iter()
            .enumerate()
            .map(|(i, (kind, ms))| {
                let id = ["s_a", "s_b", "s_c"][i];
                let delay = Duration::from_millis(*ms);
                ScriptSignal::new(id, vec![(delay, signal_outcome(*kind))])
            })
            .collect();
        let w = with_signals(scripted).await;
        *w.limiter.limit.lock().unwrap() = limit;
        let (request, policy_rank) = match policy {
            0 => (LIST, 0),
            1 => (RESTART, 1),
            2 => (DELETE, 2),
            _ => {
                *w.engine.mode.lock().unwrap() = Mode::Fail(EngineFailure::Eval);
                (LIST, 2)
            }
        };
        let got = w.eval(post(1, &body(request))).await;
        // Never weaker than the policy.
        prop_assert!(rank(&got) >= policy_rank, "{got} weaker than {policy_rank}");
        // Within the 50 ms budget a signal answers; past it, it timed out (an error).
        let first_stop = signals.iter().position(|(k, ms)| *k >= 3 && *ms < 50);
        let before = &signals[..first_stop.unwrap_or(signals.len())];
        let raised = before.iter().any(|(k, ms)| matches!(k, 1 | 2) || *ms > 50);
        if let Some(i) = first_stop {
            let id = ["s_a", "s_b", "s_c"][i];
            prop_assert_eq!(got.clone(), format!("arc_stop_signal_{id}"));
        } else if limit == Limit::Deny {
            prop_assert_eq!(got.clone(), "arc_deny_limit_budget".to_owned());
        } else if raised || limit == Limit::Ask {
            prop_assert!(rank(&got) >= 1, "{got} not raised");
        }
        // A reservation is kept only by an allow.
        let reserved = w.limiter.reserved.load(Ordering::SeqCst);
        let released = w.limiter.released.lock().unwrap().len() as u64;
        let kept = u64::from(got == "allow" && reserved == 1);
        prop_assert_eq!(released + kept, reserved);
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    // contract: ENF-004
    #[test]
    fn enf_004_adversarial_signals(
        signals in prop::collection::vec((0u8..4, prop_oneof![0u64..40, 60u64..120]), 0..=3),
        policy in 0u8..4,
        limit in prop_oneof![Just(Limit::Within), Just(Limit::Ask), Just(Limit::Deny)],
    ) {
        adversarial(&signals, policy, limit)?;
    }
}
