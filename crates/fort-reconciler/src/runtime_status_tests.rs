#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cognitive_complexity,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::{RuntimeError, RuntimeExtension, RuntimeInfo};
use fort_core::{SandboxId, TimestampMs};
use fort_testkit::{FakeRuntime, TestClock};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::model::Readiness;
use crate::support::{condition, converged, hashes, runtime};

fn any_agent() -> AgentId {
    AgentId::from_ulid(ulid::Ulid::from_parts(3, 3))
}

fn world() -> (Arc<TestClock>, Arc<RuntimeStatus>) {
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_767_225_600_000)));
    let control = RestrictionControl::new(CancellationToken::new());
    let status = RuntimeStatus::new(clock.clone(), control);
    (clock, status)
}

fn info(governed: bool) -> RuntimeInfo {
    RuntimeInfo {
        runtime: "openshell",
        version: "0.1.5".into(),
        compute_driver: "docker".into(),
        extensions: vec![RuntimeExtension {
            name: "fort".into(),
            version: "1".into(),
        }],
        governed,
        missing: if governed {
            vec![]
        } else {
            vec!["fort-audit".into()]
        },
    }
}

fn denied(reason: &str) -> Seen {
    Seen::of(Some(&RuntimeError::Denied {
        reason: reason.into(),
    }))
}

fn degrade(s: &RuntimeStatus) {
    for _ in 0..3 {
        let _ = s.observe_write(denied("gateway_extension_auth"));
    }
}

#[test]
fn seen_classes() {
    assert_eq!(Seen::of(None), Seen::Validated);
    assert_eq!(Seen::of(Some(&RuntimeError::Conflict)), Seen::Validated);
    assert_eq!(denied("gateway_extension_auth"), Seen::AuthDenied);
    assert_eq!(denied("interceptor"), Seen::Validated);
    assert_eq!(denied("role"), Seen::Neutral);
    assert_eq!(denied("unauthenticated"), Seen::Neutral);
    assert_eq!(Seen::of(Some(&RuntimeError::Timeout)), Seen::Neutral);
}

// V32 (design/06 §3.16): a local rejection or a preliminary read's `NotFound` never confirms
// recovery.
#[test]
fn v32_local_failures_do_not_confirm_recovery() {
    let rejected = RuntimeError::Rejected {
        reason: fort_core::runtime::RejectReason {
            code: "INVALID_ARGUMENT".to_owned(),
            message: String::new(),
        },
    };
    assert_eq!(Seen::of(Some(&rejected)), Seen::Neutral);
    assert_eq!(Seen::of(Some(&RuntimeError::NotFound)), Seen::Neutral);
    let (_clock, s) = world();
    degrade(&s);
    assert!(s.snapshot().degraded);
    assert_eq!(s.observe_write(Seen::of(Some(&rejected))), None);
    assert_eq!(
        s.observe_write(Seen::of(Some(&RuntimeError::NotFound))),
        None
    );
    assert!(s.snapshot().degraded);
}

// V32: enter after 3, `Unavailable` changes nothing, the first validated result leaves
// confirmed; then a quiet exit after 10 min, and one denial does not re-enter.
#[test]
fn v32_extension_auth_state_machine() {
    let (clock, s) = world();
    assert_eq!(s.observe_write(denied("gateway_extension_auth")), None);
    assert_eq!(s.observe_write(denied("gateway_extension_auth")), None);
    let entered = s.observe_write(denied("gateway_extension_auth")).unwrap();
    assert_eq!(entered.kind().as_str(), "runtime_degraded");
    assert!(s.snapshot().degraded && s.blocks_start());
    assert!(
        s.render_metrics()
            .contains("fort_degraded{reason=\"gateway_extension_auth\"} 1")
    );
    let unavailable = Seen::of(Some(&RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    }));
    assert_eq!(s.observe_write(unavailable), None);
    assert!(s.snapshot().degraded);
    let EntryBody::RuntimeRecovered(r) = s.observe_write(Seen::Validated).unwrap() else {
        panic!("expected runtime_recovered");
    };
    assert!(r.confirmed);
    assert!(!s.snapshot().degraded);
    assert!(
        s.render_metrics()
            .contains("fort_degraded{reason=\"gateway_extension_auth\"} 0")
    );

    degrade(&s);
    assert!(s.snapshot().degraded);
    let quiet = Some(Delayed::default());
    assert_eq!(s.quiet_tick(quiet), None, "the quiet clock starts now");
    clock.advance(Duration::from_mins(9));
    assert_eq!(s.quiet_tick(quiet), None);
    clock.advance(Duration::from_mins(1));
    let EntryBody::RuntimeRecovered(r) = s.quiet_tick(quiet).unwrap() else {
        panic!("expected runtime_recovered");
    };
    assert!(!r.confirmed);
    assert_eq!(s.observe_write(denied("gateway_extension_auth")), None);
    assert!(!s.snapshot().degraded, "re-entering needs 3 new denials");
}

// V32: a hold read as ended, its sandbox stopped or gone, no longer delays the quiet exit; an
// unread one still does.
#[test]
fn quiet_exit_skips_ended_holds() {
    let (clock, s) = world();
    degrade(&s);
    let (_, mut o) = converged(hashes(1, 1));
    let rt = runtime(SandboxPhase::Ready);
    o.runtime = Some(SandboxObservation {
        phase: SandboxPhase::Error,
        conditions: vec![condition(CONFIGURATION_READY, CONFIGURATION_PENDING)],
        ..rt.clone()
    });
    s.fill(any_agent(), &mut o);
    assert!(o.extension_auth.held_since.is_some());
    let quiet = Some(Delayed::default());
    o.runtime = None;
    o.readiness = Readiness::Unknown;
    s.fill(any_agent(), &mut o);
    for _ in 0..2 {
        assert_eq!(s.quiet_tick(quiet), None, "an unread hold still delays");
        clock.advance(Duration::from_mins(11));
    }
    o.runtime = Some(SandboxObservation {
        phase: SandboxPhase::Stopped,
        ..rt
    });
    o.readiness = Readiness::Known;
    s.fill(any_agent(), &mut o);
    assert_eq!(s.quiet_tick(quiet), None, "the quiet clock starts now");
    clock.advance(Duration::from_mins(10));
    assert!(matches!(
        s.quiet_tick(quiet),
        Some(EntryBody::RuntimeRecovered(_))
    ));
}

// V35: a hold that has been seen for an hour no longer delays the quiet exit: the state ends
// once, unconfirmed, and nothing ends it a second time.
#[test]
fn quiet_exit_after_60_min_hold_restarts_once() {
    let (clock, s) = world();
    degrade(&s);
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = Some(SandboxObservation {
        phase: SandboxPhase::Error,
        conditions: vec![condition(CONFIGURATION_READY, CONFIGURATION_PENDING)],
        ..runtime(SandboxPhase::Ready)
    });
    s.fill(any_agent(), &mut o);
    assert!(o.extension_auth.held_since.is_some());
    let quiet = Some(Delayed::default());
    for _ in 0..5 {
        clock.advance(Duration::from_mins(11));
        assert_eq!(s.quiet_tick(quiet), None, "a fresh hold still delays");
        s.fill(any_agent(), &mut o);
    }
    clock.advance(Duration::from_mins(11));
    assert_eq!(
        s.quiet_tick(quiet),
        None,
        "the quiet clock starts after the hold"
    );
    clock.advance(Duration::from_mins(11));
    assert!(matches!(
        s.quiet_tick(quiet),
        Some(EntryBody::RuntimeRecovered(r)) if !r.confirmed
    ));
    assert!(!s.snapshot().degraded);
    clock.advance(Duration::from_mins(30));
    assert_eq!(s.quiet_tick(quiet), None, "once");
}

#[test]
fn quiet_exit_waits_for_delayed_work() {
    let (clock, s) = world();
    degrade(&s);
    let busy = Delayed {
        agents_denied: true,
        ops_open: false,
    };
    for _ in 0..3 {
        clock.advance(Duration::from_mins(10));
        assert_eq!(s.quiet_tick(Some(busy)), None);
        assert_eq!(s.quiet_tick(None), None, "an unreadable store is not quiet");
    }
    assert!(s.snapshot().degraded);
}

#[test]
fn reconnects_stamp_the_gateway_view() {
    let (clock, s) = world();
    let mut o = ObservedAgent::default();
    s.fill(any_agent(), &mut o);
    assert_eq!(o.gateway.reconnected_at, None, "nothing was reconnected");
    clock.advance(Duration::from_secs(5));
    s.note_reconnect();
    s.fill(any_agent(), &mut o);
    assert_eq!(o.gateway.reconnected_at, Some(clock.now()));
    // A watcher's hint is a reconnect too, debounced.
    clock.advance(Duration::from_mins(1));
    assert!(s.reconnect_hint());
    assert!(!s.reconnect_hint());
    s.fill(any_agent(), &mut o);
    assert_eq!(o.gateway.reconnected_at, Some(clock.now()));
    clock.advance(Duration::from_secs(11));
    assert!(s.reconnect_hint());
    assert!(
        s.render_metrics()
            .contains("fort_runtime_watch_reconnects_total 2")
    );
}

#[test]
fn restarts_are_remembered_per_outage() {
    let (_, s) = world();
    let id = SandboxId::new("sbx-1").unwrap();
    s.note_restart_after_gateway(&id);
    degrade(&s);
    assert!(
        !s.lock().auth.restarted.contains(&id),
        "a new outage starts with no restart made"
    );
}

// contract: RTM-007 (unknown is never healthy): the status is a projection of the control's
// knowledge, so an unbootstrapped control reads as blocked and unknown.
#[tokio::test]
async fn rtm_007_the_status_projects_the_control_and_unknown_is_not_healthy() {
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(0)));
    let control = RestrictionControl::new(CancellationToken::new());
    let status = RuntimeStatus::new(clock.clone(), control.clone());
    assert_eq!(
        status.snapshot(),
        StatusSnapshot {
            creates_blocked: true,
            ..StatusSnapshot::default()
        }
    );
    let raw = Arc::new(FakeRuntime::new(clock));
    let wrapped = control.wrap_runtime(raw.clone());
    wrapped.info().await.unwrap();
    let s = status.snapshot();
    assert!(s.connected, "the answer is contact");
    assert!(
        !s.governed && s.creates_blocked && !s.global_policy_known,
        "an answered info alone proves no governance and releases nothing"
    );
    raw.set_info(info(false));
    wrapped.info().await.unwrap();
    assert!(status.snapshot().connected && !status.snapshot().governed);
    raw.oob_set_global_policy(true);
    wrapped.global_policy_active().await.unwrap();
    let s = status.snapshot();
    assert!(s.global_policy_active && s.global_policy_known);
}

// SPA-640: a sandbox whose supervisor exited is held like row 17b's, so ten quiet minutes with
// no intercepted write do not end the outage while the gateway's credential may still be
// expired; only an hour of hold does, unconfirmed.
#[test]
fn supervisor_exit_delays_the_quiet_exit() {
    let (clock, s) = world();
    degrade(&s);
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = Some(SandboxObservation {
        phase: SandboxPhase::Error,
        conditions: vec![condition("Ready", SUPERVISOR_EXITED)],
        ..runtime(SandboxPhase::Ready)
    });
    s.fill(any_agent(), &mut o);
    assert!(o.extension_auth.held_since.is_some());
    let quiet = Some(Delayed::default());
    for _ in 0..5 {
        clock.advance(Duration::from_mins(11));
        assert_eq!(s.quiet_tick(quiet), None, "held: still degraded");
        assert!(s.snapshot().degraded);
        s.fill(any_agent(), &mut o);
    }
    clock.advance(Duration::from_mins(11));
    assert_eq!(s.quiet_tick(quiet), None, "the quiet clock starts");
    clock.advance(Duration::from_mins(11));
    assert!(matches!(
        s.quiet_tick(quiet),
        Some(EntryBody::RuntimeRecovered(r)) if !r.confirmed
    ));
}
