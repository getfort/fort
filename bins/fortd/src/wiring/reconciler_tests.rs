// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use fort_api::{ApplyTrigger, RuntimeStatusSource};
use fort_core::runtime::{ReconcileTrigger, RuntimeError};
use fort_core::{AgentId, TimestampMs};
use fort_reconciler::RuntimeStatus;
use fort_reconciler::control::RestrictionControl;
use fort_testkit::{FakeRuntime, RuntimeMethod, TestClock};
use tokio_util::sync::CancellationToken;

use super::{Deferred, StatusMetrics, StatusSource, UNREACHABLE};

#[test]
fn deferred_trigger_drops_before_set() {
    // Before the reconciler is spawned, a kick is dropped without effect; `spawn` then queues
    // every key once (§1a), which the in-process restart tests cover end to end.
    let d = Deferred::default();
    ReconcileTrigger::enqueue(&d, AgentId::from_ulid(ulid::Ulid::from_parts(1, 1)));
    ApplyTrigger::enqueue_all(&d);
    assert!(d.0.get().is_none());
}

fn status_world() -> (
    Arc<FakeRuntime>,
    Arc<RestrictionControl>,
    Arc<RuntimeStatus>,
) {
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_000)));
    let control = RestrictionControl::new(CancellationToken::new());
    let status = RuntimeStatus::new(clock.clone(), control.clone());
    (Arc::new(FakeRuntime::new(clock)), control, status)
}

#[tokio::test]
async fn status_source_reports_unknown_as_unreachable_and_contact_as_connected() {
    // Unknown is never connected; the error is the fixed text, never a failure's own.
    let (raw, control, status) = status_world();
    let source = StatusSource(status);
    let s = source.status();
    assert!(!s.connected && s.last_contact.is_none());
    assert_eq!(s.last_error.as_deref(), Some(UNREACHABLE));
    let wrapped = control.wrap_runtime(raw.clone());
    wrapped.info().await.unwrap();
    let s = source.status();
    assert!(s.connected && s.last_error.is_none());
    assert!(!s.global_policy_active);
    let err = RuntimeError::Unavailable {
        retry_after: Duration::from_secs(1),
    };
    raw.fail_next(RuntimeMethod::Info, err, 1);
    assert!(wrapped.info().await.is_err());
    let s = source.status();
    assert!(!s.connected);
    assert_eq!(s.last_error.as_deref(), Some(UNREACHABLE));
    raw.oob_set_global_policy(true);
    wrapped.info().await.unwrap();
    wrapped.global_policy_active().await.unwrap();
    assert!(source.status().global_policy_active);
}

#[tokio::test]
async fn runtime_status_gauges_render_on_the_metrics_page() {
    use fort_api::MetricsSource as _;
    let (raw, control, status) = status_world();
    let wrapped = control.wrap_runtime(raw);
    wrapped.info().await.unwrap();
    let text = StatusMetrics(status).render();
    assert!(text.contains("fort_runtime_connected 1"), "{text}");
    assert!(text.contains("fort_runtime_governed 0"), "{text}");
    assert!(
        text.contains("fort_degraded{reason=\"gateway_extension_auth\"} 0"),
        "{text}"
    );
}

// contract: OPS-012 (the allowance the watchdog measures a lease against is observable)
#[test]
fn reconciler_lease_allowance_gauge() {
    use fort_api::MetricsSource as _;
    let text = super::AllowanceMetric(Duration::from_mins(30)).render();
    assert_eq!(text, "fort_reconciler_lease_allowance_seconds 1800\n");
}
