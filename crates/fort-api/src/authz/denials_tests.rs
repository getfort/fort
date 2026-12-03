#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use fort_core::identity::{AuthzTarget, Permission, Scope};
use fort_core::ledger::payload::EntryBody;
use fort_core::{MonotonicInstant, TimestampMs};

use super::super::DeferredAuthz;
use super::super::test_support::{BILLING, FakeAuthz, RecordingSink, caller, project};
use super::*;
use crate::error::ApiError;

/// A clock the test moves.
#[derive(Default)]
struct Manual(AtomicI64);

impl Clock for Manual {
    fn now(&self) -> TimestampMs {
        TimestampMs::from_millis(self.0.load(Ordering::SeqCst))
    }
    fn monotonic(&self) -> MonotonicInstant {
        MonotonicInstant(0)
    }
}

fn counts(sink: &RecordingSink) -> Vec<u32> {
    sink.records
        .lock()
        .unwrap()
        .iter()
        .map(|r| match r.body() {
            EntryBody::ApiAccessDenied(d) => {
                assert_eq!(*r.stream(), StreamRef::System);
                assert_eq!(d.permission, "agents:read");
                d.count
            }
            other => panic!("unexpected {other:?}"),
        })
        .collect()
}

#[test]
fn authz_denials_ledgered_and_counted() {
    let sink = Arc::new(RecordingSink::default());
    let clock = Arc::new(Manual::default());
    let metrics = Arc::new(ApiMetrics::new("0", "v0.1.5", TimestampMs::from_millis(0)));
    let log = DenialLog::new(sink.clone(), clock.clone(), 10, metrics.clone());
    let who = caller(1);
    for _ in 0..12 {
        log.record(
            &who,
            "AgentService.GetAgent",
            Permission::AgentsRead,
            "project:x",
        );
    }
    assert_eq!(counts(&sink), vec![1; 10], "the first 10 individually");
    log.flush();
    assert_eq!(counts(&sink).len(), 10, "the window is still open");
    clock.0.store(60_000, Ordering::SeqCst);
    log.flush();
    assert_eq!(
        counts(&sink),
        [vec![1; 10], vec![2]].concat(),
        "then one summary of 2"
    );
    assert_eq!(
        metrics.denied_count(Permission::AgentsRead),
        12,
        "every denial is counted"
    );
    let EntryBody::ApiAccessDenied(d) = sink.records.lock().unwrap()[0].body().clone() else {
        panic!()
    };
    assert_eq!(
        d.actor,
        ActorRef::principal("01JB8Z5Q3W4X6Y7Z8A9BCDEFG1".parse().unwrap())
    );
    assert_eq!(d.rpc, "AgentService.GetAgent");
    // A failing ledger changes nothing about the (already refused) request.
    *sink.fail.lock().unwrap() = true;
    log.record(
        &who,
        "AgentService.GetAgent",
        Permission::AgentsRead,
        "project:x",
    );
    assert_eq!(metrics.denied_count(Permission::AgentsRead), 13);
}

#[test]
fn authz_denials_ledgered_and_counted_through_require_all() {
    let sink = Arc::new(RecordingSink::default());
    let metrics = Arc::new(ApiMetrics::new("0", "v0.1.5", TimestampMs::from_millis(0)));
    let log = Arc::new(DenialLog::new(
        sink.clone(),
        Arc::new(Manual::default()),
        10,
        metrics.clone(),
    ));
    let authz = Arc::new(FakeAuthz::default());
    authz.grant(1, Permission::PolicyApply, Scope::Project(project(BILLING)));
    let guard = DeferredAuthz::new(
        Arc::new(caller(1)),
        authz.clone(),
        log.clone(),
        "PolicyService.ApplyBundle".into(),
    );
    let sre: fort_core::ProjectId = super::super::test_support::SRE.parse().unwrap();
    let reqs = [
        (
            Permission::PolicyApply,
            AuthzTarget::Project(project(BILLING)),
            "project billing".to_owned(),
        ),
        (
            Permission::PolicyApply,
            AuthzTarget::Project(sre),
            "project sre".to_owned(),
        ),
        (
            Permission::AgentsCreate,
            AuthzTarget::Project(sre),
            "agent sre/a".to_owned(),
        ),
    ];
    let Err(ApiError::Forbidden(missing)) = guard.clone().require_all(&reqs) else {
        panic!("not refused")
    };
    assert_eq!(missing.len(), 2, "every missing pair, in one refusal");
    assert_eq!(missing[0].scope, format!("project:{sre}"));
    assert_eq!(
        metrics.denied_count(Permission::PolicyApply)
            + metrics.denied_count(Permission::AgentsCreate),
        2
    );
    assert_eq!(
        sink.records.lock().unwrap().len(),
        2,
        "two api_access_denied entries"
    );
    assert!(guard.clone().require_all(&reqs[..1]).is_ok());
    assert_eq!(guard.require_all(&[]).unwrap_err(), ApiError::Internal);
}

#[test]
fn require_any_passes_on_one_pair_and_lists_all_otherwise() {
    let sink = Arc::new(RecordingSink::default());
    let metrics = Arc::new(ApiMetrics::new("0", "v0.1.5", TimestampMs::from_millis(0)));
    let log = Arc::new(DenialLog::new(
        sink.clone(),
        Arc::new(Manual::default()),
        10,
        metrics.clone(),
    ));
    let authz = Arc::new(FakeAuthz::default());
    authz.grant(1, Permission::PolicyApply, Scope::Project(project(BILLING)));
    let guard = |n| {
        DeferredAuthz::new(
            Arc::new(caller(n)),
            authz.clone(),
            log.clone(),
            "PolicyService.ApplyBundle".into(),
        )
    };
    let sre: fort_core::ProjectId = super::super::test_support::SRE.parse().unwrap();
    let reqs = [
        (
            Permission::PolicyApply,
            AuthzTarget::System,
            "bundle".to_owned(),
        ),
        (
            Permission::PolicyApply,
            AuthzTarget::Project(sre),
            "project sre".to_owned(),
        ),
        (
            Permission::PolicyApply,
            AuthzTarget::Project(project(BILLING)),
            "project billing".to_owned(),
        ),
    ];
    assert!(
        guard(1).require_any(&reqs).is_ok(),
        "one held pair is enough"
    );
    assert!(
        sink.records.lock().unwrap().is_empty(),
        "a pass records nothing"
    );
    let Err(ApiError::Forbidden(missing)) = guard(1).require_any(&reqs[..2]) else {
        panic!("not refused")
    };
    assert_eq!(missing.len(), 2, "every pair, in one refusal");
    assert_eq!(missing[0].scope, "global");
    assert_eq!(metrics.denied_count(Permission::PolicyApply), 2);
    assert_eq!(sink.records.lock().unwrap().len(), 2);
    assert!(guard(2).require_any(&reqs).is_err(), "no binding, no pass");
    assert_eq!(guard(1).require_any(&[]).unwrap_err(), ApiError::Internal);
}

// The last flush at shutdown writes the open window's suppressed denials too, so stopping
// within a window loses none of them; afterwards there is nothing left to write.
#[test]
fn flush_all_writes_open_windows() {
    let sink = Arc::new(RecordingSink::default());
    let clock = Arc::new(Manual::default());
    let metrics = Arc::new(ApiMetrics::new("0", "v0.1.5", TimestampMs::from_millis(0)));
    let log = DenialLog::new(sink.clone(), clock, 10, metrics);
    let who = caller(1);
    for _ in 0..13 {
        log.record(
            &who,
            "AgentService.GetAgent",
            Permission::AgentsRead,
            "project:x",
        );
    }
    log.flush();
    assert_eq!(counts(&sink).len(), 10, "flush leaves an open window alone");
    log.flush_all();
    assert_eq!(
        counts(&sink),
        [vec![1; 10], vec![3]].concat(),
        "one summary of 3"
    );
    log.flush_all();
    assert_eq!(counts(&sink).len(), 11, "nothing written twice");
}

// spawn_denial_flush, cancelled (shutdown step 5), writes the open window's summary before
// it ends.
#[tokio::test]
async fn denial_flush_task_writes_open_window_at_shutdown() {
    let sink = Arc::new(RecordingSink::default());
    let clock = Arc::new(Manual::default());
    let metrics = Arc::new(ApiMetrics::new("0", "v0.1.5", TimestampMs::from_millis(0)));
    let log = Arc::new(DenialLog::new(sink.clone(), clock, 1, metrics));
    let who = caller(1);
    for _ in 0..3 {
        log.record(
            &who,
            "AgentService.GetAgent",
            Permission::AgentsRead,
            "project:x",
        );
    }
    let stop = tokio_util::sync::CancellationToken::new();
    let task = crate::server::denial_flush(log, stop.clone());
    stop.cancel();
    task.await.unwrap();
    assert_eq!(counts(&sink), vec![1, 2], "the suppressed 2 are written");
}
