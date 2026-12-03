//! M08h2 gate 3 round 5: the recovery of a lost stop survives a cancelled retry, and a retry
//! queued behind another re-reads the request record under the lock.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use super::agent_control_tests::{engage_fails, released_all, stop_all_as};
use super::apply_tests::{eventually, key};
use super::test_control::{Control, control, reboot};

/// A `StopAll(r)` that never persisted, its record kept, and fortd restarted: the stop is lost.
async fn lost_stop_all(r: &str) -> Control {
    let c = control().await;
    engage_fails(&c, true);
    assert!(!stop_all_as(&c, r).await.persisted);
    let c = reboot(&c).await;
    assert_eq!(c.stops.snapshot().unwrap().global, None, "lost");
    c
}

/// Holds the next stop-row write until the returned notify fires.
fn hold_engage(c: &Control) -> Arc<Notify> {
    let hold = Arc::new(Notify::new());
    *c.stop_repo.engage_hold.lock().unwrap() = Some(hold.clone());
    hold
}

fn free_engage(c: &Control, hold: &Notify) {
    *c.stop_repo.engage_hold.lock().unwrap() = None;
    hold.notify_waiters();
}

// contract: API-007
#[tokio::test]
async fn api_007_recovery_survives_cancellation() {
    // contract: API-007
    // A retry recovering the lost stop is cancelled while the replacement persists; the
    // replacement is still recorded under r, so after its release a retry stops nothing.
    let r = key();
    let c = lost_stop_all(&r).await;
    let hold = hold_engage(&c);
    let started = c.stop_repo.engage_started.notified();
    let call = tokio::time::timeout(Duration::from_millis(500), stop_all_as(&c, &r));
    let ((), cancelled) = tokio::join!(started, call);
    assert!(cancelled.is_err(), "the client gave up during the recovery");
    free_engage(&c, &hold);
    let before = c.row(&r).await.unwrap().result_json;
    eventually(|| c.stops.snapshot().unwrap().global.is_some()).await;
    for _ in 0..100 {
        if c.row(&r).await.unwrap().result_json != before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_ne!(
        c.row(&r).await.unwrap().result_json,
        before,
        "replacement recorded"
    );
    assert_eq!(released_all(&c).await, 1);
    assert!(stop_all_as(&c, &r).await.persisted);
    assert_eq!(
        c.stops.snapshot().unwrap().global,
        None,
        "the release stands"
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_queued_retry_rereads_the_record() {
    // contract: API-007
    // Retry A recovers S0 into S1 under the lock; a ReleaseAll queues next; retry B read S0 before
    // A recorded S1 and queues behind the release. B re-reads the record under the lock, finds
    // S1's (released) row, and engages nothing.
    let r = key();
    let c = lost_stop_all(&r).await;
    let hold = hold_engage(&c);
    let started = c.stop_repo.engage_started.notified();
    let a = stop_all_as(&c, &r);
    let rest = async {
        started.await;
        let release = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            released_all(&c).await
        };
        let b = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            stop_all_as(&c, &r).await
        };
        let free = async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            free_engage(&c, &hold);
        };
        tokio::join!(release, b, free)
    };
    let (first, (released, second, ())) = tokio::join!(a, rest);
    assert!(first.persisted);
    assert_eq!(released, 1, "the release removed A's replacement");
    assert_eq!(second.stop_id, first.stop_id, "B answers A's record");
    assert_eq!(
        c.stops.snapshot().unwrap().global,
        None,
        "nothing engaged again"
    );
}

// contract: STP-009
#[tokio::test]
async fn stp_009_recovered_stop_keeps_the_request_reason() {
    // contract: STP-009
    // Gate 3 round 8 on #166: a StopAll with a reason never persisted, and fortd restarted. The
    // retry re-engages it, and the replacement stop's row carries the request's reason.
    use fort_proto::v1::{StopAllRequest, StopAllResponse};
    use fort_store::repos::StopRepo as _;

    use super::test_control::STOP_ALL;

    let r = key();
    let req = StopAllRequest {
        reason: "maintenance window".into(),
        request_id: r.clone(),
    };
    let c = control().await;
    engage_fails(&c, true);
    let first: StopAllResponse = c.call(1, STOP_ALL, &req).await.unwrap();
    assert!(!first.persisted);
    let c = reboot(&c).await;
    let again: StopAllResponse = c.call(1, STOP_ALL, &req).await.unwrap();
    assert!(again.persisted);
    let rows = c.w.store.load_active().await.unwrap();
    let reasons: Vec<_> = rows
        .iter()
        .map(|s| s.reason.as_ref().map(|r| r.as_str().to_owned()))
        .collect();
    assert_eq!(reasons, [Some("maintenance window".to_owned())]);
}
