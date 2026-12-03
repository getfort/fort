#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use fort_core::TimestampMs;
use tonic::Status;

use super::*;

fn hub(buffer: usize, heartbeat: Duration) -> WatchHub<u32> {
    let metrics = Arc::new(ApiMetrics::new("0", "v0.1.5", TimestampMs::from_millis(0)));
    WatchHub::new(buffer, heartbeat, "WatchAgents", metrics)
}

fn all() -> Arc<dyn Fn(&u32) -> bool + Send + Sync> {
    Arc::new(|_| true)
}

fn snapshot(items: Vec<u32>) -> std::future::Ready<Result<Vec<u32>, ApiError>> {
    std::future::ready(Ok(items))
}

#[tokio::test]
async fn api_008_slow_consumer() {
    // contract: API-008 (a consumer that falls behind is disconnected; producers never block)
    let h = hub(4, Duration::from_secs(15));
    let mut s = h.subscribe("", snapshot(vec![1, 2]), all()).await.unwrap();
    for i in 0..10 {
        h.publish(100 + i);
    }
    assert_eq!(s.next().await, Some(Ok(WatchItem::Snapshot(1))));
    assert_eq!(s.next().await, Some(Ok(WatchItem::Snapshot(2))));
    assert!(matches!(
        s.next().await,
        Some(Ok(WatchItem::SnapshotEnd { .. }))
    ));
    assert_eq!(s.next().await, Some(Err(ApiError::SlowConsumer)));
    assert_eq!(s.next().await, None, "closed after the error");
    assert_eq!(
        Status::from(ApiError::SlowConsumer).code(),
        tonic::Code::ResourceExhausted
    );
}

#[tokio::test]
async fn api_008_update_during_snapshot() {
    // contract: API-008 (no update published while the snapshot is read is lost)
    let h = hub(16, Duration::from_secs(15));
    let reading = async {
        h.publish(7);
        Ok(vec![1])
    };
    let mut s = h.subscribe("", reading, all()).await.unwrap();
    assert_eq!(s.next().await, Some(Ok(WatchItem::Snapshot(1))));
    assert!(matches!(
        s.next().await,
        Some(Ok(WatchItem::SnapshotEnd { .. }))
    ));
    assert!(matches!(
        s.next().await,
        Some(Ok(WatchItem::Delta { item: 7, .. }))
    ));
}

#[tokio::test(start_paused = true)]
async fn api_008_snapshot_deltas_heartbeat() {
    // contract: API-008 (snapshot, snapshot_end, deltas, a heartbeat at least every 15 s)
    let h = hub(4, Duration::from_mins(1));
    let only_odd: Arc<dyn Fn(&u32) -> bool + Send + Sync> = Arc::new(|n| n % 2 == 1);
    let mut s = h
        .subscribe("", snapshot(vec![1, 2, 3]), only_odd)
        .await
        .unwrap();
    assert_eq!(s.next().await, Some(Ok(WatchItem::Snapshot(1))));
    assert_eq!(s.next().await, Some(Ok(WatchItem::Snapshot(3))));
    assert!(matches!(
        s.next().await,
        Some(Ok(WatchItem::SnapshotEnd { .. }))
    ));
    h.publish(4);
    h.publish(5);
    let Some(Ok(WatchItem::Delta { item: 5, resume })) = s.next().await else {
        panic!("the filtered delta");
    };
    // 60 s configured, 15 s served.
    let start = tokio::time::Instant::now();
    assert_eq!(s.next().await, Some(Ok(WatchItem::Heartbeat)));
    assert_eq!(start.elapsed(), Duration::from_secs(15));
    // Resume within the ring: deltas only, no snapshot.
    h.publish(7);
    let never = async { panic!("no snapshot on a valid resume") };
    let mut r = h.subscribe(&resume, never, all()).await.unwrap();
    assert!(matches!(
        r.next().await,
        Some(Ok(WatchItem::Delta { item: 7, .. }))
    ));
    h.rescope();
    assert_eq!(r.next().await, Some(Ok(WatchItem::Rescope)));
    // A token from another boot, or older than the ring: a full snapshot.
    let other = hub(4, Duration::from_secs(15)).boot;
    for old in [
        crate::watch::resume_token(other, 1),
        crate::watch::resume_token(h.boot, 0),
    ] {
        for i in 0..5 {
            h.publish(200 + i);
        }
        let mut f = h.subscribe(&old, snapshot(vec![9]), all()).await.unwrap();
        assert_eq!(f.next().await, Some(Ok(WatchItem::Snapshot(9))), "{old}");
    }
}

#[tokio::test]
async fn a_token_from_before_a_rescope_gets_a_fresh_snapshot() {
    // contract: API-008 (authorisation is re-evaluated on a role or binding change: a subscriber
    // that resumes after one is re-filtered from a full snapshot, never from old deltas)
    let h = hub(16, Duration::from_secs(15));
    let mut s = h.subscribe("", snapshot(vec![1]), all()).await.unwrap();
    assert_eq!(s.next().await, Some(Ok(WatchItem::Snapshot(1))));
    let Some(Ok(WatchItem::SnapshotEnd { resume: before })) = s.next().await else {
        panic!("snapshot end");
    };
    drop(s);
    h.rescope();
    let mut again = h
        .subscribe(&before, snapshot(vec![1, 2]), all())
        .await
        .unwrap();
    assert_eq!(again.next().await, Some(Ok(WatchItem::Snapshot(1))));
    assert_eq!(again.next().await, Some(Ok(WatchItem::Snapshot(2))));
    // A token issued after the change still resumes without a snapshot.
    let Some(Ok(WatchItem::SnapshotEnd { resume: after })) = again.next().await else {
        panic!("snapshot end");
    };
    h.publish(3);
    let never = async { panic!("no snapshot for a post-change token") };
    let mut r = h.subscribe(&after, never, all()).await.unwrap();
    assert!(matches!(
        r.next().await,
        Some(Ok(WatchItem::Delta { item: 3, .. }))
    ));
}

#[tokio::test]
async fn a_rescope_during_the_snapshot_comes_before_its_rows() {
    // contract: API-008 (rows read while the caller's scope changed are filtered with the new
    // scope: the Rescope is yielded first, then the rows under the filter set in response)
    let h = Arc::new(hub(16, Duration::from_secs(15)));
    let during = {
        let h = h.clone();
        async move {
            h.rescope();
            Ok(vec![1, 2])
        }
    };
    let mut s = h.subscribe("", during, all()).await.unwrap();
    assert_eq!(s.next().await, Some(Ok(WatchItem::Rescope)));
    s.set_visible(Arc::new(|n| *n == 2));
    assert_eq!(s.next().await, Some(Ok(WatchItem::Snapshot(2))));
    assert!(matches!(
        s.next().await,
        Some(Ok(WatchItem::SnapshotEnd { .. }))
    ));
}
