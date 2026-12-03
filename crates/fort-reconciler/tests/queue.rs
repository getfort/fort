//! The keyed queue and backoff (design/06 §3.7–§3.8), on paused tokio time.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

use std::time::Duration;

use fort_core::AgentId;
use fort_reconciler::QueueKey;
use fort_reconciler::backoff::Backoff;
use fort_reconciler::queue::KeyedQueue;
use tokio::time::Instant;

fn key(n: u128) -> QueueKey {
    QueueKey::Agent(AgentId::from_ulid(ulid::Ulid::from_parts(1, n)))
}

#[tokio::test(start_paused = true)]
async fn state_queue_dedups_and_backs_off() {
    let q = KeyedQueue::default();
    let now = Instant::now();
    for _ in 0..3 {
        q.push(key(1), now);
    }
    assert_eq!(q.queued(), 1, "de-duplicated");
    let lease = q.next().await.unwrap();
    q.push(key(1), Instant::now());
    let second = tokio::time::timeout(Duration::from_millis(10), q.next()).await;
    assert!(second.is_err(), "one worker per key");
    q.finish(lease, Some(Instant::now() + Duration::from_secs(5)));
    let started = Instant::now();
    let again = q.next().await.unwrap();
    assert_eq!(again.key, key(1));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "an event queued meanwhile is not delayed"
    );
}

#[tokio::test(start_paused = true)]
async fn state_queue_resync_respects_backoff() {
    // A key failed with a 40 s retry: a resync at 30 s waits for it, an event (a stop) does not.
    let q = KeyedQueue::default();
    q.push(key(2), Instant::now());
    let lease = q.next().await.unwrap();
    q.finish(lease, Some(Instant::now() + Duration::from_secs(40)));
    tokio::time::advance(Duration::from_secs(30)).await;
    q.push_resync(key(2), Instant::now());
    let early = tokio::time::timeout(Duration::from_secs(5), q.next()).await;
    assert!(early.is_err(), "resync does not cut the backoff short");
    q.push(key(2), Instant::now());
    let now = tokio::time::timeout(Duration::from_millis(10), q.next()).await;
    assert!(now.is_ok(), "an event does");
}

#[tokio::test(start_paused = true)]
async fn state_queue_resync_during_work_waits_for_the_new_backoff() {
    let q = KeyedQueue::default();
    q.push(key(3), Instant::now());
    let lease = q.next().await.unwrap();
    q.push_resync(key(3), Instant::now()); // a resync tick while the attempt runs
    q.finish(lease, Some(Instant::now() + Duration::from_secs(40))); // which then fails
    let early = tokio::time::timeout(Duration::from_secs(30), q.next()).await;
    assert!(
        early.is_err(),
        "the resync queued during work honours the new floor"
    );
}

#[tokio::test(start_paused = true)]
async fn stp_006_lease_now_waits_for_the_pass_and_goes_ahead_of_the_pool() {
    // contract: STP-006
    let q = std::sync::Arc::new(KeyedQueue::default());
    q.push(key(4), Instant::now());
    let lease = q.next().await.unwrap();
    let token = q.token(&lease);
    // The stop cancels the pass in flight; the dispatcher's lease waits for it to end.
    q.cancel(key(4));
    assert!(token.is_cancelled());
    let q2 = std::sync::Arc::clone(&q);
    let now = tokio::spawn(async move { q2.lease_now(key(4)).await });
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!now.is_finished(), "one pass per key");
    // An event queued meanwhile is due, but the pool leaves the key to `lease_now`.
    q.push(key(4), Instant::now());
    q.finish(lease, None);
    let follow_up = now.await.unwrap().unwrap();
    assert_eq!(follow_up.key, key(4));
    assert!(!q.token(&follow_up).is_cancelled(), "a fresh token");
    assert_eq!(q.queued(), 0, "its queued entry is taken with it");
    let pool = tokio::time::timeout(Duration::from_millis(10), q.next()).await;
    assert!(pool.is_err());
    q.finish(follow_up, None);
}

#[test]
fn state_backoff_bounds() {
    let b = Backoff {
        initial: Duration::from_secs(5),
        max: Duration::from_mins(5),
        jitter: 0.2,
    };
    let mid: Vec<u64> = (1..=8).map(|n| b.delay(n, 0.5).as_secs()).collect();
    assert_eq!(mid, [5, 10, 20, 40, 80, 160, 300, 300]);
    assert_eq!(b.delay(1, 0.0), Duration::from_secs(4), "-20 %");
    assert_eq!(b.delay(1, 1.0), Duration::from_secs(6), "+20 %");
    assert_eq!(b.delay(u32::MAX, 0.5), Duration::from_mins(5), "saturates");
}
