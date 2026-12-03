//! TLH-006 hardening: the replay cache cannot be rewound by a clock step or a restart
//! (design/10 §3.7). Worlds start their relay at `start_ms`, before the stamps they send.

use std::sync::atomic::{AtomicUsize, Ordering};

use fort_core::Clock as _;
use fort_core::ledger_payload::{EntryBody, RelayRejection};
use tokio_util::sync::CancellationToken;

use super::super::RelayState;
use super::*;

const OK: StatusCode = StatusCode::OK;

fn ms(secs: i64) -> TimestampMs {
    TimestampMs::from_millis(secs * 1000)
}

async fn answer(w: &World, h: &str) -> (StatusCode, Bytes) {
    let (s, _, b) = w
        .send(post("/tools/ops/mcp", Some(h), BODY.as_bytes()))
        .await;
    (s, b)
}

/// A stamp dated `ts`, sent at the world's current wall clock.
async fn stamped(w: &World, did: u128, ts: i64) -> (StatusCode, Bytes) {
    answer(w, &w.stamp(did, ts)).await
}

fn marks(w: &World) -> String {
    std::fs::read_to_string(w.state.file()).unwrap()
}

fn restarted(w: &World, start: i64, now: i64, future_secs: u64) -> Opts {
    Opts {
        state: Some(w.state.clone()),
        start_ms: start * 1000,
        now_ms: now * 1000,
        future_secs,
        ..Opts::default()
    }
}

fn stale_rejections(w: &World) -> usize {
    // One record per interval: move past the window, then flush.
    w.clock
        .set_wall(TimestampMs::from_millis(w.clock.now().as_millis() + 2_000));
    w.relay.rejections.flush(w.clock.now());
    w.ledger
        .records()
        .iter()
        .filter(|r| {
            matches!(r.body(), EntryBody::RelayRejected(x) if x.reason == RelayRejection::AttestStale)
        })
        .count()
}

// contract: TLH-006 (a clock stepped forward past the expiry, a sweep, and a step back cannot
// make a used stamp acceptable again)
#[tokio::test]
async fn tlh_006_rollback_after_eviction_refused() {
    let w = World::new().await;
    let first = w.stamp(1, TS);
    assert_eq!(answer(&w, &first).await.0, OK);
    // Both clocks pass the wall expiry and the monotonic hold; the next request's sweep evicts
    // the first id.
    w.clock.advance(Duration::from_secs(100));
    assert_eq!(stamped(&w, 2, TS + 100).await.0, OK);
    // The wall clock steps back inside the first stamp's window.
    w.clock.set_wall(ms(TS + 1));
    assert_eq!(answer(&w, &first).await, err(RelayError::AttestStale));
    assert_eq!(w.tool.hits(), 2, "nothing forwarded for the replay");
}

// contract: TLH-006 (nothing evicts an id between another request's freshness check and its
// lookup: one lock)
#[tokio::test]
async fn tlh_006_pause_evict_replay_refused() {
    let w = World::new().await;
    let first = w.stamp(1, TS);
    assert_eq!(answer(&w, &first).await.0, OK);
    w.clock.advance(Duration::from_secs(29));
    let (reached, go) = w.relay.replay.pause_before_lookup();
    // A, a replay of the first id, passes its freshness check and pauses before its lookup.
    let mut a = Box::pin(answer(&w, &first));
    tokio::select! {
        r = &mut a => panic!("A answered before the pause: {r:?}"),
        () = reached.notified() => {}
    }
    // The clocks pass the id's eviction; B arrives and must wait for the lock.
    w.clock.advance(Duration::from_secs(30));
    let mut b = Box::pin(stamped(&w, 2, TS + 59));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut b)
            .await
            .is_err(),
        "B waits while A holds the lock"
    );
    go.notify_one();
    assert_eq!(a.await, err(RelayError::AttestReplay));
    assert_eq!(b.await.0, OK, "B runs its sweep only after A");
}

// contract: TLH-006 (the lower bound of freshness is the high-water mark, the upper bound the
// real wall clock)
#[tokio::test]
async fn tlh_006_upper_bound_uses_the_wall_clock() {
    let w = World::new().await;
    w.clock.set_wall(ms(TS + 10));
    assert_eq!(stamped(&w, 1, TS + 10).await.0, OK);
    // The wall clock reads TS again, the mark is TS + 10.
    w.clock.set_wall(ms(TS));
    assert_eq!(
        stamped(&w, 2, TS + 10).await,
        err(RelayError::AttestStale),
        "dated beyond the wall clock + 5"
    );
    assert_eq!(stamped(&w, 3, TS + 5).await.0, OK);
}

// contract: TLH-006 (a wall clock stepped back is absorbed up to max_skew_past, then refused
// until it catches up)
#[tokio::test]
async fn tlh_006_fresh_calls_refused_until_clock_catches_up() {
    let w = World::new().await;
    w.clock.set_wall(ms(TS + 100));
    assert_eq!(stamped(&w, 1, TS + 100).await.0, OK);
    w.clock.set_wall(ms(TS + 10)); // 90 s behind the mark
    assert_eq!(stamped(&w, 2, TS + 10).await, err(RelayError::AttestStale));
    w.clock.set_wall(ms(TS + 90)); // 10 s behind: absorbed
    assert_eq!(stamped(&w, 3, TS + 90).await.0, OK);
    w.clock.set_wall(ms(TS + 101)); // caught up
    assert_eq!(stamped(&w, 4, TS + 101).await.0, OK);
}

// contract: TLH-006 (nothing at or below the start guard is accepted)
#[tokio::test]
async fn tlh_006_start_guard_refuses_first_seconds() {
    let w = World::with(Opts {
        start_ms: TS * 1000,
        ..Opts::default()
    })
    .await;
    for (did, ts) in [(1, TS), (2, TS + 5)] {
        assert_eq!(stamped(&w, did, ts).await, err(RelayError::AttestStale));
    }
    w.clock.set_wall(ms(TS + 6));
    assert_eq!(stamped(&w, 3, TS + 6).await.0, OK);
    assert_eq!(w.tool.hits(), 1);
}

// contract: TLH-006 (a stamp dated up to max_skew_future ahead, accepted before a restart, is
// refused after it)
#[tokio::test]
async fn tlh_006_restart_refuses_future_dated_stamp() {
    let first = World::new().await;
    let h = first.stamp(1, TS + 5); // the furthest the window accepts
    assert_eq!(answer(&first, &h).await.0, OK);
    // fortd restarts in the same second.
    let second = World::with(restarted(&first, TS, TS, 5)).await;
    assert_eq!(answer(&second, &h).await, err(RelayError::AttestStale));
    assert_eq!(second.tool.hits(), 0, "nothing forwarded for the replay");
    assert_eq!(stale_rejections(&second), 1, "counted in relay_rejected");
}

// contract: TLH-006 (the reserved horizon holds whatever the next process's skew is)
#[tokio::test]
async fn tlh_006_restart_with_lowered_skew_refused() {
    let first = World::with(Opts {
        start_ms: (TS - 10) * 1000,
        ..Opts::default()
    })
    .await;
    let h = first.stamp(1, TS + 5); // skew 5: accepted at TS
    assert_eq!(answer(&first, &h).await.0, OK);
    // Restart one second later with `max_skew_future = 0`, then replay at the stamp's time.
    let second = World::with(restarted(&first, TS + 1, TS + 5, 0)).await;
    assert_eq!(answer(&second, &h).await, err(RelayError::AttestStale));
    assert_eq!(second.tool.hits(), 0);
}

// contract: TLH-006 (a restart combined with a backward wall step)
#[tokio::test]
async fn tlh_006_restart_after_backward_step_refused() {
    let first = World::new().await;
    let h = first.stamp(1, TS);
    assert_eq!(answer(&first, &h).await.0, OK);
    // Restart with the wall clock ten seconds back, replay five seconds back.
    let second = World::with(restarted(&first, TS - 10, TS - 5, 5)).await;
    assert_eq!(answer(&second, &h).await, err(RelayError::AttestStale));
    assert_eq!(second.tool.hits(), 0);
}

// contract: TLH-006 (the horizon is durable before a stamp above it is accepted, and only then)
#[tokio::test]
async fn tlh_006_horizon_written_before_accept() {
    let w = World::new().await;
    assert_eq!(marks(&w), format!("v1 {} 0\n", (TS - 60) * 1000));
    assert_eq!(stamped(&w, 1, TS).await.0, OK);
    let first = format!("v1 {} {}\n", TS * 1000, TS + 2);
    assert_eq!(
        marks(&w),
        first,
        "R = ts + 2 is on disk when the answer is sent"
    );
    // ts <= R and the wall mark has not advanced by 1 s: nothing is written.
    assert_eq!(stamped(&w, 2, TS + 1).await.0, OK);
    assert_eq!(marks(&w), first);
    // The wall mark advanced by 1 s: rewritten, R unchanged.
    w.clock.set_wall(ms(TS + 1));
    assert_eq!(stamped(&w, 3, TS + 1).await.0, OK);
    let second = format!("v1 {} {}\n", (TS + 1) * 1000, TS + 2);
    assert_eq!(marks(&w), second);
    w.clock
        .set_wall(TimestampMs::from_millis((TS + 1) * 1000 + 500));
    assert_eq!(stamped(&w, 4, TS + 1).await.0, OK);
    assert_eq!(marks(&w), second, "not rewritten for a smaller advance");
    // With the marks unwritable, a stamp above R is refused and not admitted.
    std::fs::remove_file(w.state.file()).unwrap();
    std::fs::create_dir(w.state.file()).unwrap();
    w.clock.set_wall(ms(TS + 10));
    let h = w.stamp(5, TS + 10);
    let hits = w.tool.hits();
    assert_eq!(answer(&w, &h).await, err(RelayError::Busy));
    assert_eq!(w.tool.hits(), hits);
    std::fs::remove_dir(w.state.file()).unwrap();
    assert_eq!(
        answer(&w, &h).await.0,
        OK,
        "accepted once after the fix, not refused as a replay"
    );
}

// contract: TLH-006 (a cancelled writer cannot lower the horizon a newer one wrote)
#[tokio::test]
async fn tlh_006_cancelled_writer_cannot_lower_the_horizon() {
    let w = World::new().await;
    // A (ts TS + 5, so R = TS + 7): its writer pauses before it takes the writer's mutex.
    let mut pause = w.relay.replay.store().pause_next_write();
    let a = w.stamp(1, TS + 5);
    let mut call = Box::pin(answer(&w, &a));
    tokio::select! {
        r = &mut call => panic!("A answered before its writer stopped: {r:?}"),
        r = &mut pause.reached => r.unwrap(),
    }
    drop(call); // A's caller is cancelled; the lock is free, the writer still waits
    // B (ts TS + 100) is admitted and writes R = TS + 102.
    w.clock.advance(Duration::from_secs(100));
    assert_eq!(answer(&w, &w.stamp(2, TS + 100)).await.0, OK);
    let b = w.stamp(2, TS + 100);
    let newer = format!("v1 {} {}\n", (TS + 100) * 1000, TS + 102);
    assert_eq!(marks(&w), newer);
    // A's writer is released and finishes: it must leave the newer marks.
    pause.go.send(()).unwrap();
    pause.done.await.unwrap(); // the late writer has finished
    assert_eq!(marks(&w), newer, "a late writer cannot lower the marks");
    // A restart with the wall clock rolled back, and B's header replayed.
    let second = World::with(restarted(&w, TS - 10, TS + 95, 5)).await;
    assert_eq!(answer(&second, &b).await, err(RelayError::AttestStale));
    assert_eq!(second.tool.hits(), 0);
}

struct Counting(AtomicUsize);

impl HostAddrs for Counting {
    fn interface_v4(&self, _: &str) -> Option<Ipv4Addr> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Some(Ipv4Addr::LOCALHOST)
    }
    fn local_ips(&self) -> HashSet<IpAddr> {
        HashSet::from([IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

/// Runs a listener whose marks live in `file`: it must report `Unavailable`, never ask for an
/// address (so never bind), accept nothing and record one `relay_unavailable`.
async fn refuses_start(w: &World, file: std::path::PathBuf) {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addrs = Arc::new(Counting(AtomicUsize::new(0)));
    let server = w.server_on(addrs.clone(), port, file);
    let status = server.status();
    let stop = CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(status.state(), RelayState::Unavailable);
    assert_eq!(addrs.0.load(Ordering::SeqCst), 0, "no bind was attempted");
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err()
    );
    let unavailable = w
        .ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::RelayUnavailable(_)))
        .count();
    assert_eq!(unavailable, 1);
    stop.cancel();
    task.await.unwrap();
}

// contract: TLH-006 (a marks file that cannot be read keeps the relay down, fail closed)
#[tokio::test]
async fn tlh_006_marks_file_corrupt_refuses_start() {
    for bad in [
        &b"garbage"[..],
        b"v9 1 2\n",
        &[b'v'; 65],
        b"v1 1 2\nv1 3 4\n",
    ] {
        let w = World::new().await;
        let dir = TempDir::new();
        std::fs::write(dir.file(), bad).unwrap();
        refuses_start(&w, dir.file()).await;
        assert_eq!(std::fs::read(dir.file()).unwrap(), bad, "left untouched");
    }
    let w = World::new().await;
    let dir = TempDir::new();
    std::fs::create_dir(dir.file()).unwrap();
    refuses_start(&w, dir.file()).await;
}

// contract: TLH-006 (the first mark must reach the disk before the relay serves)
#[tokio::test]
async fn tlh_006_initial_write_failure_refuses_start() {
    let w = World::new().await;
    let dir = TempDir::new();
    let file = dir.0.join("nope").join("marks");
    refuses_start(&w, file).await;
    assert!(!dir.0.join("nope").exists(), "no temporary file is left");
}
