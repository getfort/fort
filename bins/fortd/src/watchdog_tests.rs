//! The watchdog's pure rules: the keep-alive interval and the reconciler's step allowance.

use std::time::Duration;

use fort_config::{ConfigDuration, DaemonConfig};

use super::{ALLOWANCE_FLOOR, RPCS_PER_STEP, interval, step_allowance};

// contract: OPS-012
#[test]
fn ops_012_watchdog_interval_is_half_of_watchdogsec() {
    // `WatchdogSec=30` reaches the process as 30,000,000 µs: a keep-alive every 15 s.
    assert_eq!(
        interval(Some("30000000"), None, 7),
        Some(Duration::from_secs(15))
    );
    // The same process named explicitly.
    assert_eq!(
        interval(Some("30000000"), Some("7"), 7),
        Some(Duration::from_secs(15))
    );
}

// contract: OPS-012
#[test]
fn ops_012_watchdog_off_without_env() {
    assert_eq!(interval(None, None, 7), None, "not under systemd");
    assert_eq!(interval(Some("0"), None, 7), None);
    assert_eq!(interval(Some("soon"), None, 7), None);
    // A watchdog set for another process is not ours.
    assert_eq!(interval(Some("30000000"), Some("8"), 7), None);
    assert_eq!(interval(Some("30000000"), Some("x"), 7), None);
}

fn config() -> DaemonConfig {
    DaemonConfig::default()
}

#[test]
fn reconciler_step_allowance_from_config() {
    let base = config();
    // The defaults sit at the floor.
    assert_eq!(step_allowance(&base), ALLOWANCE_FLOOR);
    // Each term moves the result once it is the largest.
    let mut c = base.clone();
    c.toolhost.pull_timeout_secs = 3600;
    let first = step_allowance(&c);
    assert!(
        first
            > Duration::from_hours(1)
                + Duration::from_secs(u64::from(c.toolhost.start_timeout_secs))
    );
    c.toolhost.pull_timeout_secs += 600;
    assert_eq!(step_allowance(&c), first + Duration::from_mins(10));
    // The retry schedule is multiplied by the RPCs one runtime method makes.
    let mut c = base.clone();
    c.reconciler.ready_timeout = ConfigDuration::from_secs(3600);
    let without = step_allowance(&c);
    c.openshell.rpc_timeout = ConfigDuration::from_secs(1200);
    c.openshell.retry_max_attempts = 1;
    c.openshell.retry_max_backoff = ConfigDuration::from_secs(10);
    let with = step_allowance(&c);
    // One attempt of max(create 30 s, rpc 1200 s) + 10 s, four RPCs, on top of the 3,600 s wait.
    assert_eq!(
        with,
        Duration::from_hours(1) + Duration::from_secs(1210) * RPCS_PER_STEP
    );
    assert_ne!(with, without);
}

mod keepalive {
    //! The keep-alive task over a fake `NOTIFY_SOCKET`, on tokio's paused time with a test clock
    //! moved in step with it.

    use std::os::unix::net::UnixDatagram;
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use fort_core::{Heartbeat, TimestampMs};
    use fort_reconciler::ReconcilerBeat;
    use fort_store::StoreError;
    use fort_store::repos::MetaRepo;
    use fort_store::types::{InstallId, MetaKey, SchemaVersions};
    use fort_testkit::supervisor::TempDir;
    use fort_testkit::{FakeStore, TestClock};
    use tokio_util::sync::CancellationToken;

    use crate::notify::Notifier;
    use crate::watchdog::{Limits, Part, Watchdog};

    const SEC: Duration = Duration::from_secs(1);
    const EVERY: Duration = Duration::from_secs(15);

    /// `record_opened` that takes `delay`, as a `state.db` write stuck behind a lock would.
    struct SlowMeta {
        inner: FakeStore,
        delay: Duration,
    }

    #[async_trait]
    impl MetaRepo for SlowMeta {
        async fn get(&self, key: MetaKey) -> Result<Option<String>, StoreError> {
            self.inner.get(key).await
        }
        async fn init(
            &self,
            id: InstallId,
            v: &str,
            now: fort_store::types::TimestampMs,
        ) -> Result<(), StoreError> {
            self.inner.init(id, v, now).await
        }
        async fn schema_versions(&self) -> Result<SchemaVersions, StoreError> {
            self.inner.schema_versions().await
        }
        async fn record_opened(&self, v: &str) -> Result<(), StoreError> {
            tokio::time::sleep(self.delay).await;
            self.inner.record_opened(v).await
        }
        async fn bind_ledger(&self, id: fort_core::ledger::LedgerId) -> Result<(), StoreError> {
            self.inner.bind_ledger(id).await
        }
    }

    struct Rig {
        clock: TestClock,
        /// The beats of each part, in the order of the parts.
        beats: Vec<Vec<Heartbeat>>,
        reconciler: ReconcilerBeat,
        rx: UnixDatagram,
        _dir: TempDir,
        cancel: CancellationToken,
    }

    const PARTS: [(&str, usize); 5] = [
        ("gate", 2),
        ("ledger", 1),
        ("otlp", 2),
        ("interceptor", 4),
        ("approvals", 1),
    ];

    /// A running watchdog over fresh beats; the write probe takes `probe`.
    fn rig(probe: Duration) -> Rig {
        let clock = TestClock::new(TimestampMs(0));
        let beats: Vec<Vec<Heartbeat>> = PARTS
            .iter()
            .map(|(_, n)| {
                (0..*n)
                    .map(|_| Heartbeat::with_clock(Arc::new(clock.clone()), false))
                    .collect()
            })
            .collect();
        for b in beats.iter().flatten() {
            b.tick();
        }
        let reconciler = ReconcilerBeat::new(Arc::new(clock.clone()));
        reconciler.set_running();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("notify.sock");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_nonblocking(true).unwrap();
        let parts = PARTS
            .iter()
            .zip(&beats)
            .map(|((name, _), b)| Part {
                name,
                beats: b.clone(),
            })
            .collect();
        let dog = Watchdog {
            parts,
            meta: Arc::new(SlowMeta {
                inner: FakeStore::new(),
                delay: probe,
            }),
            reconciler: reconciler.clone(),
            notifier: Notifier::at(&path),
            limits: Limits {
                progress: Duration::from_secs(15),
                reconciler_idle: Duration::from_mins(1),
                write_probe: SEC,
                allowance: Duration::from_mins(30),
            },
        };
        let cancel = CancellationToken::new();
        tokio::spawn(dog.run(EVERY, cancel.clone()));
        Rig {
            clock,
            beats,
            reconciler,
            rx,
            _dir: dir,
            cancel,
        }
    }

    impl Rig {
        /// Runs `secs` seconds, a tick of every beat but `except`'s part's every 5 s, and the
        /// reconciler's idle tick too unless `quiet`.
        async fn run(&self, secs: u64, except: Option<usize>) {
            for _ in 0..secs / 5 {
                for (i, part) in self.beats.iter().enumerate() {
                    if Some(i) != except {
                        part.iter().for_each(Heartbeat::tick);
                    }
                }
                self.clock.advance(5 * SEC);
                tokio::time::sleep(5 * SEC).await;
            }
        }

        /// The keep-alives received since the last call.
        fn pings(&self) -> usize {
            let mut n = 0;
            let mut buf = [0u8; 32];
            while let Ok(len) = self.rx.recv(&mut buf) {
                assert_eq!(&buf[..len], b"WATCHDOG=1");
                n += 1;
            }
            n
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            self.cancel.cancel();
        }
    }

    // contract: OPS-012
    #[tokio::test(start_paused = true)]
    async fn ops_012_watchdog_stall() {
        // Every reconciler tick comes from the rig's own idle ticks.
        let r = rig(Duration::ZERO);
        r.reconciler.set_waiting(true);
        r.run(60, None).await;
        assert!(r.pings() >= 3, "keep-alives while everything runs");
        for (i, (name, _)) in PARTS.iter().enumerate() {
            // The part stops making progress (the others carry on): after its 15 s the
            // keep-alives stop, and they resume with it.
            r.run(30, Some(i)).await;
            r.pings();
            r.run(45, Some(i)).await;
            assert_eq!(r.pings(), 0, "{name} stalled but the keep-alives continued");
            r.run(30, None).await;
            assert!(
                r.pings() >= 1,
                "{name} recovered but the keep-alives did not"
            );
        }
    }

    // contract: OPS-012
    #[tokio::test(start_paused = true)]
    async fn ops_012_watchdog_never_started_part_stops_pings() {
        let r = rig(Duration::ZERO);
        r.reconciler.set_waiting(true);
        // A beat that never ticked reads stale: build a part whose beat was never ticked.
        let clock = r.clock.clone();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("n.sock");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_nonblocking(true).unwrap();
        let dog = Watchdog {
            parts: vec![Part {
                name: "otlp",
                beats: vec![Heartbeat::with_clock(Arc::new(clock), false)],
            }],
            meta: Arc::new(FakeStore::new()),
            reconciler: r.reconciler.clone(),
            notifier: Notifier::at(&path),
            limits: Limits {
                progress: Duration::from_secs(15),
                reconciler_idle: Duration::from_mins(1),
                write_probe: SEC,
                allowance: Duration::from_mins(30),
            },
        };
        assert_eq!(dog.healthy().await, Err("otlp"));
        let cancel = CancellationToken::new();
        tokio::spawn(dog.run(EVERY, cancel.clone()));
        tokio::time::sleep(60 * SEC).await;
        let mut buf = [0u8; 32];
        assert!(
            rx.recv(&mut buf).is_err(),
            "a part that never started got keep-alives"
        );
        cancel.cancel();
    }

    // contract: OPS-012
    #[tokio::test(start_paused = true)]
    async fn ops_012_watchdog_write_probe_over_a_second_stops_pings() {
        let slow = rig(Duration::from_secs(2));
        slow.reconciler.set_waiting(true);
        slow.run(60, None).await;
        assert_eq!(slow.pings(), 0, "a state.db write over 1 s");
        let fast = rig(Duration::from_millis(900));
        fast.reconciler.set_waiting(true);
        fast.run(60, None).await;
        assert!(fast.pings() >= 3);
    }

    // contract: OPS-012
    #[tokio::test(start_paused = true)]
    async fn ops_012_watchdog_reconciler_stale_stops_pings() {
        // Running with no lease and no worker tick: fine for a minute, then not.
        let r = rig(Duration::ZERO);
        r.run(45, None).await;
        assert!(r.pings() >= 2);
        r.run(60, None).await;
        r.pings();
        r.run(45, None).await;
        assert_eq!(r.pings(), 0, "the reconciler's workers stopped ticking");
    }

    // contract: OPS-012
    #[tokio::test(start_paused = true)]
    async fn ops_012_watchdog_reconciler_waiting_for_runtime() {
        let r = rig(Duration::ZERO);
        r.run(120, None).await;
        r.pings();
        r.run(45, None).await;
        assert_eq!(r.pings(), 0, "stale reconciler, runtime reachable");
        r.reconciler.set_waiting(true);
        r.run(60, None).await;
        assert!(
            r.pings() >= 3,
            "stale reconciler, but waiting for the runtime"
        );
        r.reconciler.set_waiting(false);
        r.run(30, None).await;
        assert_eq!(r.pings(), 0);
    }
}
