#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use fort_testkit::supervisor::TempDir;

use super::*;

#[tokio::test]
async fn group_stop_waits_and_reports_overruns() {
    let groups = Groups::new();
    let token = groups.control.token.clone();
    groups
        .control
        .tracker
        .spawn(async move { token.cancelled().await });
    assert!(groups.control.stop(Duration::from_secs(1)).await);
    assert!(
        !groups.ingress.token.is_cancelled(),
        "groups stop one at a time"
    );
    // A task that ignores its token outlives the bound.
    groups
        .background
        .tracker
        .spawn(tokio::time::sleep(Duration::from_secs(30)));
    assert!(!groups.background.stop(Duration::from_millis(20)).await);
}

#[tokio::test(start_paused = true)]
async fn every_ticks_until_cancelled() {
    let stop = CancellationToken::new();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    let task = tokio::spawn(every(Duration::from_secs(10), stop.clone(), move || {
        c.fetch_add(1, Ordering::SeqCst);
        async {}
    }));
    tokio::time::sleep(Duration::from_secs(35)).await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        3,
        "the first tick waits one period"
    );
    stop.cancel();
    task.await.unwrap();
}

/// A config whose four JWT paths are in `dir`, owned by the test user.
fn jwt_config(dir: &TempDir) -> (DaemonConfig, Owners) {
    let mut cfg = DaemonConfig::default();
    let file = |name: &str| {
        let p = dir.path().join(name);
        std::fs::write(&p, b"x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        p
    };
    cfg.gate.jwt.public_key_path = file("public.pem");
    cfg.gate.jwt.kid_path = file("kid");
    cfg.interceptor.gateway_jwt_public_key = file("icp-public.pem");
    cfg.interceptor.gateway_jwt_kid_path = file("icp-kid");
    let me = crate::wiring::toolhost::effective_uid().unwrap();
    (cfg, Owners { root: me, fort: me })
}

// contract: SEC-005
#[test]
fn sighup_checks_before_reloading() {
    let dir = TempDir::new().unwrap();
    let (cfg, owners) = jwt_config(&dir);
    assert!(on_hangup(&cfg, owners, || Ok(())));
    assert!(!on_hangup(&cfg, owners, || Err("bad pem".into())));
    // A group-writable replacement is refused before it is read.
    let key = &cfg.gate.jwt.public_key_path;
    std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o664)).unwrap();
    let mut read = false;
    assert!(!on_hangup(&cfg, owners, || {
        read = true;
        Ok(())
    }));
    assert!(!read, "a refused file is never parsed");
    // So is a symlink.
    std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let link = dir.path().join("link.pem");
    std::os::unix::fs::symlink(key, &link).unwrap();
    let mut linked = cfg.clone();
    linked.interceptor.gateway_jwt_public_key = link;
    assert!(!on_hangup(&linked, owners, || Ok(())));
}

mod sweeper_beat {
    //! The approval sweeper's beat (OPS-012) over its real loop, on tokio's paused time.

    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use fort_core::time::{MonotonicInstant, TimestampMs};
    use fort_core::{Clock, Heartbeat};
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    use super::super::sweeper;

    /// Monotonic time that follows tokio's (paused) clock.
    struct Paused(tokio::time::Instant);

    impl Clock for Paused {
        fn now(&self) -> TimestampMs {
            TimestampMs(0)
        }
        fn monotonic(&self) -> MonotonicInstant {
            MonotonicInstant(u64::try_from(self.0.elapsed().as_nanos()).unwrap())
        }
    }

    fn beat() -> Heartbeat {
        let b = Heartbeat::with_clock(Arc::new(Paused(tokio::time::Instant::now())), false);
        b.tick();
        b
    }

    const SEC: Duration = Duration::from_secs(1);
    const WINDOW: Duration = Duration::from_secs(15);

    // contract: OPS-012
    #[tokio::test(start_paused = true)]
    async fn heartbeat_approvals_idle_sweeper_stays_fresh() {
        // A sweep period far longer than the window: only the idle tick keeps it fresh.
        let (b, stop) = (beat(), CancellationToken::new());
        let done = Arc::new(AtomicU32::new(0));
        let d = Arc::clone(&done);
        let task = tokio::spawn(sweeper(
            Duration::from_mins(10),
            b.clone(),
            stop.clone(),
            move || {
                d.fetch_add(1, Ordering::SeqCst);
                async {}
            },
        ));
        for _ in 0..120 {
            tokio::time::sleep(SEC).await;
            assert!(b.age() < WINDOW, "{:?}", b.age());
        }
        assert_eq!(
            done.load(Ordering::SeqCst),
            0,
            "no sweep yet: the tick was the idle one"
        );
        stop.cancel();
        task.await.unwrap();
    }

    // contract: OPS-012
    #[tokio::test(start_paused = true)]
    async fn heartbeat_approvals_blocked_sweep_goes_stale() {
        let (b, stop) = (beat(), CancellationToken::new());
        let release = Arc::new(Notify::new());
        let r = Arc::clone(&release);
        let task = tokio::spawn(sweeper(
            Duration::from_secs(10),
            b.clone(),
            stop.clone(),
            move || {
                let r = Arc::clone(&r);
                async move { r.notified().await }
            },
        ));
        // The first sweep is at 10 s and blocks: the beat has not ticked since, and the idle
        // timer cannot run inside the blocked iteration.
        tokio::time::sleep(Duration::from_mins(1)).await;
        assert!(
            b.age() >= WINDOW,
            "a blocked sweep still read fresh: {:?}",
            b.age()
        );
        // It finishes: the loop is back, and the beat is fresh again.
        release.notify_one();
        tokio::time::sleep(SEC).await;
        assert!(b.age() < WINDOW, "{:?}", b.age());
        stop.cancel();
        release.notify_one();
        task.await.unwrap();
    }
}
