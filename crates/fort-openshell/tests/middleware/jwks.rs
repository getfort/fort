//! The gateway JWKS cross-check end to end (design/02 §2.4; SPA-339): the public
//! `MiddlewareShell::jwks_monitor` and `JwksMonitor::check_once` against `FakeJwksServer`. Stalls
//! and the loop run on a paused clock over in-memory streams; the real TCP path has its own test.
//! The pure comparison rule, the parser, construction and the signals are unit tests in the crate.

use std::sync::Arc;
use std::time::Duration;

use fort_config::gate::GateConfig;
use fort_openshell::middleware::{
    JwksCheck, JwksMonitor, JwksOutcome, JwksSignals, KeyReload, MiddlewareConfig, MiddlewareShell,
};
use fort_testkit::clock::TestClock;
use fort_testkit::supervisor::{TempDir, TokenMinter};
use tokio_util::sync::CancellationToken;

use crate::support::{Options, deps};
use fort_testkit::fake_jwks::{FakeJwksServer, Mode, SERVER_NAME, URL, jwks_body, x_of};

const KID: &str = "dfdd53eaa35cfc91";

/// A shell holding key files (no listener) and a monitor over its key set.
struct Rig {
    monitor: JwksMonitor,
    fake: FakeJwksServer,
    reload: KeyReload,
    clock: Arc<TestClock>,
    dir: TempDir,
    x: [u8; 32],
}

impl Rig {
    /// The monitor dials the fake in memory.
    fn new(timeout: Duration) -> Self {
        Self::build(
            FakeJwksServer::new(Mode::Unreachable).unwrap(),
            timeout,
            None,
        )
    }

    /// `tcp`: the monitor dials the fake's loopback port, the real TCP path.
    fn build(fake: FakeJwksServer, timeout: Duration, tcp: Option<std::net::SocketAddr>) -> Self {
        let dir = TempDir::new().unwrap();
        let (pem, kid) = TokenMinter::new(KID)
            .unwrap()
            .write_files(dir.path())
            .unwrap();
        let x = x_of(&pem).unwrap();
        let mut gate = GateConfig::default();
        gate.jwt.public_key_path = pem;
        gate.jwt.kid_path = kid;
        let (deps, _gate, clock) = deps(&Options::default());
        let shell = MiddlewareShell::new(MiddlewareConfig { gate }, deps).unwrap();
        let ca = fake.write_ca(dir.path()).unwrap();
        let check = match tcp {
            None => JwksCheck::new(URL, &ca, SERVER_NAME, timeout)
                .unwrap()
                .with_dialer(Arc::new(fake.clone())),
            Some(addr) => {
                let host = match addr.ip() {
                    std::net::IpAddr::V6(ip) => format!("[{ip}]"),
                    ip @ std::net::IpAddr::V4(_) => ip.to_string(),
                };
                let url = format!("https://{host}:{}/.well-known/jwks.json", addr.port());
                JwksCheck::new(&url, &ca, SERVER_NAME, timeout).unwrap()
            }
        };
        let monitor = shell.jwks_monitor(check);
        let reload = shell.key_reload();
        Self {
            monitor,
            fake,
            reload,
            clock,
            dir,
            x,
        }
    }

    /// The JWKS the gateway publishes for the key files as they are.
    fn current(&self) -> String {
        jwks_body(&[(KID, self.x)])
    }

    fn signals(&self) -> Arc<JwksSignals> {
        self.monitor.signals()
    }
}

/// Lets every runnable task run (in-memory streams: no real I/O to wait for).
async fn settle() {
    for _ in 0..500 {
        tokio::task::yield_now().await;
    }
}

// contract: ENF-014 (a JWKS that lists the key files' key agrees with them)
#[tokio::test]
async fn jwks_serving_the_current_key_is_match() {
    let r = Rig::new(Duration::from_secs(5));
    r.fake.set_mode(Mode::Serve(r.current()));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Match);
    let s = r.signals();
    assert_eq!(
        (s.degraded(), s.mismatch_total(), s.check_failed_total()),
        (false, 0, 0)
    );
}

#[tokio::test]
async fn jwks_serving_another_key_is_mismatch() {
    let r = Rig::new(Duration::from_secs(5));
    r.fake.set_mode(Mode::Serve(jwks_body(&[(KID, [3; 32])])));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Mismatch);
    let s = r.signals();
    assert_eq!(
        (s.degraded(), s.mismatch_total(), s.check_failed_total()),
        (true, 1, 0)
    );
}

// contract: ENF-014 (the monitor compares with the key set in force now, not a snapshot)
#[tokio::test]
async fn jwks_monitor_compares_against_the_reloaded_keys() {
    let r = Rig::new(Duration::from_secs(5));
    let x1 = r.x;
    // The monitor exists; now the files change and the shell reloads them.
    let k2 = TokenMinter::new("1111111111111111").unwrap();
    let (pem, _) = k2.write_files(r.dir.path()).unwrap();
    let x2 = x_of(&pem).unwrap();
    r.reload.reload().unwrap();
    let serve = |keys: &[(&str, [u8; 32])]| r.fake.set_mode(Mode::Serve(jwks_body(keys)));
    serve(&[("1111111111111111", x2)]);
    assert_eq!(
        r.monitor.check_once().await,
        JwksOutcome::Match,
        "the new key set"
    );
    serve(&[(KID, x1)]);
    assert_eq!(
        r.monitor.check_once().await,
        JwksOutcome::Mismatch,
        "the old key set alone: a snapshot of it would match"
    );
    serve(&[("1111111111111111", x2), (KID, x1)]);
    assert_eq!(
        r.monitor.check_once().await,
        JwksOutcome::Match,
        "inside the overlap"
    );
    r.clock
        .advance(Duration::from_hours(1) + Duration::from_secs(1));
    assert_eq!(
        r.monitor.check_once().await,
        JwksOutcome::Mismatch,
        "past the overlap"
    );
}

/// One check that cannot run: `Unavailable`, counted as failed, the key set unchanged (the same
/// monitor still matches once the gateway answers).
async fn unavailable(mode: impl FnOnce(&Rig) -> Mode) {
    let r = Rig::new(Duration::from_secs(5));
    r.fake.set_mode(mode(&r));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Unavailable);
    let s = r.signals();
    assert_eq!(
        (s.degraded(), s.mismatch_total(), s.check_failed_total()),
        (false, 0, 1)
    );
    r.fake.set_mode(Mode::Serve(r.current()));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Match);
}

// contract: ENF-014 (an endpoint that cannot be checked changes no key and no decision)
#[tokio::test]
async fn jwks_unreachable_is_unavailable() {
    unavailable(|_| Mode::Unreachable).await;
}

#[tokio::test]
async fn jwks_wrong_ca_is_unavailable() {
    unavailable(|r| Mode::WrongCa(r.current())).await;
}

#[tokio::test]
async fn jwks_redirect_is_unavailable() {
    unavailable(|_| Mode::Redirect).await;
}

#[tokio::test]
async fn jwks_oversize_body_is_unavailable() {
    unavailable(|_| Mode::Oversize).await;
}

#[tokio::test]
async fn jwks_non_json_body_is_unavailable() {
    unavailable(|_| Mode::Serve("<html>not a jwks</html>".to_owned())).await;
}

#[tokio::test]
async fn jwks_non_200_is_unavailable() {
    unavailable(|_| Mode::Status(503)).await;
}

// contract: ENF-014 (the certificate must be for the configured name, not just signed by the CA)
#[tokio::test]
async fn jwks_wrong_server_name_is_unavailable() {
    let r = Rig::new(Duration::from_secs(5));
    r.fake.set_mode(Mode::Serve(jwks_body(&[(KID, [3; 32])])));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Mismatch);
    r.fake.set_mode(Mode::WrongServerName(r.current()));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Unavailable);
    let s = r.signals();
    assert!(s.degraded(), "an unavailable check keeps degraded at 1");
    assert_eq!((s.check_failed_total(), s.mismatch_total()), (1, 1));
}

/// A check that stalls: still pending 1 ms before its 3 s deadline, `Unavailable` at it, counted.
async fn stalls(mode: Mode) {
    let r = Rig::new(Duration::from_secs(3));
    r.fake.set_mode(mode);
    let signals = r.signals();
    let monitor = Arc::new(r.monitor);
    let task = tokio::spawn({
        let monitor = Arc::clone(&monitor);
        async move { monitor.check_once().await }
    });
    settle().await;
    tokio::time::advance(Duration::from_millis(2999)).await;
    settle().await;
    assert!(!task.is_finished(), "still inside the deadline");
    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    // Awaiting a pending task on a paused clock would jump to its next timer: it must already be done.
    assert!(
        task.is_finished(),
        "the check ends at its deadline, 3 s from its start"
    );
    assert_eq!(task.await.unwrap(), JwksOutcome::Unavailable);
    let counts = (
        signals.check_failed_total(),
        signals.mismatch_total(),
        signals.degraded(),
    );
    assert_eq!(counts, (1, 0, false));
}

// contract: ENF-014 (a stalled gateway cannot hold the check past its deadline)
#[tokio::test(start_paused = true)]
async fn jwks_stalled_handshake_times_out() {
    stalls(Mode::StallHandshake).await;
}

#[tokio::test(start_paused = true)]
async fn jwks_stalled_body_times_out() {
    stalls(Mode::StallBody).await;
}

// contract: ENF-014 (one deadline for every stage: the handshake and the headers each use up a
// second of the three, and the stalled body ends the check at three seconds from its start, not
// at five as a fresh timeout per stage would)
#[tokio::test(start_paused = true)]
async fn jwks_one_deadline_covers_all_stages() {
    let slow = Mode::SlowStages {
        handshake: Duration::from_secs(1),
        headers: Duration::from_secs(1),
    };
    stalls(slow).await;
}

#[tokio::test(start_paused = true)]
async fn jwks_run_checks_every_interval_and_stops() {
    let r = Rig::new(Duration::from_secs(3));
    r.fake.set_mode(Mode::Serve(r.current()));
    let (fake, signals) = (r.fake.clone(), r.signals());
    let interval = Duration::from_mins(10);
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(r.monitor.run(shutdown.clone()));
    settle().await;
    assert_eq!(fake.connections(), 1, "a check at once");
    tokio::time::advance(Duration::from_secs(599) + Duration::from_millis(999)).await;
    settle().await;
    assert_eq!(fake.connections(), 1, "none before the interval");
    tokio::time::advance(Duration::from_millis(1)).await;
    settle().await;
    assert_eq!(fake.connections(), 2);
    tokio::time::advance(interval).await;
    settle().await;
    assert_eq!(fake.connections(), 3);
    assert!(!signals.degraded());
    shutdown.cancel();
    task.await.unwrap();
}

// contract: ENF-014 (the real TCP path: dial, TLS against the gateway CA, GET)
#[tokio::test]
async fn jwks_over_real_tcp_matches_and_mismatches() {
    let fake = FakeJwksServer::new(Mode::Unreachable).unwrap();
    let addr = fake.listen_tcp().await.unwrap();
    let r = Rig::build(fake, Duration::from_secs(5), Some(addr));
    r.fake.set_mode(Mode::Serve(r.current()));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Match);
    r.fake.set_mode(Mode::Serve(jwks_body(&[(KID, [3; 32])])));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Mismatch);
    r.fake.set_mode(Mode::Status(500));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Unavailable);
}

// contract: ENF-014 (a gateway at an IPv6 literal is checked, not always `Unavailable`)
#[tokio::test]
async fn jwks_over_real_tcp_ipv6_matches_and_mismatches() {
    let fake = FakeJwksServer::new(Mode::Unreachable).unwrap();
    let Ok(addr) = fake.listen_on("[::1]:0").await else {
        eprintln!("no IPv6 loopback on this host: skipped");
        return;
    };
    let r = Rig::build(fake, Duration::from_secs(5), Some(addr));
    r.fake.set_mode(Mode::Serve(r.current()));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Match);
    r.fake.set_mode(Mode::Serve(jwks_body(&[(KID, [3; 32])])));
    assert_eq!(r.monitor.check_once().await, JwksOutcome::Mismatch);
}
