use std::time::Duration;

use fort_config::gate::GateConfig;
use fort_core::gate::{Attestation, GateDecision};
use fort_openshell::middleware::{MiddlewareConfig, MiddlewareError, MiddlewareShell};
use fort_testkit::supervisor::{
    Claims, MiddlewareClient, TempDir, TestPki, TokenMinter, entry, tool_call,
};
use tokio_util::sync::CancellationToken;

use crate::support::{AGENT, BUNDLE, Harness, NOW, Options, SANDBOX, config, deps};

fn slow(delay: Duration) -> Options {
    Options {
        decision: GateDecision::Allow {
            stamp: Some(Attestation {
                header_value: "v1.a.b".into(),
            }),
        },
        delay,
        ..Options::default()
    }
}

#[tokio::test]
async fn deadline_is_fail_timeout() {
    // The gate is held and never released: the shell's 400 ms deadline (design/02 §6.3) answers.
    let o = Options {
        hold: true,
        ..slow(Duration::ZERO)
    };
    let mut h = Harness::start(o).await;
    let out = h
        .sup
        .evaluate(&tool_call(SANDBOX, entry(AGENT, 3, BUNDLE)), NOW)
        .await
        .unwrap();
    assert_eq!(
        (out.allow, out.reason_code.as_str()),
        (false, "arc_fail_timeout")
    );
    h.shutdown.cancel();
}

#[tokio::test]
async fn drain_answers_fail_draining() {
    // The first evaluation is held inside the gate; shutdown starts the drain; a new evaluation
    // on an open connection is refused `arc_fail_draining`; released, the first finishes with
    // its own decision; then the server closes. No sleeping: the gate signals entry and the
    // second call repeats until the draining flag shows.
    let o = Options {
        drain_timeout_ms: 5000,
        hold: true,
        ..slow(Duration::ZERO)
    };
    let Harness {
        mut sup,
        served,
        shutdown,
        pki,
        addr,
        held,
        dir: _dir,
        ..
    } = Harness::start(o).await;
    let (entered, release) = held.unwrap();
    let e = tool_call(SANDBOX, entry(AGENT, 3, BUNDLE));
    let mut second = MiddlewareClient::connect(addr, &pki.ca_pem).await.unwrap();
    let token = sup.token(&Claims::supervisor(SANDBOX, NOW)).unwrap();
    let e1 = e.clone();
    let first = tokio::spawn(async move { sup.evaluate(&e1, NOW).await });
    entered.notified().await;
    shutdown.cancel();
    let mut refused = None;
    for _ in 0..1000 {
        let out = second.evaluate(Some(&token), &e).await.unwrap();
        if !out.allow {
            refused = Some(out.reason_code);
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(refused.as_deref(), Some("arc_fail_draining"));
    release.notify_one();
    assert!(
        first.await.unwrap().unwrap().allow,
        "the in-flight evaluation finishes"
    );
    let closed = tokio::time::timeout(Duration::from_secs(5), served).await;
    assert!(closed.is_ok(), "the server closes once the drain ends");
}

#[tokio::test]
async fn drain_timeout_cuts_off_open_evaluations() {
    // With drain_timeout = 0 the server closes at once and the task ends; the held evaluation,
    // released afterwards with an allow, is answered `arc_fail_draining` (or its connection is
    // gone, which OpenShell's fail_closed denies): nothing is allowed after the cutoff.
    let o = Options {
        drain_timeout_ms: 0,
        hold: true,
        ..slow(Duration::ZERO)
    };
    let Harness {
        mut sup,
        served,
        shutdown,
        held,
        dir: _dir,
        ..
    } = Harness::start(o).await;
    let (entered, release) = held.unwrap();
    let e = tool_call(SANDBOX, entry(AGENT, 3, BUNDLE));
    let first = tokio::spawn(async move { sup.evaluate(&e, NOW).await });
    entered.notified().await;
    shutdown.cancel();
    let closed = tokio::time::timeout(Duration::from_secs(5), served).await;
    assert!(closed.is_ok(), "the server closes within the drain timeout");
    release.notify_one();
    match first.await.unwrap() {
        Ok(out) => assert_eq!(
            (out.allow, out.reason_code.as_str()),
            (false, "arc_fail_draining")
        ),
        Err(e) => assert_ne!(e.code, "Ok"),
    }
}

#[tokio::test]
async fn tls_needs_the_ca() {
    let h = Harness::start(Options::default()).await;
    // Another CA is not trusted: no connection.
    let dir = TempDir::new().unwrap();
    let other = TestPki::new(dir.path()).unwrap();
    assert!(
        MiddlewareClient::connect(h.addr, &other.ca_pem)
            .await
            .is_err()
    );
    // The test CA is.
    assert!(
        MiddlewareClient::connect(h.addr, &h.pki.ca_pem)
            .await
            .is_ok()
    );
    h.shutdown.cancel();
}

// A busy port and unreadable TLS files fail `bind` itself, so fortd sees them before it spawns.
#[tokio::test]
async fn bind_reports_startup_errors() {
    let dir = TempDir::new().unwrap();
    let pki = TestPki::new(dir.path()).unwrap();
    let minter = TokenMinter::new("dfdd53eaa35cfc91").unwrap();
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut gate = config(&dir, &pki, &minter, &Options::default());
    gate.listen = busy.local_addr().unwrap();
    let bind = |gate: GateConfig| {
        let shell = MiddlewareShell::new(MiddlewareConfig { gate }, deps(&Options::default()).0);
        shell.unwrap().bind(CancellationToken::new()).err()
    };
    assert!(matches!(
        bind(gate.clone()),
        Some(MiddlewareError::Bind { .. })
    ));
    gate.listen = "127.0.0.1:0".parse().unwrap();
    gate.tls_key_path = dir.path().join("missing.key");
    assert!(matches!(bind(gate), Some(MiddlewareError::Tls(_))));
}

#[tokio::test]
async fn heartbeat_gate_shell_accept_ticks() {
    // OPS-012: the accept beat is stale before the server first polls its incoming stream and
    // fresh once it serves; a client that connected and was answered proves it ran.
    let dir = TempDir::new().unwrap();
    let pki = TestPki::new(dir.path()).unwrap();
    let minter = TokenMinter::new("dfdd53eaa35cfc91").unwrap();
    let o = Options::default();
    let (deps, ..) = deps(&o);
    let cfg = config(&dir, &pki, &minter, &o);
    let shell = MiddlewareShell::new(MiddlewareConfig { gate: cfg }, deps).unwrap();
    assert_eq!(shell.accept_beat().age(), Duration::MAX, "never ticked");
    drop(shell);
    let h = Harness::start(Options::default()).await;
    // Let the spawned server run its first poll.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        h.accept.age() < Duration::from_secs(2),
        "{:?}",
        h.accept.age()
    );
}
