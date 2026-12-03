//! Open streams end during the ingress step of shutdown, not at its timeout (SPA-464;
//! design/06 §3.3 steps 1–2).

use std::time::{Duration, Instant};

use fort_core::ledger::payload::StopCause;
use fort_testkit::idp::FakeIdp;
use toml::Value;
use tonic::Code;

use super::approved::Human;
use super::support::Install;
use super::{api, calls, console_http, oidc, tools};

/// The API drain bound the stream tests set: long enough that a stream waiting for it would
/// show.
const DRAIN: &str = "5s";

fn drain_five_seconds(install: &mut Install) {
    let daemon = install
        .table
        .get_mut("daemon")
        .unwrap()
        .as_table_mut()
        .unwrap();
    daemon.insert("api_drain_timeout".into(), Value::String(DRAIN.into()));
}

/// Shuts down `running` on its own task and returns when it started and the task.
fn begin_stop(running: crate::startup::Running) -> (Instant, tokio::task::JoinHandle<()>) {
    let at = Instant::now();
    let task = tokio::spawn(async move {
        crate::shutdown::run(running, StopCause::Sigterm).await;
    });
    (at, task)
}

/// Waits for the stream's end: `UNAVAILABLE`, within `within` of `since`. A failure says which
/// case it was and how late, so a flaky run can be told apart (SPA-633).
async fn ends_unavailable<T: std::fmt::Debug>(
    stream: &mut tonic::Streaming<T>,
    since: Instant,
    within: Duration,
) {
    let mut seen = 0_u32;
    let end = tokio::time::timeout(within, async {
        loop {
            match stream.message().await {
                Ok(Some(_)) => seen += 1,
                other => return other.map(drop),
            }
        }
    })
    .await;
    let Ok(end) = end else {
        panic!(
            "the stream did not end within {within:?} of the stop: {:?} since it, {seen} messages",
            since.elapsed()
        );
    };
    let Err(status) = end else {
        panic!(
            "the stream ended cleanly, not with UNAVAILABLE, {:?} after the stop ({seen} messages)",
            since.elapsed()
        );
    };
    assert_eq!(
        status.code(),
        Code::Unavailable,
        "{status:?} {:?} after the stop ({seen} messages)",
        since.elapsed()
    );
    assert!(
        since.elapsed() < within,
        "ended with UNAVAILABLE after {:?}, past {within:?} ({seen} messages)",
        since.elapsed()
    );
}

/// Waits for the shutdown task, within `within` of `at`; a failure says how long it had run
/// against the API drain bound it must not wait for.
async fn finishes(task: tokio::task::JoinHandle<()>, at: Instant, within: Duration) {
    let Ok(done) = tokio::time::timeout(within, task).await else {
        panic!(
            "shutdown had not finished {:?} after the stop (limit {within:?}, the API drain bound is {DRAIN})",
            at.elapsed()
        );
    };
    done.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_ends_open_watch() {
    // An open `WatchAgents`, with `daemon.api_drain_timeout` at 5 s: at SIGTERM it ends
    // `UNAVAILABLE` within 1 s and the ingress step finishes well before 5 s. This fails if the
    // watch streams were ended only after the ingress wait.
    let mut install = Install::new().await;
    drain_five_seconds(&mut install);
    let running = install.start().await.unwrap();
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let mut watch = calls::watch_agents(&ch).await.unwrap();
    let (at, task) = begin_stop(running);
    ends_unavailable(&mut watch, at, Duration::from_secs(1)).await;
    finishes(task, at, Duration::from_secs(4)).await;
    assert!(at.elapsed() < Duration::from_secs(4), "{:?}", at.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_ends_following_tool_logs() {
    // A `GetToolLogs(follow = true)` of a running tool server is open at SIGTERM: it ends
    // `UNAVAILABLE` within 1 s, and the ingress step does not wait for its timeout.
    let mut install = Install::new().await;
    let idp = FakeIdp::start().await.unwrap();
    super::oidc::add_issuer(&mut install, &idp);
    tools::fast_resync(&mut install);
    drain_five_seconds(&mut install);
    tools::with_image(&install);
    let running = install.start().await.unwrap();
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let human = Human::sign_in(&idp, &install, &running).await;
    human
        .apply(&ch, tools::source("", false).0, "")
        .await
        .unwrap();
    let id = tools::ready(&ch, Duration::from_secs(20))
        .await
        .expect("tool server ready");
    let mut logs = calls::tool_logs(&ch, &id, true).await.unwrap();
    let (at, task) = begin_stop(running);
    ends_unavailable(&mut logs, at, Duration::from_secs(1)).await;
    finishes(task, at, Duration::from_secs(4)).await;
    // The tool container itself keeps running at a daemon stop.
    assert_eq!(install.docker.containers().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(
    clippy::too_many_lines,
    reason = "sign in, open a stream, stop, and check the order"
)]
async fn shutdown_closes_console_with_ingress() {
    // With the console on, an open console API stream (a `WatchAgents` through the console)
    // ends `UNAVAILABLE` in the ingress step, before the reconciler's group is cancelled, and
    // the console port no longer accepts connections. The ordering is read from the groups'
    // own tokens: a straggler on the ingress group, released by the test, keeps that step open.
    use std::sync::Arc;
    let idp = fort_testkit::idp::FakeIdp::start().await.unwrap();
    let mut install = oidc::with_issuer(&idp).await;
    drain_five_seconds(&mut install);
    // Leased for the whole test, not read from `bind(0)` (SPA-479).
    let port_lease = crate::test_ports::lease();
    let port = port_lease.port();
    let mut console = toml::Table::new();
    console.insert("enabled".into(), Value::Boolean(true));
    console.insert("listen".into(), Value::String(format!("127.0.0.1:{port}")));
    console.insert(
        "public_url".into(),
        Value::String(format!("http://127.0.0.1:{port}")),
    );
    install
        .table
        .insert("console".into(), Value::Table(console));
    let running = install.start().await.unwrap();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    // The first principal to sign in becomes the global admin, who may watch agents.
    let (session, csrf) = console_http::sign_in(&idp, addr, "alice").await;
    let mut stream = console_http::open_grpc_web(
        addr,
        "/fort.v1.AgentService/WatchAgents",
        &session,
        &csrf,
        &fort_proto::v1::WatchAgentsRequest::default(),
    )
    .await;
    assert_eq!(stream.status, 200);
    let (control, ingress) = (
        running.groups.control.token.clone(),
        running.groups.ingress.token.clone(),
    );
    let release = Arc::new(tokio::sync::Notify::new());
    let held = release.clone();
    running
        .groups
        .ingress
        .tracker
        .spawn(async move { held.notified().await });
    let (at, task) = begin_stop(running);
    let body = tokio::time::timeout(Duration::from_secs(2), stream.end())
        .await
        .expect("the console stream did not end during ingress");
    assert_eq!(
        console_http::grpc_status(&body).as_deref(),
        Some("14"),
        "UNAVAILABLE"
    );
    // Still in the ingress step: its token is cancelled, the reconciler's group is not, and
    // the console has stopped listening. The listener may still be closing on a loaded host, so
    // the port is polled for up to 1 s; the held straggler keeps the ingress step open meanwhile.
    assert!(ingress.is_cancelled(), "ingress is stopping");
    assert!(
        !control.is_cancelled(),
        "the control group is cancelled only after ingress"
    );
    assert!(
        refuses_connections(addr, Duration::from_secs(1)).await,
        "the console port is closed"
    );
    assert!(at.elapsed() < Duration::from_secs(4));
    release.notify_one();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("shutdown ends once ingress is released")
        .unwrap();
    assert!(
        control.is_cancelled(),
        "the control group is cancelled after ingress"
    );
}

/// Whether `addr` refuses a TCP connection within `deadline`, retrying every 20 ms; one outer
/// timeout bounds every connect and wait, and its expiry returns false.
// Bounded real-time poll on kernel socket state: https://github.com/spawningpool/fort/pull/313#issuecomment-6822278339
async fn refuses_connections(addr: std::net::SocketAddr, deadline: Duration) -> bool {
    tokio::time::timeout(deadline, async {
        loop {
            if tokio::net::TcpStream::connect(addr).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn refuses_connections_expires_on_a_listening_port() {
    // A port that stays open expires the deadline (false); once closed, it refuses (true).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(
        !refuses_connections(addr, Duration::from_millis(200)).await,
        "a listening port never refuses"
    );
    drop(listener);
    assert!(
        refuses_connections(addr, Duration::from_secs(1)).await,
        "a closed port refuses"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refuses_connections_succeeds_when_listener_closes_while_polling() {
    // The helper's own first connect is accepted, so the port was open when polling began; the
    // listener then closes and the helper must see it by retrying. A single attempt fails this.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let poll = tokio::spawn(refuses_connections(addr, Duration::from_secs(2)));
    let (accepted, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
        .await
        .expect("the helper connected while the port was open")
        .unwrap();
    drop(accepted);
    drop(listener);
    let refused = tokio::time::timeout(Duration::from_secs(3), poll)
        .await
        .expect("the helper returned")
        .unwrap();
    assert!(refused, "the helper saw the port close while polling");
}
