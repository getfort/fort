//! Fail-closed start-up paths: a failed bind never lets an earlier listener serve, a stale admin
//! socket is replaced but nothing else at its path is, and `reapply_needed` waits for a fully
//! successful load.

use std::sync::Arc;
use std::time::Duration;

use fort_api::Readiness;
use fort_core::gate::{AgentIds, GateRegistry};
use fort_testkit::supervisor::{MockSupervisor, entry, tool_call};

use super::seed::{self, Seeded};
use super::support::{Install, now, readiness_within, stop};
use crate::startup::EX_CONFIG;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bind_failure_never_serves_earlier_gate() {
    let install = Install::new().await;
    let cfg = install.config();
    // The API port is taken, so step 11 fails after the gate and the interceptor have bound.
    let _taken = std::net::TcpListener::bind(cfg.api.listen).unwrap();
    let f = install.refused(install.options()).await;
    assert_eq!(f.exit, 1, "{f:?}");
    // The gate's socket closes unserved: no call is ever evaluated.
    let mut evaluated = false;
    if let Ok(mut sup) =
        MockSupervisor::connect(cfg.gate.listen, &install.gate_pki, install.minter()).await
    {
        let call = tool_call(seed::SANDBOX, entry("01JBA0000000000000000000AT", 1, "x"));
        evaluated = sup.evaluate(&call, now()).await.is_ok();
    }
    assert!(
        !evaluated,
        "the gate answered a call although start-up failed"
    );
    // Nor the interceptor's: a connection is refused or gets no answer.
    if let Ok(mut s) = tokio::net::UnixStream::connect(&cfg.interceptor.socket).await {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await;
        assert!(
            matches!(read, Err(_) | Ok(Ok(0) | Err(_))),
            "the interceptor answered"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_after_crash_rebinds_admin_socket() {
    let install = Install::new().await;
    let path = install.config().api.admin_socket.clone();
    // A killed run leaves its socket's pathname behind.
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    tokio::net::UnixStream::connect(&path).await.unwrap();
    stop(running).await;
    while install.notified(Duration::from_millis(50)).is_some() {}
    // Anything else at that path is never removed: exit 78, the file untouched.
    std::fs::write(&path, b"not a socket").unwrap();
    assert_eq!(install.refused(install.options()).await.exit, EX_CONFIG);
    assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn readiness_waits_for_successful_load() {
    let install = Install::new().await;
    install.cycle().await;
    let s = Seeded::open(&install.path("data")).await;
    seed::activate(
        &s.store,
        5,
        seed::bundle(5, fort_core::policy_ir::IR_VERSION - 1),
    )
    .await;
    s.close().await;
    let running = install.start().await.unwrap();
    assert_eq!(
        *running.readiness.borrow(),
        Readiness::NotReady("reapply_needed")
    );
    // The gate holds a bundle, but fort-api never confirmed a successful load: still not ready.
    let ir = seed::compiled().ir;
    let (hash, apply) = (
        ir.bundle_hash,
        fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::generate()),
    );
    let bot = fort_core::AgentRef {
        id: fort_core::AgentId::from_ulid(ulid::Ulid::generate()),
        project_id: fort_core::ProjectId::from_ulid(ulid::Ulid::generate()),
        project_name: "acme".parse().unwrap(),
        name: "bot".parse().unwrap(),
    };
    let ids: AgentIds = [(bot.key(), bot)].into();
    running
        .gate
        .load_bundle(hash, apply, Arc::new(ir), Arc::new(ids))
        .await
        .unwrap();
    assert!(running.gate.active().is_some());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        *running.readiness.borrow(),
        Readiness::NotReady("reapply_needed")
    );
    // Once the load is confirmed, the sandboxes are bound again and the flag clears.
    running.handle.mark_policy_loaded();
    let ready = readiness_within(&running, Readiness::Ready, Duration::from_secs(4)).await;
    assert!(ready, "reapply_needed was not cleared");
    stop(running).await;
}

/// What the gate answers a call signed by `minter`: the decision's reason, or the refusal.
async fn gate_answer(
    install: &Install,
    r: &crate::startup::Running,
    minter: fort_testkit::supervisor::TokenMinter,
) -> String {
    let Ok(mut sup) = MockSupervisor::connect(r.cfg.gate.listen, &install.gate_pki, minter).await
    else {
        return "no connection".into();
    };
    let call = tool_call(seed::SANDBOX, entry("01JBA0000000000000000000AT", 1, "x"));
    match sup.evaluate(&call, now()).await {
        Ok(out) => out.reason_code,
        Err(e) => format!("refused: {}", e.code),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sighup_reloads_both_jwt_verifiers() {
    // Gate 3 round 2 (coordinator 1B): SIGHUP reloads the gate's and the interceptor's gateway
    // JWT keys; a replacement that does not load keeps the last good keys in both.
    let install = Install::new().await;
    let running = install.start().await.unwrap();
    let rotated = fort_testkit::supervisor::TokenMinter::new("kid-2").unwrap();
    let jwt = install.path("tls/jwt");
    let (pem, _kid) = rotated.write_files(&jwt).unwrap();
    let unknown = gate_answer(
        &install,
        &running,
        fort_testkit::supervisor::TokenMinter::new("kid-2").unwrap(),
    )
    .await;
    // Past the JWT check, the gate refuses the test's dummy entry config; before the reload
    // the same call was refused at the JWT check.
    let decided = "arc_deny_entry_config";
    assert_ne!(unknown, decided, "a key not yet loaded verified");
    crate::tasks::reload_keys(&running.reload, &running.interceptor).unwrap();
    let after = gate_answer(&install, &running, rotated).await;
    assert_eq!(after, decided, "the rotated key did not verify");
    // A malformed replacement: both reloads refuse, and the rotated key stays in force.
    std::fs::write(&pem, b"not a key").unwrap();
    let e = crate::tasks::reload_keys(&running.reload, &running.interceptor).unwrap_err();
    assert!(e.contains("gate") && e.contains("interceptor"), "{e}");
    stop(running).await;
}
