#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use fort_authn::client::Credential;
use fort_core::Clock;
use fort_testkit::TestClock;
use fort_testkit::idp::FakeIdp;
use fort_testkit::mcp_client::{ClientOptions, McpClientError};
use serde_json::{Value, json};

use crate::McpError;
use crate::errors::{IDP, LOGIN};
use crate::server::INSTRUCTIONS;
use crate::test_support::{
    ALICE_ACCESS, BOB_TOKEN, HOLD_DROPS, HOLD_STARTS, INITIALIZED, World, fresh_root, oidc_login,
    probe_err, probe_ok, read_frame, send, spawn_server, start,
};

// contract: OPM-002
// contract: OPM-008
#[tokio::test]
async fn opm_002_auth_propagation() {
    let w = World::new();
    let (alice, bob) = w.two_users();
    let (name, version) = ("claude code".into(), "2.1 <x>".into());
    let opts = ClientOptions {
        name,
        version,
        ..ClientOptions::default()
    };
    let a = start(&w.config(&alice), &alice, None, opts).await;
    let b = w.session(&bob).await;
    for s in [&a, &b, &a, &b] {
        probe_ok(s, json!({})).await;
    }
    let calls = w.api.calls();
    assert_eq!(calls.len(), 4);
    for (c, want) in calls
        .iter()
        .zip([ALICE_ACCESS, BOB_TOKEN, ALICE_ACCESS, BOB_TOKEN])
    {
        assert_eq!(c.metadata["authorization"], format!("Bearer {want}"));
        assert_eq!(
            c.metadata["x-fort-client"],
            concat!("fort-mcp/", env!("CARGO_PKG_VERSION"))
        );
    }
    assert_eq!(
        calls[0].metadata["x-fort-mcp-client"],
        "claude_code/2.1__x_"
    );
    assert_eq!(calls[1].metadata["x-fort-mcp-client"], "fort-test/1.0");

    // A server address naming a socket file (the admin socket) is refused before any dial…
    let sock = fresh_root().join("admin.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut cfg = w.config(&alice);
    cfg.context.server = format!("unix:{}", sock.display());
    assert!(matches!(
        crate::serve(cfg),
        Err(McpError::Config { key: "server", .. })
    ));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    // …and no production source can dial one.
    for dir in ["src", "src/tools"] {
        for e in std::fs::read_dir(format!("{}/{dir}", env!("CARGO_MANIFEST_DIR"))).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if name.contains("test") || p.extension().is_none_or(|x| x != "rs") {
                continue;
            }
            let text = std::fs::read_to_string(&p).unwrap();
            for bad in ["UnixStream", "admin.sock", "/run/fort"] {
                assert!(!text.contains(bad), "{name} mentions {bad}");
            }
        }
    }
}

// contract: OPM-002
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "refresh, IdP down and refused refresh"
)]
async fn opm_002_refresh() {
    let (idp, w) = (FakeIdp::start().await.unwrap(), World::new());
    let u = w.user();
    let Credential::Oidc {
        expires_at,
        access_token: old,
        ..
    } = oidc_login(&idp, &u, "alice").await
    else {
        panic!()
    };
    let clock = Arc::new(TestClock::new(
        expires_at.saturating_sub(Duration::from_secs(30)),
    ));
    idp.advance(Duration::from_mins(5));
    let dyn_clock: Arc<dyn Clock> = clock.clone();
    let s = Arc::new(start(&w.config(&u), &u, Some(dyn_clock), ClientOptions::default()).await);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let s = s.clone();
        set.spawn(async move { probe_ok(&s, json!({})).await });
    }
    set.join_all().await;
    let calls = w.api.calls();
    let bearers: HashSet<_> = calls
        .iter()
        .map(|c| c.metadata["authorization"].clone())
        .collect();
    assert_eq!(
        (calls.len(), bearers.len()),
        (10, 1),
        "one refresh for ten calls"
    );
    let mut saved = u.store().load("default").unwrap();
    let Credential::Oidc {
        access_token: new, ..
    } = &saved
    else {
        panic!()
    };
    assert_ne!(*new, old);
    assert!(bearers.contains(&format!("Bearer {}", new.clone().unwrap().as_str())));
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        (mode(&u.credentials()), mode(&u.dir.join("credentials"))),
        (0o600, 0o700)
    );

    // The IdP is down at the next refresh: no RPC, the IdP hint.
    clock.advance(Duration::from_hours(1));
    idp.set_offline(true);
    probe_err(&s, json!({}), "not_authenticated", Some(IDP)).await;
    // A refused refresh token ends the session: `fort login`.
    idp.set_offline(false);
    if let Credential::Oidc {
        refresh_token,
        expires_at,
        ..
    } = &mut saved
    {
        *refresh_token = Some(zeroize::Zeroizing::new("refused".into()));
        *expires_at = clock.now().saturating_add(Duration::from_secs(30));
    }
    u.store().save("default", &saved).unwrap();
    probe_err(&s, json!({}), "not_authenticated", Some(LOGIN)).await;
    assert_eq!(w.api.calls().len(), 10);
}

#[tokio::test]
async fn server_info_and_capabilities() {
    let w = World::new();
    let info = w.session(&w.user()).await.client.server_info().unwrap();
    assert_eq!(
        info["serverInfo"],
        json!({"name": "fort", "version": env!("CARGO_PKG_VERSION")})
    );
    assert_eq!(
        info["capabilities"],
        json!({"tools": {"listChanged": false}})
    );
    assert_eq!(info["instructions"], INSTRUCTIONS);
    assert_eq!(info["protocolVersion"], "2025-11-25");
}

#[tokio::test]
async fn protocol_versions() {
    let w = World::new();
    let u = w.user();
    #[rustfmt::skip]
    let cases = [("2025-03-26", "2025-03-26"), ("2025-06-18", "2025-06-18"), ("2024-11-05", "2025-11-25"), ("2026-07-28", "2025-11-25")];
    for (ask, got) in cases {
        let (mut end, _, _task) = spawn_server(&w.config(&u), &u, None, false);
        let init = crate::test_support::INIT.replace("2025-11-25", ask);
        send(&mut end, &init).await;
        let resp: Value = serde_json::from_str(&read_frame(&mut end).await).unwrap();
        assert_eq!(resp["result"]["protocolVersion"], got, "asked {ask}");
        send(&mut end, INITIALIZED).await;
    }
}

#[tokio::test]
async fn read_only_removes_mutating() {
    let w = World::new();
    let u = w.user();
    for read_only in [false, true] {
        let mut cfg = w.config(&u);
        cfg.read_only = read_only;
        let s = start(&cfg, &u, None, ClientOptions::default()).await;
        let tools = s.client.list_tools().await.unwrap();
        let names: HashSet<_> = tools.iter().map(|t| t.name.as_ref()).collect();
        assert!(names.contains("fort_probe"));
        assert_eq!(
            names.contains("approve") && names.contains("stop_all"),
            !read_only
        );
        match s.client.call("approve", json!({})).await {
            Err(McpClientError::Rpc { code: -32602, .. }) => assert!(read_only),
            r => assert_eq!((r.unwrap().is_error, read_only), (Some(false), false)),
        }
    }
}

#[tokio::test]
async fn cancel_drops_handler() {
    let w = World::new();
    let (_, bob) = w.two_users();
    let s = w.session(&bob).await;
    let after = Duration::from_millis(200);
    s.client
        .call_then_cancel("fort_probe_hold", json!({}), after)
        .await
        .unwrap();
    assert_eq!(
        HOLD_STARTS.load(SeqCst),
        1,
        "the handler runs when the cancel arrives"
    );
    for _ in 0..50 {
        if HOLD_DROPS.load(SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    assert_eq!(
        HOLD_DROPS.load(SeqCst),
        1,
        "the handler was not dropped within 1 s"
    );
    probe_ok(&s, json!({})).await;
    assert!(
        !s.frames.text().contains(r#""message":"cancelled""#),
        "the cancelled call got a reply"
    );
}
