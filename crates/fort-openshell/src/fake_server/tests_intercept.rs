//! The interceptor client (design/07; L-F1, L-F3, L-F7) and the provider-refresh RPCs.

use std::sync::Arc;
use std::time::Duration;

use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use tonic::Code;
use tonic_types::StatusExt as _;

use super::tests_support::*;
use super::{
    FakeJwt, FakeOpenShellServer, FakeServerOptions, InterceptPhase, InterceptorEndpoint,
    InterceptorTarget,
};
use crate::pb::openshell::v1;

const OP1: &str = "44444444-0000-4000-8000-000000000001";

async fn intercepted(i: TestInterceptor) -> FakeOpenShellServer {
    let url = serve_tcp(i).await;
    let target = InterceptorTarget {
        validate: Some(("fort".to_owned(), InterceptorEndpoint::Http(url.clone()))),
        post_commit: Some(("fort-audit".to_owned(), InterceptorEndpoint::Http(url))),
        jwt: None,
    };
    FakeOpenShellServer::start(FakeServerOptions {
        interceptor: Some(target),
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn openshell_server_interceptor_validate_then_post_commit() {
    let i = TestInterceptor::default();
    let s = intercepted(i.clone()).await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    c.create_sandbox(create("i1", OP1, &[])).await.unwrap();
    let req = v1::CreateProviderRequest {
        workspace_scope: ws(WS),
        provider: Some(provider("gh", "s3cr3t")),
        ..Default::default()
    };
    c.create_provider(req).await.unwrap();

    let seen = i.seen.lock().unwrap().clone();
    let order: Vec<_> = seen
        .iter()
        .map(|x| (x.method.as_str(), x.validate))
        .collect();
    assert_eq!(
        order,
        [
            ("CreateSandbox", true),
            ("CreateSandbox", false),
            ("CreateProvider", true),
            ("CreateProvider", false)
        ]
    );
    assert_eq!(
        (seen[0].binding_id.as_str(), seen[1].binding_id.as_str()),
        ("arc-v-create-sandbox", "arc-pc-create-sandbox"),
        "the binding ids of Fort's manifest (design/07 §2.3)"
    );
    assert_eq!(
        seen[0].principal.get("subject").map(String::as_str),
        Some("fortd"),
        "the operator certificate's subject (L-B2), not its issuer"
    );
    assert_eq!(
        seen[0].principal.get("kind").map(String::as_str),
        Some("operator")
    );
    assert!(
        seen[0].json.fields.contains_key("workspaceScope"),
        "ProtoJSON is lowerCamelCase"
    );
    assert!(
        seen.iter()
            .all(|x| !format!("{:?}", x.json).contains("s3cr3t")),
        "secret fields omitted"
    );
    assert!(seen.iter().all(|x| x.bearer.is_none()));
}

#[tokio::test]
async fn openshell_server_interceptor_denies_and_skips_post_commit_on_replay() {
    let deny = TestInterceptor {
        deny: true,
        ..Default::default()
    };
    let s = intercepted(deny).await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    let err = c.create_sandbox(create("i2", OP1, &[])).await.unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (Code::PermissionDenied, "denied by test")
    );
    assert!(s.sandboxes().is_empty());

    let allow = TestInterceptor::default();
    let s = intercepted(allow.clone()).await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    c.create_sandbox(create("i2", OP1, &[])).await.unwrap();
    c.create_sandbox(create("i2", OP1, &[])).await.unwrap();
    let phases: Vec<_> = allow
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|x| x.validate)
        .collect();
    assert_eq!(
        phases,
        [true, false, true],
        "validate re-runs on a replay, post-commit does not (L-F3)"
    );
}

#[tokio::test]
async fn openshell_server_interceptor_post_commit_cancelled_on_disconnect() {
    let slow = TestInterceptor {
        delay: Duration::from_millis(300),
        ..Default::default()
    };
    let entered = slow.post_commit_entered.clone();
    let s = intercepted(slow).await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    let mut caller = c.clone();
    let call = tokio::spawn(async move { caller.create_sandbox(create("i3", OP1, &[])).await });
    // The commit happened and post-commit is under way: now the caller goes away.
    tokio::time::timeout(Duration::from_secs(10), entered.notified())
        .await
        .unwrap();
    call.abort();
    let _ = call.await;
    let started = (
        String::from("CreateSandbox"),
        InterceptPhase::PostCommitStarted,
    );
    let done = (
        String::from("CreateSandbox"),
        InterceptPhase::PostCommitDone,
    );
    // Past the interceptor's delay: had the post-commit survived the caller, it would be done.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let calls = s.interceptor_calls();
    assert!(calls.contains(&started));
    assert!(
        !calls.contains(&done),
        "cancelled with the caller, not completed"
    );
    c.create_sandbox(create("i3", OP1, &[])).await.unwrap();
    let count = s
        .interceptor_calls()
        .iter()
        .filter(|x| **x == started)
        .count();
    assert_eq!(count, 1, "a replay does not re-send post-commit");
}

#[tokio::test]
async fn openshell_server_interceptor_fails_closed_when_unreachable() {
    let target = InterceptorTarget {
        validate: Some((
            "fort".to_owned(),
            InterceptorEndpoint::Http("http://127.0.0.1:1".to_owned()),
        )),
        ..Default::default()
    };
    let s = FakeOpenShellServer::start(FakeServerOptions {
        interceptor: Some(target),
    })
    .await
    .unwrap();
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    let err = c.create_sandbox(create("i4", OP1, &[])).await.unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert!(err.message().contains("failed closed"));
    let get = v1::GetWorkspaceRequest {
        name: WS.to_owned(),
    };
    assert!(
        c.get_workspace(get).await.is_ok(),
        "reads are not intercepted"
    );
}

#[tokio::test]
async fn openshell_server_interceptor_unix_socket_with_extension_jwt() {
    let dir = std::env::temp_dir().join(format!("fort-fake-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("fort.sock");
    let _ = std::fs::remove_file(&sock);
    let i = TestInterceptor::default();
    serve_unix(i.clone(), &sock);
    let target = InterceptorTarget {
        validate: Some(("fort".to_owned(), InterceptorEndpoint::Unix(sock.clone()))),
        post_commit: None,
        jwt: Some(FakeJwt {
            gateway_id: "gw1".to_owned(),
            kid: "k1".to_owned(),
        }),
    };
    let s = FakeOpenShellServer::start(FakeServerOptions {
        interceptor: Some(target),
    })
    .await
    .unwrap();
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    c.create_sandbox(create("i5", OP1, &[])).await.unwrap();

    let pem = s.jwt_public_key_pem().unwrap();
    let key = DecodingKey::from_ed_pem(pem.as_bytes()).unwrap();
    let mut v = Validation::new(Algorithm::EdDSA);
    v.set_audience(&["urn:openshell:extension:interceptor:fort"]);
    v.set_issuer(&["openshell-gateway:gw1"]);
    let seen = i.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let token = seen[0]
        .bearer
        .as_deref()
        .and_then(|b| b.strip_prefix("Bearer "))
        .unwrap();
    let header = jsonwebtoken::decode_header(token).unwrap();
    assert_eq!(
        (header.typ.as_deref(), header.kid.as_deref()),
        (Some("openshell-ext+jwt"), Some("k1"))
    );
    let claims = jsonwebtoken::decode::<serde_json::Value>(token, &key, &v)
        .unwrap()
        .claims;
    assert_eq!(claims["caller_kind"], "gateway");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn fake_server_overlapping_retries_have_one_effect() {
    // contract: RTM-006
    let slow = TestInterceptor {
        validate_delay: Duration::from_millis(150),
        ..Default::default()
    };
    let s = intercepted(slow).await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    c.create_sandbox(create("i6", OP1, &[])).await.unwrap();
    let update = v1::UpdateConfigRequest {
        workspace_scope: ws(WS),
        sandbox: "i6".to_owned(),
        policy: Some(policy(&["/tmp"], "arc_egress_b")),
        request_id: "44444444-0000-4000-8000-000000000006".to_owned(),
        ..Default::default()
    };
    let (mut c1, mut c2) = (c.clone(), c.clone());
    let (first, second) = tokio::join!(
        c1.update_config(update.clone()),
        c2.update_config(update.clone())
    );
    // As v0.1.5 does (SPA-620): both are validated first, then claimed. The second claim either
    // finds the first one's stored success (the same answer) or arrives while the first is still
    // unconfirmed (REQUEST_OUTCOME_UNCERTAIN), depending on timing. Either way there is one effect.
    let ok = match (first, second) {
        (Ok(one), Ok(two)) => {
            let (one, two) = (one.into_inner(), two.into_inner());
            assert_eq!(one, two, "the stored success");
            one
        }
        (Ok(ok), Err(e)) | (Err(e), Ok(ok)) => {
            assert_eq!(e.code(), Code::FailedPrecondition, "{e:?}");
            let reason = e.get_error_details().error_info().map(|i| i.reason.clone());
            assert_eq!(reason.as_deref(), Some("REQUEST_OUTCOME_UNCERTAIN"));
            ok.into_inner()
        }
        other => panic!("one runs: {other:?}"),
    };
    let again = c.update_config(update).await.unwrap().into_inner();
    assert_eq!(again, ok, "the stored success");
    assert_eq!(s.sandboxes()[0].revisions.len(), 2, "one new revision");
    let post_commits = s
        .interceptor_calls()
        .iter()
        .filter(|(rpc, p)| rpc == "UpdateConfig" && *p == InterceptPhase::PostCommitStarted)
        .count();
    assert_eq!(post_commits, 1);
}

#[tokio::test]
async fn openshell_server_unix_forwarder_stops_with_the_server() {
    let cancel = tokio_util::sync::CancellationToken::new();
    let path = std::env::temp_dir().join("fort-fake-no-such.sock");
    let addr = super::interceptor::forward(path, cancel.clone())
        .await
        .unwrap();
    assert!(
        tokio::net::TcpStream::connect(addr).await.is_ok(),
        "listening"
    );
    cancel.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        tokio::net::TcpStream::connect(addr).await.is_err(),
        "closed on shutdown"
    );
}

// SPA-620 (as v0.1.5's `multiplex.rs` orders it): the interceptor runs before the request_id is
// claimed, so a denied call claims nothing. The same id sent again is validated again and, once
// allowed, applied: it is never told uncertain because of the denial.
#[tokio::test]
async fn fake_server_denial_claims_nothing() {
    let once = TestInterceptor {
        deny_next: Arc::new(std::sync::atomic::AtomicU32::new(1)),
        ..Default::default()
    };
    let s = intercepted(once.clone()).await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    let err = c.create_sandbox(create("i7", OP1, &[])).await.unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert!(s.sandboxes().is_empty());
    c.create_sandbox(create("i7", OP1, &[])).await.unwrap();
    assert_eq!(s.sandboxes().len(), 1, "applied once allowed");
    let validated = once
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|x| x.validate)
        .count();
    assert_eq!(validated, 2, "each send is validated");
}

// The same id with another payload is refused, after validation, and applies nothing.
#[tokio::test]
async fn fake_server_mismatch_is_refused_after_validate() {
    let allow = TestInterceptor::default();
    let s = intercepted(allow.clone()).await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    c.create_sandbox(create("i8", OP1, &[])).await.unwrap();
    let other = create("i9", OP1, &[]);
    let err = c.create_sandbox(other).await.unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(
        err.message(),
        "request_id was already used with a different payload"
    );
    assert_eq!(s.sandboxes().len(), 1);
    let validated = allow
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|x| x.validate)
        .count();
    assert_eq!(validated, 2, "validated before it is refused");
}
