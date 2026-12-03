//! Every local POST, before and while its body is read (CON-003), the sign-in page's per-peer
//! limit (AUTH-018), Safari on plain HTTP, and no secret in an answer, header or log line
//! (SEC-002).

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tonic::body::Body;
use tonic::codegen::http::{Method, Request, StatusCode};
use tonic::transport::server::TcpConnectInfo;
use tracing_subscriber::fmt::MakeWriter;

use super::flow::ORIGIN;
use super::harness::{OpenBody, Opts, World, world};
use super::local_world::{GOOD, NEXT, TEMP, enc};
use super::web::{Answer, PEER, read};
use crate::auth_routes::SESSION_COOKIE;
use crate::local::{LOGIN_CONTEXT_COOKIE, SETUP_COOKIE};

fn local_only() -> Opts {
    Opts {
        local: true,
        oidc: false,
        ..Opts::default()
    }
}

/// A POST with `headers` and a body that sends `first` and then never ends, from `peer`.
async fn open_post(
    w: &World,
    path: &str,
    headers: &[(&str, &str)],
    first: &str,
    peer: SocketAddr,
) -> Answer {
    let mut b = Request::builder().method(Method::POST).uri(path);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b.body(Body::new(OpenBody::new(first))).unwrap();
    req.extensions_mut().insert(TcpConnectInfo {
        local_addr: None,
        remote_addr: Some(peer),
    });
    let svc = w.console.clone();
    let resp = tower::ServiceExt::oneshot(svc, req).await.unwrap();
    read(resp).await
}

/// A GET of `path` from `peer` with `headers`.
async fn get_from(w: &World, path: &str, headers: &[(&str, &str)], peer: SocketAddr) -> Answer {
    let mut b = Request::builder().method(Method::GET).uri(path);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let mut req = b.body(Body::empty()).unwrap();
    req.extensions_mut().insert(TcpConnectInfo {
        local_addr: None,
        remote_addr: Some(peer),
    });
    read(
        tower::ServiceExt::oneshot(w.console.clone(), req)
            .await
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn con_003_every_local_post_checks_before_body() {
    // contract: CON-003
    let w = world(local_only()).await;
    // A live context, setup cookie and session for each route.
    let (_, ctx) = w.local_page("/auth/local/login", None).await;
    let login_cookie = format!("{LOGIN_CONTEXT_COOKIE}={}", ctx.cookie.unwrap());
    let (_, waiting) = w.local_person(1).await;
    let temp = w.local_login(waiting.as_str(), TEMP).await;
    let setup_cookie = format!("{SETUP_COOKIE}={}", temp.cookie(SETUP_COOKIE).unwrap());
    let (_, setup_page) = w.local_page("/auth/local/setup", Some(&setup_cookie)).await;
    let setup_csrf = {
        let text = w
            .local_page("/auth/local/setup", Some(&setup_cookie))
            .await
            .0
            .text();
        let tag = "name=\"fort-csrf\" content=\"";
        let at = text.find(tag).unwrap() + tag.len();
        text[at..].split('"').next().unwrap().to_owned()
    };
    let _ = setup_page;
    let (_, _, s) = w.local_active(2).await;
    let session_cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let routes = [
        (
            "/auth/local/login",
            login_cookie.as_str(),
            ctx.csrf.as_str(),
        ),
        (
            "/auth/local/setup",
            setup_cookie.as_str(),
            setup_csrf.as_str(),
        ),
        (
            "/auth/local/password",
            session_cookie.as_str(),
            s.csrf.as_str(),
        ),
    ];
    for (path, cookie, csrf) in routes {
        let form = [
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", "100"),
        ];
        let cases: [Vec<(&str, &str)>; 3] = [
            vec![
                ("origin", "https://evil.example"),
                ("cookie", cookie),
                ("x-fort-csrf", csrf),
            ],
            vec![("cookie", cookie), ("x-fort-csrf", csrf)],
            vec![
                ("origin", ORIGIN),
                ("cookie", cookie),
                ("x-fort-csrf", "wrong"),
            ],
        ];
        for case in cases {
            let mut all = form.to_vec();
            all.extend(case);
            let a = tokio::time::timeout(
                Duration::from_secs(4),
                open_post(&w, path, &all, "a=", PEER),
            )
            .await
            .expect("answered before the body ended");
            assert!(
                matches!(a.status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED),
                "{path} {all:?}: {}",
                a.status
            );
        }
    }
    // A body longer than declared is cut at 8 KiB and refused.
    let (_, ctx) = w.local_page("/auth/local/login", None).await;
    let cookie = format!("{LOGIN_CONTEXT_COOKIE}={}", ctx.cookie.unwrap());
    let headers = [
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", "10"),
        ("origin", ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", ctx.csrf.as_str()),
    ];
    let long = "a".repeat(9 * 1024);
    let req = super::web::request(
        Method::POST,
        "/auth/local/login",
        &headers,
        long.into_bytes(),
    );
    let a = super::web::send(&w.console, req).await;
    assert_eq!(a.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", a.text());
    // A stalled body is refused when its 5 s run out.
    let (_, ctx) = w.local_page("/auth/local/login", None).await;
    let cookie = format!("{LOGIN_CONTEXT_COOKIE}={}", ctx.cookie.unwrap());
    let headers = [
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", "100"),
        ("origin", ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", ctx.csrf.as_str()),
    ];
    let a = tokio::time::timeout(
        Duration::from_secs(9),
        open_post(&w, "/auth/local/login", &headers, "username=", PEER),
    )
    .await
    .unwrap();
    assert_eq!(a.status, StatusCode::REQUEST_TIMEOUT, "{}", a.text());
}

#[tokio::test]
async fn auth_018_local_login_page_rate_limited() {
    // contract: AUTH-018
    let w = world(Opts {
        login_limit: 3,
        ..local_only()
    })
    .await;
    let (_, name) = w.local_person(1).await;
    let other: SocketAddr = "192.0.2.77:40000".parse().unwrap();
    // Another peer's page first; then one peer floods.
    let theirs = get_from(&w, "/auth/local/login", &[], other).await;
    assert_eq!(theirs.status, StatusCode::OK);
    for n in 0..10 {
        let a = get_from(&w, "/auth/local/login", &[], PEER).await;
        let want = if n < 3 {
            StatusCode::OK
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        assert_eq!(a.status, want, "request {n}");
        if n >= 3 {
            assert!(
                a.cookie(LOGIN_CONTEXT_COOKIE).is_none(),
                "a refused peer stores nothing"
            );
        }
    }
    // The other peer's context survived and still signs in.
    let ctx_cookie = format!(
        "{LOGIN_CONTEXT_COOKIE}={}",
        theirs.cookie(LOGIN_CONTEXT_COOKIE).unwrap()
    );
    let text = theirs.text();
    let tag = "name=\"fort-csrf\" content=\"";
    let at = text.find(tag).unwrap() + tag.len();
    let csrf = text[at..].split('"').next().unwrap();
    let form = format!("username={}&password={}", enc(name.as_str()), enc(TEMP));
    let len = form.len().to_string();
    let headers = [
        ("content-type", "application/x-www-form-urlencoded"),
        ("content-length", len.as_str()),
        ("origin", ORIGIN),
        ("cookie", ctx_cookie.as_str()),
        ("x-fort-csrf", csrf),
    ];
    let mut req = super::web::request(
        Method::POST,
        "/auth/local/login",
        &headers,
        form.into_bytes(),
    );
    req.extensions_mut().insert(TcpConnectInfo {
        local_addr: None,
        remote_addr: Some(other),
    });
    assert_eq!(
        super::web::send(&w.console, req).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn local_login_page_explains_safari_on_plain_http() {
    let w = world(local_only()).await;
    let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15";
    let a = get_from(&w, "/auth/local/login", &[("user-agent", safari)], PEER).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.text().contains("Use the HTTPS console"), "{}", a.text());
    assert!(
        a.cookie(LOGIN_CONTEXT_COOKIE).is_none(),
        "no context it could never use"
    );
}

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buf {
    type Writer = Buf;
    fn make_writer(&'a self) -> Buf {
        self.clone()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn sec_002_local_password_not_in_response_or_log() {
    // contract: SEC-002
    let buf = Buf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let w = world(local_only()).await;
    let (_, name, s) = w.local_active(1).await;
    let answers = [
        w.local_login(name.as_str(), NEXT).await,
        w.local_login(name.as_str(), GOOD).await,
        w.local_change(&s, NEXT, GOOD).await,
        w.local_change(&s, GOOD, NEXT).await,
    ];
    let records: String = w
        .ledger
        .records()
        .iter()
        .map(|r| format!("{:?}", r.body()))
        .collect();
    let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    let headers: String = answers.iter().map(|a| format!("{:?}", a.headers)).collect();
    for text in answers
        .iter()
        .map(Answer::text)
        .chain([records, logs, headers])
    {
        for secret in [GOOD, NEXT, TEMP, &enc(GOOD), &enc(NEXT)] {
            assert!(!text.contains(secret), "{text}");
        }
    }
    let _ = std::io::stderr().flush();
}

/// One new sign-in at the principal's cap ends exactly one session, the one this store picks
/// (the least recently used), never a second one through fort-authn's registry.
#[tokio::test]
async fn local_cap_evicts_exactly_one() {
    let w = world(Opts {
        per_principal: Some(2),
        ..local_only()
    })
    .await;
    let (_, name, a) = w.local_active(1).await;
    w.advance(Duration::from_secs(5));
    let b = w
        .local_signed(&w.local_login(name.as_str(), GOOD).await)
        .await;
    w.advance(Duration::from_secs(5));
    // A is used again, so B is now the least recently used.
    let get = fort_proto::v1::GetAgentRequest {
        agent_id: ulid::Ulid::generate().to_string(),
    };
    let used = w.call(&a, "/fort.v1.AgentService/GetAgent", &get).await;
    assert_eq!(used.status, StatusCode::OK, "{}", used.text());
    w.advance(Duration::from_secs(5));
    let c = w
        .local_signed(&w.local_login(name.as_str(), GOOD).await)
        .await;
    assert_eq!(
        w.session_info(&b.cookie).await.status,
        StatusCode::UNAUTHORIZED,
        "B ended"
    );
    assert_eq!(
        w.session_info(&a.cookie).await.status,
        StatusCode::OK,
        "A stays"
    );
    assert_eq!(
        w.session_info(&c.cookie).await.status,
        StatusCode::OK,
        "C is the new one"
    );
}

/// Sign-ins in flight (allocated in fort-authn before the console stores them) never make the
/// registry end a console session: at a cap of 3, with A used again and two allocations
/// pending, the next sign-in ends B (least recently used) and A stays.
#[tokio::test]
async fn local_concurrent_sign_ins_never_evict_a_live_session() {
    let w = world(Opts {
        per_principal: Some(3),
        ..local_only()
    })
    .await;
    let (_, name, first) = w.local_active(1).await;
    w.advance(Duration::from_secs(5));
    let second = w
        .local_signed(&w.local_login(name.as_str(), GOOD).await)
        .await;
    w.advance(Duration::from_secs(5));
    let third = w
        .local_signed(&w.local_login(name.as_str(), GOOD).await)
        .await;
    w.advance(Duration::from_secs(5));
    let get = fort_proto::v1::GetAgentRequest {
        agent_id: ulid::Ulid::generate().to_string(),
    };
    let used = w.call(&first, "/fort.v1.AgentService/GetAgent", &get).await;
    assert_eq!(used.status, StatusCode::OK, "{}", used.text());
    // Two sign-ins in flight: sessions fort-authn allocated that the console never stored.
    let auth = w.console.auth_state.local.as_ref().unwrap().auth.clone();
    let mut pending = Vec::new();
    for n in 0..2u8 {
        let peer = std::net::IpAddr::from([192, 0, 2, 100 + n]);
        let password = fort_core::local_auth::LocalPassword::new(GOOD.to_owned()).unwrap();
        pending.push(auth.login(name.as_str(), &password, peer).await.unwrap());
    }
    w.advance(Duration::from_secs(5));
    let newest = w
        .local_signed(&w.local_login(name.as_str(), GOOD).await)
        .await;
    assert_eq!(
        w.session_info(&second.cookie).await.status,
        StatusCode::UNAUTHORIZED,
        "B ended"
    );
    for (s, which) in [(&first, "A"), (&third, "C"), (&newest, "F")] {
        assert_eq!(
            w.session_info(&s.cookie).await.status,
            StatusCode::OK,
            "{which} stays"
        );
    }
    drop(pending);
}
