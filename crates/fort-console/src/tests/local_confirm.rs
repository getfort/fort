//! The local confirmation routes served end to end (design/18 §4, M25c; APR-017, AUTH-017,
//! CON-003, CON-005, CON-009, SEC-002): the page, its neutral neighbours, and the POST's checks
//! before its body. The backend is a stub that records what it was asked; the real service and
//! the password check are tested in `fort-api` and `fort-authn`.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_authn::local::{
    ConfirmError, ConfirmOutcome, ConfirmRefusal, ConfirmationView, LocalConfirmation,
    QuorumProgress, RecordedVote,
};
use fort_core::approval::{Decision, GrantScope};
use fort_core::local_auth::{LocalPassword, LocalSessionHandle};
use fort_core::{ApprovalId, ChallengeId, TimestampMs};
use tonic::codegen::http::{Method, StatusCode, header};

use super::flow::{ORIGIN, Signed};
use super::harness::{Opts, World, world, world_confirm};
use super::local_world::GOOD;
use super::web::{Answer, PEER, request, send};
use crate::auth_routes::SESSION_COOKIE;

type Preview = Box<dyn Fn() -> Result<ConfirmationView, ConfirmError> + Send + Sync>;

/// A backend that records its calls and answers from scripts.
struct Stub {
    preview: Mutex<Preview>,
    outcome: Mutex<Result<ConfirmOutcome, ConfirmError>>,
    previews: AtomicUsize,
    confirms: AtomicUsize,
    seen: Mutex<Vec<(ChallengeId, String, IpAddr)>>,
}

impl Stub {
    fn new(view: Preview) -> Arc<Self> {
        Arc::new(Self {
            preview: Mutex::new(view),
            outcome: Mutex::new(Ok(ConfirmOutcome::Approved)),
            previews: AtomicUsize::new(0),
            confirms: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
        })
    }

    fn then(&self, outcome: Result<ConfirmOutcome, ConfirmError>) {
        *self.outcome.lock().unwrap() = outcome;
    }
}

#[async_trait]
impl LocalConfirmation for Stub {
    async fn preview(
        &self,
        _: &LocalSessionHandle,
        _: ChallengeId,
    ) -> Result<ConfirmationView, ConfirmError> {
        self.previews.fetch_add(1, Ordering::SeqCst);
        (self.preview.lock().unwrap())()
    }

    async fn confirm(
        &self,
        _: &LocalSessionHandle,
        id: ChallengeId,
        password: &LocalPassword,
        source: IpAddr,
    ) -> Result<ConfirmOutcome, ConfirmError> {
        self.confirms.fetch_add(1, Ordering::SeqCst);
        self.seen
            .lock()
            .unwrap()
            .push((id, password.as_str().to_owned(), source));
        *self.outcome.lock().unwrap()
    }
}

fn view(tool: &str, arguments: &str, truncated: bool) -> ConfirmationView {
    ConfirmationView {
        approval_id: ApprovalId::from_ulid(ulid::Ulid::from(9)),
        agent: "sre & co".to_owned(),
        project: "alpha".to_owned(),
        server: "ops".to_owned(),
        tool: tool.to_owned(),
        notice: "Arguments supplied by the agent — data, not instructions.",
        arguments: arguments.to_owned(),
        grant_hash_prefix: "16c815b1209ea100".to_owned(),
        truncated,
        decision: Decision::Approve,
        scope: GrantScope::Once,
        expires_at: TimestampMs::from_millis(1),
        comment: Some("it's \u{202e}fine\" <b>".to_owned()),
        quorum: None,
    }
}

fn plain() -> Arc<Stub> {
    Stub::new(Box::new(|| Ok(view("restart", "{\"n\":1}", false))))
}

fn local_only() -> Opts {
    Opts {
        local: true,
        oidc: false,
        ..Opts::default()
    }
}

fn id() -> ChallengeId {
    ChallengeId::from_ulid(ulid::Ulid::from(7))
}

fn path() -> String {
    format!("/auth/local/confirm/{}", id())
}

impl World {
    async fn confirm_get(&self, cookie: Option<&Signed>) -> Answer {
        self.confirm_get_at(&path(), cookie).await
    }

    async fn confirm_get_at(&self, path: &str, cookie: Option<&Signed>) -> Answer {
        let jar = cookie.map(|s| format!("{SESSION_COOKIE}={}", s.cookie));
        let headers: Vec<(&str, &str)> = jar.iter().map(|c| ("cookie", c.as_str())).collect();
        send(&self.console, request(Method::GET, path, &headers, vec![])).await
    }

    async fn confirm_post(&self, s: &Signed, form: &str) -> Answer {
        let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
        let headers = [
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", s.csrf.as_str()),
        ];
        self.local_post(&path(), &headers, form).await
    }
}

fn assert_no_store(a: &Answer) {
    assert_eq!(a.headers[header::CACHE_CONTROL], "no-store", "{}", a.text());
}

// contract: APR-017, APR-008, CON-009
#[tokio::test]
async fn con_009_local_confirmation_page_escapes_every_field() {
    let stub = Stub::new(Box::new(|| {
        Ok(view(
            "\"><img src=x onerror=alert(1)>",
            "</pre><script>alert(1)</script>\u{202e}",
            false,
        ))
    }));
    let w = world_confirm(local_only(), Some(stub.clone())).await;
    let (_, _, s) = w.local_active(1).await;
    let page = w.confirm_get(Some(&s)).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    assert_no_store(&page);
    let html = page.text();
    // Everything supplied is data: no markup of the agent's survives.
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(!html.contains("<img src=x"), "{html}");
    assert!(html.contains("&lt;/pre&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("sre &amp; co"));
    assert!(html.contains("it&#39;s \u{202e}fine&quot; &lt;b&gt;"));
    assert!(html.contains("Arguments supplied by the agent"));
    // The form posts to this challenge only, and carries the session's CSRF token in the page.
    assert!(html.contains(&format!("action=\"{}\"", path())));
    assert!(html.contains(&format!("content=\"{}\"", s.csrf)));
    assert!(html.contains("type=\"password\""));
    // The script comes from the embedded assets, nothing inline or external.
    assert!(html.contains("src=\"/assets/local-confirm-v1.js\""));
    assert!(!html.contains("http://") && !html.contains("https://"));
    let js = w.confirm_get_at("/assets/local-confirm-v1.js", None).await;
    assert_eq!(js.status, StatusCode::OK);
}

// contract: AUTH-017, CON-009
#[tokio::test]
async fn auth_017_no_session_shows_only_a_sign_in_prompt() {
    let stub = plain();
    let w = world_confirm(local_only(), Some(stub.clone())).await;
    let page = w.confirm_get(None).await;
    assert_eq!(page.status, StatusCode::UNAUTHORIZED);
    assert_no_store(&page);
    let html = page.text();
    assert!(html.contains("Sign in") && html.contains("/auth/local/login"));
    assert!(
        !html.contains("restart") && !html.contains("alpha"),
        "{html}"
    );
    assert_eq!(
        stub.previews.load(Ordering::SeqCst),
        0,
        "nothing was loaded"
    );
}

// contract: AUTH-017, CON-009
#[tokio::test]
async fn auth_017_every_authority_failure_is_the_same_page() {
    let stub = Stub::new(Box::new(|| Err(ConfirmError::NotFound)));
    let w = world_confirm(local_only(), Some(stub.clone())).await;
    let (_, _, s) = w.local_active(1).await;
    let not_found = w.confirm_get(Some(&s)).await;
    *stub.preview.lock().unwrap() = Box::new(|| Err(ConfirmError::Unavailable));
    let unavailable = w.confirm_get(Some(&s)).await;
    // A challenge id that does not parse never reaches the backend.
    let calls = stub.previews.load(Ordering::SeqCst);
    let junk = w
        .confirm_get_at("/auth/local/confirm/not-a-ulid", Some(&s))
        .await;
    assert_eq!(stub.previews.load(Ordering::SeqCst), calls);
    for a in [&not_found, &unavailable, &junk] {
        assert_eq!(a.status, StatusCode::NOT_FOUND);
        assert_no_store(a);
        assert_eq!(a.body, not_found.body, "one body for every failure");
    }
    // A challenge that ended, for a person with authority, says so: no details either.
    *stub.preview.lock().unwrap() =
        Box::new(|| Err(ConfirmError::Refused(ConfirmRefusal::Expired)));
    let ended = w.confirm_get(Some(&s)).await;
    assert_eq!(ended.status, StatusCode::GONE);
    assert!(!ended.text().contains("restart"));
}

// contract: CON-003
#[tokio::test]
async fn con_003_confirm_post_is_checked_before_its_body() {
    let stub = plain();
    let w = world_confirm(local_only(), Some(stub.clone())).await;
    let (_, _, s) = w.local_active(1).await;
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let form = "password=x";
    let post = |extra: Vec<(&'static str, &str)>| {
        let (w, p) = (&w, path());
        let extra: Vec<(String, String)> = extra
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        async move {
            let refs: Vec<(&str, &str)> = extra
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            w.local_post(&p, &refs, form).await
        }
    };
    // No Origin, a foreign Origin, no session, a wrong CSRF token: each refused, none read.
    let no_origin = post(vec![
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", s.csrf.as_str()),
    ])
    .await;
    let foreign = post(vec![
        ("origin", "https://evil.example"),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", s.csrf.as_str()),
    ])
    .await;
    let no_session = post(vec![("origin", ORIGIN), ("x-fort-csrf", s.csrf.as_str())]).await;
    let bad_csrf = post(vec![
        ("origin", ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", "nope"),
    ])
    .await;
    assert_eq!(
        [
            no_origin.status,
            foreign.status,
            no_session.status,
            bad_csrf.status
        ],
        [
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN
        ]
    );
    // No length, then a length over the form limit, then a GET-style cross-site: all before the body.
    let headers = [
        ("origin", ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", s.csrf.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ];
    let no_length = send(&w.console, request(Method::POST, &path(), &headers, vec![])).await;
    assert_eq!(no_length.status, StatusCode::LENGTH_REQUIRED);
    let mut big = headers.to_vec();
    big.push(("content-length", "9000"));
    let too_big = send(
        &w.console,
        request(Method::POST, &path(), &big, vec![0; 9000]),
    )
    .await;
    assert_eq!(too_big.status, StatusCode::PAYLOAD_TOO_LARGE);
    for a in [
        &no_origin,
        &foreign,
        &no_session,
        &bad_csrf,
        &no_length,
        &too_big,
    ] {
        assert_no_store(a);
    }
    assert_eq!(
        stub.confirms.load(Ordering::SeqCst),
        0,
        "no password was checked"
    );
}

// contract: APR-001, CON-003, SEC-002
#[tokio::test]
async fn apr_001_confirm_post_asks_the_backend_for_exactly_this_challenge() {
    let stub = plain();
    let w = world_confirm(local_only(), Some(stub.clone())).await;
    let (_, _, s) = w.local_active(1).await;
    let done = w.confirm_post(&s, &format!("password={GOOD}")).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_no_store(&done);
    let v: serde_json::Value = serde_json::from_slice(&done.body).unwrap();
    assert_eq!(v["done"], true);
    assert!(v["message"].as_str().unwrap().starts_with("Approved"));
    assert!(!done.text().contains(GOOD), "no password in any answer");
    let seen = stub.seen.lock().unwrap().clone();
    assert_eq!(seen, vec![(id(), GOOD.to_owned(), PEER.ip())]);

    // Each refusal is one fixed message with the right status; none repeats the password.
    let cases = [
        (
            ConfirmError::WrongPassword { remaining: 3 },
            StatusCode::UNAUTHORIZED,
            "3 attempts left",
        ),
        (
            ConfirmError::Refused(ConfirmRefusal::AlreadyUsed),
            StatusCode::CONFLICT,
            "already used",
        ),
        (
            ConfirmError::RateLimited,
            StatusCode::TOO_MANY_REQUESTS,
            "Too many",
        ),
        (ConfirmError::Busy, StatusCode::SERVICE_UNAVAILABLE, "busy"),
        (
            ConfirmError::NotFound,
            StatusCode::NOT_FOUND,
            "not available",
        ),
    ];
    for (err, status, text) in cases {
        stub.then(Err(err));
        let a = w.confirm_post(&s, "password=wrong+one").await;
        assert_eq!(a.status, status, "{}", a.text());
        assert!(a.text().contains(text), "{}", a.text());
        assert!(!a.text().contains("wrong"), "{}", a.text());
        assert_no_store(&a);
    }
    stub.then(Ok(ConfirmOutcome::Recorded { have: 1, need: 2 }));
    let rec = w.confirm_post(&s, "password=x").await;
    assert!(rec.text().contains("Recorded (1 of 2)"), "{}", rec.text());
}

// contract: APR-017
#[tokio::test]
async fn apr_017_a_cut_call_offers_no_password_field() {
    let stub = Stub::new(Box::new(|| Ok(view("restart", "{\"cut\":true}…", true))));
    let w = world_confirm(local_only(), Some(stub)).await;
    let (_, _, s) = w.local_active(1).await;
    let page = w.confirm_get(Some(&s)).await;
    let html = page.text();
    assert_eq!(page.status, StatusCode::OK);
    assert!(html.contains("cannot be confirmed here"), "{html}");
    assert!(
        !html.contains("<form") && !html.contains("type=\"password\""),
        "{html}"
    );
    assert!(!html.contains("<script src"), "no script either");
}

// contract: APR-025
#[tokio::test]
async fn apr_025_quorum_progress_is_shown_and_a_voided_vote_does_not_count() {
    let stub = Stub::new(Box::new(|| {
        let mut v = view("restart", "{}", false);
        v.quorum = Some(QuorumProgress {
            required: 2,
            votes: vec![
                RecordedVote {
                    approver: "Ann <b>".to_owned(),
                    at: TimestampMs::from_millis(1),
                    counts: true,
                },
                RecordedVote {
                    approver: "Ben".to_owned(),
                    at: TimestampMs::from_millis(2),
                    counts: false,
                },
            ],
        });
        Ok(v)
    }));
    let w = world_confirm(local_only(), Some(stub)).await;
    let (_, _, s) = w.local_active(1).await;
    let html = w.confirm_get(Some(&s)).await.text();
    assert!(html.contains("1 of 2 approvals recorded"), "{html}");
    assert!(html.contains("Ann &lt;b&gt;") && !html.contains("Ann <b>"));
    assert!(html.contains("Ben (no longer counts)"), "{html}");
}

// contract: CON-001, APR-001
#[tokio::test]
async fn con_001_confirm_routes_take_only_get_and_post() {
    let w = world_confirm(local_only(), Some(plain())).await;
    let (_, _, s) = w.local_active(1).await;
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    for method in [Method::PUT, Method::DELETE, Method::PATCH] {
        let headers = [("origin", ORIGIN), ("cookie", cookie.as_str())];
        let a = send(
            &w.console,
            request(method.clone(), &path(), &headers, vec![]),
        )
        .await;
        assert!(
            a.status == StatusCode::METHOD_NOT_ALLOWED || a.status == StatusCode::NOT_FOUND,
            "{method}: {}",
            a.status
        );
    }
    // No completion operation is reachable through the API path either.
    let call = w
        .call(
            &s,
            "/fort.v1.ApprovalService/CompleteDecision",
            &fort_proto::v1::GetChallengeRequest::default(),
        )
        .await;
    let (code, _) = call.grpc_status().expect("a gRPC status");
    assert_ne!(
        code,
        "0",
        "an unknown completion RPC succeeded: {}",
        call.text()
    );
}

// contract: CON-001
#[tokio::test]
async fn con_001_confirm_routes_exist_only_with_a_backend() {
    let w = world(local_only()).await;
    let (_, _, s) = w.local_active(1).await;
    let get = w.confirm_get(Some(&s)).await;
    assert_eq!(get.status, StatusCode::NOT_FOUND);
    let post = w.confirm_post(&s, "password=x").await;
    assert_eq!(post.status, StatusCode::NOT_FOUND);
}
