//! The apply pre-approval confirmation routes served end to end (design/18 §4, M08h5; AUTH-019,
//! CON-001, CON-003, CON-010, SEC-002): the page and its neighbours, the POST's checks before
//! its body, and the sign-in that returns to the page. The backend is a stub that records what
//! it was asked; the real service is tested in `fort-api`, the password check in `fort-authn`.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_authn::local::{
    ApplyConfirmOutcome, ApplyConfirmationView, ApplyWidening, ConfirmError, ConfirmRefusal,
    LocalApplyConfirmation,
};
use fort_core::local_auth::{LocalPassword, LocalSessionHandle};
use fort_core::{ChallengeId, TimestampMs};
use tonic::codegen::http::{Method, StatusCode, header};

use super::flow::{ORIGIN, Signed};
use super::harness::{Opts, World, world, world_apply};
use super::local_world::GOOD;
use super::web::{Answer, request, send};
use crate::auth_routes::SESSION_COOKIE;
use crate::local::LOGIN_CONTEXT_COOKIE;

type Preview = Box<dyn Fn() -> Result<ApplyConfirmationView, ConfirmError> + Send + Sync>;

/// A backend that records its calls and answers from scripts.
struct Stub {
    preview: Mutex<Preview>,
    outcome: Mutex<Result<ApplyConfirmOutcome, ConfirmError>>,
    previews: AtomicUsize,
    confirms: AtomicUsize,
    seen: Mutex<Vec<(ChallengeId, String, IpAddr)>>,
}

impl Stub {
    fn new(view: Preview) -> Arc<Self> {
        Arc::new(Self {
            preview: Mutex::new(view),
            outcome: Mutex::new(Ok(ApplyConfirmOutcome::Confirmed {
                valid_until: TimestampMs::from_millis(1),
            })),
            previews: AtomicUsize::new(0),
            confirms: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl LocalApplyConfirmation for Stub {
    async fn preview(
        &self,
        _: &LocalSessionHandle,
        _: ChallengeId,
    ) -> Result<ApplyConfirmationView, ConfirmError> {
        self.previews.fetch_add(1, Ordering::SeqCst);
        (self.preview.lock().unwrap())()
    }

    async fn confirm(
        &self,
        _: &LocalSessionHandle,
        id: ChallengeId,
        password: &LocalPassword,
        source: IpAddr,
    ) -> Result<ApplyConfirmOutcome, ConfirmError> {
        self.confirms.fetch_add(1, Ordering::SeqCst);
        self.seen
            .lock()
            .unwrap()
            .push((id, password.as_str().to_owned(), source));
        *self.outcome.lock().unwrap()
    }
}

const EVIL: &str =
    "\"><img src=x onerror=alert(1)></pre><script>alert(1)</script>\u{202e}\u{200b}\u{85}";

fn view(text: &str) -> ApplyConfirmationView {
    ApplyConfirmationView {
        approver: format!("ann{text}"),
        bundle_hash: format!("sha256:aa{text}"),
        base_hash: "sha256:bb".to_owned(),
        base_ir_hash: "11".to_owned(),
        new_ir_hash: "22".to_owned(),
        widenings: vec![ApplyWidening {
            d_code: format!("D101{text}"),
            scope: format!("proj{text}"),
            subject: format!("sre/worker{text}"),
            detail: format!("adds an allow{text}"),
        }],
        requirements: vec![format!("policy:apply@project:{text}")],
        expires_at: TimestampMs::from_millis(1),
    }
}

fn plain() -> Arc<Stub> {
    Stub::new(Box::new(|| Ok(view(""))))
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
    format!("/auth/local/apply/{}", id())
}

impl World {
    async fn apply_get(&self, cookie: Option<&Signed>) -> Answer {
        self.apply_get_at(&path(), cookie).await
    }

    async fn apply_get_at(&self, path: &str, cookie: Option<&Signed>) -> Answer {
        let jar = cookie.map(|s| format!("{SESSION_COOKIE}={}", s.cookie));
        let headers: Vec<(&str, &str)> = jar.iter().map(|c| ("cookie", c.as_str())).collect();
        send(&self.console, request(Method::GET, path, &headers, vec![])).await
    }

    async fn apply_post(&self, s: &Signed, form: &str) -> Answer {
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

// contract: CON-010, SEC-002
#[tokio::test]
async fn con_010_local_apply_confirmation_escapes_markup() {
    let stub = Stub::new(Box::new(|| Ok(view(EVIL))));
    let w = world_apply(local_only(), Some(stub.clone())).await;
    let (_, _, s) = w.local_active(1).await;
    let page = w.apply_get(Some(&s)).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    assert_no_store(&page);
    let html = page.text();
    // Everything the diff or a person supplied is data: no markup of theirs survives.
    assert!(!html.contains("<script>alert"), "{html}");
    assert!(!html.contains("<img src=x"), "{html}");
    assert!(!html.contains("</pre><script"), "{html}");
    assert_eq!(
        html.matches("&lt;script&gt;alert(1)&lt;/script&gt;")
            .count(),
        7,
        "{html}"
    );
    // The form posts to this challenge only, carries the session's CSRF token, and the script is
    // the embedded asset.
    assert!(html.contains(&format!("action=\"{}\"", path())));
    assert!(html.contains(&format!("content=\"{}\"", s.csrf)));
    assert!(html.contains("type=\"password\""));
    assert!(html.contains("src=\"/assets/local-confirm-v1.js\""));
    assert!(!html.contains("http://") && !html.contains("https://"));
}

// contract: CON-003
#[tokio::test]
async fn con_003_local_apply_confirm_responses_no_store() {
    let stub = plain();
    let w = world_apply(local_only(), Some(stub.clone())).await;
    let (_, _, s) = w.local_active(1).await;
    let mut all = vec![
        w.apply_get(Some(&s)).await,
        w.apply_get(None).await,
        w.apply_get_at("/auth/local/apply/not-a-ulid", Some(&s))
            .await,
        w.apply_post(&s, "password=").await,
        w.apply_post(&s, &format!("password={GOOD}")).await,
    ];
    *stub.preview.lock().unwrap() = Box::new(|| Err(ConfirmError::NotFound));
    all.push(w.apply_get(Some(&s)).await);
    *stub.preview.lock().unwrap() =
        Box::new(|| Err(ConfirmError::Refused(ConfirmRefusal::Expired)));
    all.push(w.apply_get(Some(&s)).await);
    *stub.outcome.lock().unwrap() = Err(ConfirmError::Refused(ConfirmRefusal::AlreadyUsed));
    all.push(w.apply_post(&s, &format!("password={GOOD}")).await);
    for a in &all {
        assert_no_store(a);
    }
}

// contract: AUTH-019, CON-009
#[tokio::test]
async fn auth_019_apply_confirmation_get_without_session_shows_sign_in_only() {
    let stub = Stub::new(Box::new(|| Ok(view("-secret"))));
    let w = world_apply(local_only(), Some(stub.clone())).await;
    let (_, _, _s) = w.local_active(1).await;
    let page = w.apply_get(None).await;
    assert_eq!(page.status, StatusCode::UNAUTHORIZED);
    assert_no_store(&page);
    let html = page.text();
    // No widening, hash or login: only a link to sign in that returns here.
    assert!(
        !html.contains("secret") && !html.contains("D101") && !html.contains("sha256"),
        "{html}"
    );
    let back = format!("%2Fauth%2Flocal%2Fapply%2F{}", id());
    assert!(
        html.contains(&format!("/auth/local/login?return={back}")),
        "{html}"
    );
    assert_eq!(
        stub.previews.load(Ordering::SeqCst),
        0,
        "nothing was loaded"
    );
    // Sign-in with that return path comes back to the page; a path off this origin does not.
    for (given, want) in [
        (back.as_str(), path()),
        ("%2F%2Fevil.example%2Fx", "/".to_owned()),
        ("https%3A%2F%2Fevil.example", "/".to_owned()),
    ] {
        let (_, ctx) = w
            .local_page(&format!("/auth/local/login?return={given}"), None)
            .await;
        let cookie = format!("{LOGIN_CONTEXT_COOKIE}={}", ctx.cookie.unwrap());
        let headers = [
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", ctx.csrf.as_str()),
        ];
        let form = format!("username=person-1&password={GOOD}");
        let done = w.local_post("/auth/local/login", &headers, &form).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.text());
        let v: serde_json::Value = serde_json::from_slice(&done.body).unwrap();
        assert_eq!(v["redirect"], want, "return {given}");
    }
}

// contract: CON-003
#[tokio::test]
async fn con_003_local_apply_confirmation_cross_origin_denied() {
    let stub = plain();
    let w = world_apply(local_only(), Some(stub.clone())).await;
    let (_, _, s) = w.local_active(1).await;
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let post = |extra: Vec<(&'static str, String)>| {
        let (w, p) = (&w, path());
        async move {
            let refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (*k, v.as_str())).collect();
            w.local_post(&p, &refs, "password=x").await
        }
    };
    let no_origin = post(vec![
        ("cookie", cookie.clone()),
        ("x-fort-csrf", s.csrf.clone()),
    ])
    .await;
    let foreign = post(vec![
        ("origin", "https://evil.example".to_owned()),
        ("cookie", cookie.clone()),
        ("x-fort-csrf", s.csrf.clone()),
    ])
    .await;
    let no_session = post(vec![
        ("origin", ORIGIN.to_owned()),
        ("x-fort-csrf", s.csrf.clone()),
    ])
    .await;
    let bad_csrf = post(vec![
        ("origin", ORIGIN.to_owned()),
        ("cookie", cookie.clone()),
        ("x-fort-csrf", "nope".to_owned()),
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
    for a in [&no_origin, &foreign, &no_session, &bad_csrf] {
        assert_no_store(a);
    }
    assert_eq!(
        stub.confirms.load(Ordering::SeqCst),
        0,
        "no password was checked"
    );
}

// contract: AUTH-019, CON-003, SEC-002
#[tokio::test]
async fn auth_019_apply_confirm_post_asks_the_backend_for_exactly_this_challenge() {
    let stub = plain();
    let w = world_apply(local_only(), Some(stub.clone())).await;
    let (_, _, s) = w.local_active(1).await;
    let done = w.apply_post(&s, &format!("password={GOOD}")).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    let v: serde_json::Value = serde_json::from_slice(&done.body).unwrap();
    assert_eq!(v["done"], true);
    assert!(v["message"].as_str().unwrap().starts_with("Pre-approved"));
    assert!(!done.text().contains(GOOD), "no password in any answer");
    let seen = stub.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].0, seen[0].1.as_str()), (id(), GOOD));
    // A wrong password and a refusal are fixed messages that repeat nothing.
    *stub.outcome.lock().unwrap() = Err(ConfirmError::WrongPassword { remaining: 3 });
    let wrong = w.apply_post(&s, "password=nope").await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(wrong.text().contains("3 attempts left") && !wrong.text().contains("nope"));
    *stub.outcome.lock().unwrap() = Err(ConfirmError::Refused(ConfirmRefusal::Expired));
    let gone = w.apply_post(&s, "password=x").await;
    assert_eq!(gone.status, StatusCode::CONFLICT);
}

// contract: CON-001, AUTH-019
#[tokio::test]
async fn con_001_apply_confirm_routes_absent_when_local_is_off() {
    // No backend: the routes do not exist, for a signed-in person too.
    let w = world(local_only()).await;
    let (_, _, s) = w.local_active(1).await;
    assert_eq!(w.apply_get(Some(&s)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        w.apply_post(&s, "password=x").await.status,
        StatusCode::NOT_FOUND
    );
    // A backend without local sign-in: also absent (the OIDC-only console has no such route).
    let off = world_apply(Opts::default(), Some(plain())).await;
    assert_eq!(off.apply_get(None).await.status, StatusCode::NOT_FOUND);
    // With both, only GET and POST are served.
    let w = world_apply(local_only(), Some(plain())).await;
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
}

// contract: SEC-002
#[tokio::test]
async fn sec_002_local_apply_confirmation_no_secrets() {
    let stub = plain();
    let w = world_apply(local_only(), Some(stub.clone())).await;
    let (_, _, s) = w.local_active(1).await;
    // Every answer of both routes, a success and each refusal, repeats no password, no session
    // cookie value and no stand-in session id; the page carries the CSRF token and nothing of
    // the session cookie.
    let mut answers = vec![w.apply_get(Some(&s)).await];
    for outcome in [
        Ok(ApplyConfirmOutcome::Confirmed {
            valid_until: TimestampMs::from_millis(1),
        }),
        Err(ConfirmError::WrongPassword { remaining: 2 }),
        Err(ConfirmError::Refused(ConfirmRefusal::Abandoned)),
        Err(ConfirmError::RateLimited),
        Err(ConfirmError::Busy),
        Err(ConfirmError::NotFound),
    ] {
        *stub.outcome.lock().unwrap() = outcome;
        answers.push(w.apply_post(&s, &format!("password={GOOD}")).await);
    }
    for a in &answers {
        let text = a.text();
        assert!(!text.contains(GOOD), "{text}");
        assert!(!text.contains(&s.cookie), "{text}");
        let leaked: Vec<_> = a
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter(|c| c.to_str().is_ok_and(|c| c.contains(&s.cookie)))
            .collect();
        assert!(leaked.is_empty(), "the session cookie was set again");
    }
}
