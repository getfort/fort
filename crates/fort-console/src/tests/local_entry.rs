//! The `/auth/login` entry and the change-password page (M25d, design/17 §2.2, design/18 §6):
//! CON-007 (the entry), CON-009 (every page escapes and is `no-store`), AUTH-016 (the page needs a
//! session).

use tonic::codegen::http::{Method, StatusCode, header};

use super::harness::{Opts, world};
use super::local_world::{GOOD, enc};
use super::web::{Answer, request, send};
use crate::local::LOGIN_CONTEXT_COOKIE;

fn both() -> Opts {
    Opts {
        local: true,
        oidc: true,
        ..Opts::default()
    }
}

fn local_only() -> Opts {
    Opts {
        local: true,
        oidc: false,
        ..Opts::default()
    }
}

async fn get(w: &super::harness::World, path: &str) -> Answer {
    send(&w.console, request(Method::GET, path, &[], vec![])).await
}

fn no_store(a: &Answer) -> bool {
    a.headers
        .get(header::CACHE_CONTROL)
        .is_some_and(|v| v == "no-store")
}

#[tokio::test]
async fn con_007_local_only_entry_redirects_with_a_reencoded_return() {
    // contract: CON-007
    let w = world(local_only()).await;
    let a = get(&w, "/auth/login?return=/approvals/x%3Fa%3D1").await;
    assert_eq!(a.status, StatusCode::SEE_OTHER);
    assert_eq!(
        a.location(),
        "/auth/local/login?return=%2Fapprovals%2Fx%3Fa%3D1"
    );
    assert!(no_store(&a));
    // No return, the root, and every value the OIDC login would drop: no parameter at all.
    for path in [
        "/auth/login",
        "/auth/login?return=/",
        "/auth/login?return=//evil.test",
        "/auth/login?return=https://evil.test/",
        "/auth/login?return=/%5Cevil",
        "/auth/login?return=/a%0d%0aSet-Cookie:x=1",
        "/auth/login?return=evil",
    ] {
        let a = get(&w, path).await;
        assert_eq!(a.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(a.location(), "/auth/local/login", "{path}");
    }
}

#[tokio::test]
async fn con_007_both_on_shows_a_chooser_and_method_oidc_starts_the_idp() {
    // contract: CON-007
    let w = world(both()).await;
    let a = get(&w, "/auth/login?return=/approvals").await;
    assert_eq!(a.status, StatusCode::OK);
    let text = a.text();
    assert!(
        text.contains("href=\"/auth/local/login?return=%2Fapprovals\""),
        "{text}"
    );
    assert!(
        text.contains("href=\"/auth/login?method=oidc&amp;return=%2Fapprovals\""),
        "{text}"
    );
    assert!(no_store(&a));
    assert!(a.cookie(crate::auth_routes::LOGIN_COOKIE).is_none());
    // `method=oidc` is the existing OIDC login, with its own state cookie.
    let a = get(&w, "/auth/login?method=oidc&return=/approvals").await;
    assert_eq!(a.status, StatusCode::FOUND, "{}", a.text());
    assert!(a.cookie(crate::auth_routes::LOGIN_COOKIE).is_some());
}

#[tokio::test]
async fn con_007_without_local_the_entry_is_the_oidc_login() {
    // contract: CON-007
    let w = world(Opts::default()).await;
    let a = get(&w, "/auth/login?return=/approvals").await;
    assert_eq!(a.status, StatusCode::FOUND, "{}", a.text());
    assert!(a.cookie(crate::auth_routes::LOGIN_COOKIE).is_some());
}

#[tokio::test]
async fn con_009_login_entry_pages_escape_and_no_store() {
    // No listed contract: the sign-in pages' own rules (M25d, design/18 §5).
    let w = world(both()).await;
    let hostile = "/x\"><script>alert(1)</script>";
    let a = get(&w, &format!("/auth/login?return={}", enc(hostile))).await;
    assert_eq!(a.status, StatusCode::OK);
    let text = a.text();
    assert!(!text.contains("<script"), "{text}");
    assert!(no_store(&a));
    assert!(!text.contains("person-"), "no account is named: {text}");
}

#[tokio::test]
async fn con_007_return_survives_the_local_sign_in() {
    // No listed contract: the sign-in pages' own rules (M25d, design/18 §5).
    let w = world(local_only()).await;
    let (_, name, _) = w.local_active(1).await;
    let (_, ctx) = w
        .local_page("/auth/local/login?return=/approvals", None)
        .await;
    let cookie = format!("{LOGIN_CONTEXT_COOKIE}={}", ctx.cookie.unwrap());
    let form = format!("username={}&password={}", enc(name.as_str()), enc(GOOD));
    let headers = [
        ("origin", super::flow::ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", ctx.csrf.as_str()),
    ];
    let a = w.local_post("/auth/local/login", &headers, &form).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!(v["redirect"], "/approvals");
    // A foreign return on the page never reaches the redirect.
    let (_, ctx) = w
        .local_page("/auth/local/login?return=//evil.test", None)
        .await;
    let cookie = format!("{LOGIN_CONTEXT_COOKIE}={}", ctx.cookie.unwrap());
    let headers = [
        ("origin", super::flow::ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", ctx.csrf.as_str()),
    ];
    let a = w.local_post("/auth/local/login", &headers, &form).await;
    let v: serde_json::Value = serde_json::from_slice(&a.body).unwrap();
    assert_eq!(v["redirect"], "/");
}

#[tokio::test]
async fn auth_016_change_password_page_needs_session_escapes_no_store() {
    // No listed contract: the sign-in pages' own rules (M25d, design/18 §5).
    let w = world(local_only()).await;
    // No session: only the sign-in link, with the return path re-encoded; no form.
    let a = get(&w, "/auth/local/password").await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    let text = a.text();
    assert!(
        text.contains("href=\"/auth/local/login?return=%2Fauth%2Flocal%2Fpassword\""),
        "{text}"
    );
    assert!(
        !text.contains("<form") && !text.contains("fort-csrf"),
        "{text}"
    );
    assert!(no_store(&a));
    // A session: the form, with that session's CSRF token, no account name, no-store.
    let (_, name, s) = w.local_active(1).await;
    let cookie = format!("{}={}", crate::auth_routes::SESSION_COOKIE, s.cookie);
    let (a, _) = w.local_page("/auth/local/password", Some(&cookie)).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    let text = a.text();
    assert!(text.contains(&format!("content=\"{}\"", s.csrf)), "{text}");
    for field in ["current", "new", "confirm"] {
        assert!(text.contains(&format!("name=\"{field}\"")), "{field}");
    }
    assert!(text.contains("action=\"/auth/local/password\""), "{text}");
    assert!(!text.contains(name.as_str()), "{text}");
    assert!(no_store(&a));
    // Local off: the route does not exist.
    let off = world(Opts::default()).await;
    assert_eq!(
        get(&off, "/auth/local/password").await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn con_005_local_assets_no_external_origin() {
    // contract: CON-005
    let w = world(both()).await;
    let (_, name, s) = w.local_active(1).await;
    let cookie = format!("{}={}", crate::auth_routes::SESSION_COOKIE, s.cookie);
    let _ = name;
    let pages = [
        get(&w, "/auth/login?return=/approvals").await.text(),
        w.local_page("/auth/local/login", None).await.0.text(),
        w.local_page("/auth/local/password", Some(&cookie))
            .await
            .0
            .text(),
        get(&w, "/auth/local/password").await.text(),
    ];
    for page in pages {
        // Every URL a page names is a path on this origin: no scheme, no `//` host.
        for needle in [
            "http://",
            "https://",
            "src=\"//",
            "href=\"//",
            "@import",
            "url(",
        ] {
            assert!(!page.contains(needle), "{needle}: {page}");
        }
    }
}
