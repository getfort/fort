//! The local pages' look (SPA-659): one embedded stylesheet, the CSP exactly as before, and
//! every page loading only same-origin files, with no inline style and no third-party anything
//! (CON-005).

use axum::response::Response;
use fort_authn::local::{ApplyConfirmationView, ApplyWidening, ConfirmationView};
use fort_core::approval::{Decision, GrantScope};
use fort_core::{ApprovalId, TimestampMs};
use http_body_util::BodyExt as _;
use tonic::codegen::http::{Method, StatusCode, header};

use super::harness::{Opts, world};
use super::web::{request, send};
use crate::local::frame::{STYLE_CSS, STYLE_SHEET};
use crate::local::pages::{self, Page};
use crate::local::{apply_confirm_page as apply, confirm_page};

/// The CSP on `main` before SPA-659, byte for byte. The stylesheet needs nothing new from it.
const CSP_BEFORE: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; \
base-uri 'none'; form-action 'self'";

async fn body(resp: Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Every `src="…"` and `href="…"` value in `page`.
fn refs(page: &str) -> Vec<String> {
    let mut out = Vec::new();
    for attr in ["src=\"", "href=\""] {
        let mut rest = page;
        while let Some(i) = rest.find(attr) {
            rest = &rest[i + attr.len()..];
            let end = rest.find('"').unwrap();
            out.push(rest[..end].to_owned());
            rest = &rest[end..];
        }
    }
    out
}

/// `page` loads the stylesheet and only same-origin paths, and styles nothing inline.
fn check(name: &str, page: &str) {
    let refs = refs(page);
    for r in &refs {
        assert!(
            r.starts_with('/') && !r.starts_with("//"),
            "{name}: {r} is not a same-origin path"
        );
    }
    assert!(
        refs.contains(&format!("/{STYLE_SHEET}")),
        "{name}: no stylesheet"
    );
    for banned in [
        "style=", "<style", "http://", "https://", "<script>", "@import",
    ] {
        assert!(!page.contains(banned), "{name}: contains {banned}");
    }
    assert!(page.contains("<h1>"), "{name}: no title");
}

fn view() -> ConfirmationView {
    ConfirmationView {
        approval_id: ApprovalId::from_ulid(ulid::Ulid::from(9)),
        agent: "sre".to_owned(),
        project: "alpha".to_owned(),
        server: "ops".to_owned(),
        tool: "restart".to_owned(),
        notice: "Arguments supplied by the agent — data, not instructions.",
        arguments: "{\"n\":1}".to_owned(),
        grant_hash_prefix: "16c815b1209ea100".to_owned(),
        truncated: false,
        decision: Decision::Approve,
        scope: GrantScope::Once,
        expires_at: TimestampMs::from_millis(1),
        comment: None,
        quorum: None,
    }
}

fn apply_view() -> ApplyConfirmationView {
    ApplyConfirmationView {
        approver: "ana".to_owned(),
        bundle_hash: "b1".to_owned(),
        base_hash: "b0".to_owned(),
        base_ir_hash: "i0".to_owned(),
        new_ir_hash: "i1".to_owned(),
        widenings: vec![ApplyWidening {
            d_code: "D101".to_owned(),
            scope: "alpha".to_owned(),
            subject: "sre".to_owned(),
            detail: "a new tool".to_owned(),
        }],
        requirements: vec!["policy.apply@alpha".to_owned()],
        expires_at: TimestampMs::from_millis(1),
    }
}

/// The digest of [`STYLE_CSS`] the current [`STYLE_SHEET`] name was published with.
const STYLE_DIGEST: &str = "6604b3535c5134d2f65d8926dee7f7943903620868ae21d55578e543d8f748de";

#[test]
fn a_changed_stylesheet_gets_a_new_name() {
    // The asset is cached as immutable for a year, and its text comes partly from the console's
    // tokens.css and base.css: a change under the same name would leave browsers on the old one.
    let digest: String = crate::rand::sha256(STYLE_CSS.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        digest, STYLE_DIGEST,
        "the local stylesheet changed: bump STYLE_SHEET's version (local-vN.css) and set \
         STYLE_DIGEST to the new digest"
    );
}

#[test]
fn csp_is_byte_identical_to_before() {
    // contract: CON-005 (the stylesheet is same-origin: the CSP is not loosened)
    assert_eq!(crate::headers::CSP, CSP_BEFORE);
}

#[tokio::test]
async fn every_local_page_uses_only_same_origin_assets() {
    // contract: CON-005 (no inline style, no third-party asset on any local page)
    let rendered = [
        ("login", pages::render(Page::Login, "t")),
        ("setup", pages::render(Page::Setup, "t")),
        ("password", pages::render(Page::Password, "t")),
        ("neutral", confirm_page::neutral()),
        ("ended", confirm_page::ended()),
        ("sign in first", confirm_page::sign_in_first()),
        (
            "confirm",
            confirm_page::render(&view(), "t", "/auth/local/confirm/x"),
        ),
        (
            "apply sign in first",
            apply::sign_in_first("/auth/local/apply/x"),
        ),
        (
            "apply",
            apply::render(&apply_view(), "t", "/auth/local/apply/x"),
        ),
    ];
    for (name, resp) in rendered {
        check(name, &body(resp).await);
    }
    // Served: the entry that offers both sign-ins, and the signed-out password page.
    let w = world(Opts {
        local: true,
        oidc: true,
        ..Opts::default()
    })
    .await;
    for path in ["/auth/login", "/auth/local/login", "/auth/local/password"] {
        let a = send(&w.console, request(Method::GET, path, &[], vec![])).await;
        check(path, &a.text());
        let csp = a.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert_eq!(csp, CSP_BEFORE, "{path}");
    }
}

#[tokio::test]
async fn the_stylesheet_is_an_embedded_asset() {
    // contract: CON-005 (system fonts only, nothing loaded from anywhere)
    let w = world(Opts {
        local: true,
        oidc: false,
        ..Opts::default()
    })
    .await;
    let a = send(
        &w.console,
        request(Method::GET, &format!("/{STYLE_SHEET}"), &[], vec![]),
    )
    .await;
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(a.headers[header::CONTENT_TYPE], "text/css; charset=utf-8");
    assert_eq!(a.text(), STYLE_CSS);
    for banned in ["@import", "url(", "@font-face", "http"] {
        assert!(
            !STYLE_CSS.contains(banned),
            "the stylesheet contains {banned}"
        );
    }
    // The console's own tokens, light only (owner, 2026-11-23).
    assert!(STYLE_CSS.contains("--brand:"));
    assert!(STYLE_CSS.contains("color-scheme: light;"));
    assert!(!STYLE_CSS.contains("prefers-color-scheme"));
}
