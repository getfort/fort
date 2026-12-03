//! The apply confirmation page and its sign-in neighbour (design/18 §4, M08h5). Everything the
//! policy diff or a person supplied (a widening's code, scope, subject and detail, a requirement,
//! a hash, the approver's login) goes through [`escape_html`], the confirmation page's one
//! escaping helper; the fixed text around it is the page's own. Every answer is `no-store`. The
//! authority-failure and ended pages are the approval confirmation's own, so the two read alike.

use std::fmt::Write as _;

use axum::response::{IntoResponse as _, Response};
use fort_authn::local::ApplyConfirmationView;
use tonic::codegen::http::{HeaderValue, StatusCode, header};

use super::confirm_page::{CONFIRM_SCRIPT, escape_html};
use super::frame::{self, Width};
use crate::auth_routes::no_store;

fn html(status: StatusCode, title: &str, head: &str, inner: &str, width: Width) -> Response {
    let body = frame::page(&escape_html(title), head, inner, width);
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    no_store(resp)
}

/// No session: only a request to sign in, with no details of the apply. The link comes back to
/// `back`, a path that the sign-in page checks is on this origin before it uses it.
pub(crate) fn sign_in_first(back: &str) -> Response {
    let link = format!("/auth/local/login?return={}", escape_html(&percent(back)));
    html(
        StatusCode::UNAUTHORIZED,
        "Sign in first",
        "",
        &format!(
            "<p>Sign in to the console first. You will come back to this confirmation.</p>\
             <p><a href=\"{link}\">Sign in</a></p>"
        ),
        Width::Narrow,
    )
}

/// The characters of a path that a query value must escape: everything but unreserved ones.
fn percent(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `<dt>label</dt><dd>value</dd>`, the value escaped.
fn row(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(out, "<dt>{label}</dt><dd>{}</dd>", escape_html(value));
}

/// The page for `v`, with the session's CSRF token in its meta tag and the form's action `action`.
pub(crate) fn render(v: &ApplyConfirmationView, csrf: &str, action: &str) -> Response {
    let mut body = String::from(
        "<p>You are asked to pre-approve a policy change that widens what agents may do. A \
         service account or a break-glass administrator may apply exactly this change once \
         after you confirm. Read what changes \
         below: it is the server's own comparison, not text from the person who asked.</p>\n<dl>\n",
    );
    row(&mut body, "You", &v.approver);
    row(&mut body, "Bundle", &v.bundle_hash);
    row(&mut body, "Replaces", &v.base_hash);
    row(&mut body, "Policy before", &v.base_ir_hash);
    row(&mut body, "Policy after", &v.new_ir_hash);
    body.push_str("</dl>\n<h2>What it widens</h2>\n<ul>\n");
    for w in &v.widenings {
        let _ = writeln!(
            body,
            "<li><strong>{}</strong> {} {}<br>{}</li>",
            escape_html(&w.d_code),
            escape_html(&w.scope),
            escape_html(&w.subject),
            escape_html(&w.detail)
        );
    }
    body.push_str("</ul>\n<h2>What you need to be allowed</h2>\n<ul>\n");
    for r in &v.requirements {
        let _ = writeln!(body, "<li>{}</li>", escape_html(r));
    }
    body.push_str("</ul>\n");
    let _ = write!(
        body,
        "<form method=\"post\" action=\"{}\" data-fort-confirm>\n\
         <label>Your password <input name=\"password\" type=\"password\" \
         autocomplete=\"current-password\" required maxlength=\"1024\"></label>\n\
         <button type=\"submit\">Pre-approve</button>\n</form>\n\
         <p data-fort-note role=\"status\"></p>\n",
        escape_html(action)
    );
    let head = format!(
        "<meta name=\"fort-csrf\" content=\"{}\">\n<script src=\"/{CONFIRM_SCRIPT}\" defer></script>\n",
        escape_html(csrf)
    );
    html(
        StatusCode::OK,
        "Pre-approve a policy change",
        &head,
        &body,
        Width::Wide,
    )
}
