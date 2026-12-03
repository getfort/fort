//! The local sign-in and setup pages and their one script. The pages are fixed HTML with the
//! CSRF token in a `<meta>`; the script, served from the embedded assets like any other file
//! (no new route, CSP unchanged), submits the form with `fetch` and the `x-fort-csrf` header,
//! so the server checks Origin and CSRF before it reads the body.

use axum::response::{IntoResponse as _, Response};
use tonic::codegen::http::{HeaderValue, StatusCode, header};

use super::frame::{self, Width};
use crate::auth_routes::no_store;

/// Where the script is served, under the embedded assets (`/assets/<name>`).
pub(crate) const FORM_SCRIPT: &str = "assets/local-form-v1.js";

/// The script: no inline code, no third-party anything.
pub(crate) const FORM_JS: &str = r#""use strict";
(function () {
  var form = document.querySelector("form[data-fort-local]");
  var meta = document.querySelector('meta[name="fort-csrf"]');
  var note = document.querySelector("[data-fort-note]");
  if (!form || !meta) { return; }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var body = new URLSearchParams(new FormData(form)).toString();
    fetch(form.getAttribute("action"), {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "x-fort-csrf": meta.getAttribute("content")
      },
      body: body
    }).then(function (r) {
      return r.json().then(function (j) { return { ok: r.ok, j: j }; });
    }).then(function (res) {
      if (res.ok && res.j.redirect) { window.location.assign(res.j.redirect); return; }
      if (note) { note.textContent = res.j.message || "That did not work. Try again."; }
      if (res.j.reload) { window.setTimeout(function () { window.location.reload(); }, 1500); }
    }).catch(function () {
      if (note) { note.textContent = "Fort did not answer. Try again."; }
    });
  });
})();
"#;

/// Which page.
#[derive(Clone, Copy)]
pub(crate) enum Page {
    /// Username and password.
    Login,
    /// The new permanent password, twice.
    Setup,
    /// The current password and a new one, twice.
    Password,
}

/// The page with `csrf` in its meta tag. Nothing user-supplied is ever written into it.
pub(crate) fn render(page: Page, csrf: &str) -> Response {
    let (title, action, fields) = match page {
        Page::Login => (
            "Sign in to Fort",
            "/auth/local/login",
            r#"<p>First time? Use the one-time password your administrator gave you; you then choose your own.</p>
<label>Username <input name="username" autocomplete="username" required maxlength="63"></label>
<label>Password <input name="password" type="password" autocomplete="current-password" required maxlength="1024"></label>"#,
        ),
        Page::Setup => (
            "Choose your password",
            "/auth/local/setup",
            r#"<p>Use 15 to 128 characters. Spaces and password managers are fine.</p>
<label>New password <input name="new" type="password" autocomplete="new-password" required minlength="15" maxlength="1024"></label>
<label>Again <input name="confirm" type="password" autocomplete="new-password" required minlength="15" maxlength="1024"></label>"#,
        ),
        Page::Password => (
            "Change your password",
            "/auth/local/password",
            r#"<p>Changing it ends every session, so you sign in again with the new password.</p>
<label>Current password <input name="current" type="password" autocomplete="current-password" required maxlength="1024"></label>
<label>New password <input name="new" type="password" autocomplete="new-password" required minlength="15" maxlength="1024"></label>
<label>Again <input name="confirm" type="password" autocomplete="new-password" required minlength="15" maxlength="1024"></label>"#,
        ),
    };
    let head = format!(
        "<meta name=\"fort-csrf\" content=\"{csrf}\">\n<script src=\"/{FORM_SCRIPT}\" defer></script>\n"
    );
    // Every answer the script writes into the note on these pages is a refusal.
    let inner = format!(
        r#"<form method="post" action="{action}" data-fort-local>
{fields}
<button type="submit">Continue</button>
</form><p data-fort-note role="status" class="fort-local__note--error"></p>
"#
    );
    let html = frame::page(title, &head, &inner, Width::Narrow);
    let mut resp = (StatusCode::OK, html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    no_store(resp)
}
