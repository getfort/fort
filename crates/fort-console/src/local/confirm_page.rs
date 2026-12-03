//! The local confirmation page and its two plain neighbours (design/18 §4, M25c): the page with
//! the call to confirm, the neutral page every authority failure shows, and the "sign in first"
//! page. Everything the agent or a person supplied goes through [`escape_html`], the one escaping
//! helper here; the fixed text around it is the page's own. Every answer is `no-store`.

use std::fmt::Write as _;

use axum::response::{IntoResponse as _, Response};
use fort_authn::local::{ConfirmationView, QuorumProgress};
use fort_core::approval::{Decision, GrantScope};
use tonic::codegen::http::{HeaderValue, StatusCode, header};

use super::frame::{self, Width};
use crate::auth_routes::no_store;

/// Where the confirm script is served, under the embedded assets (`/assets/<name>`).
pub(crate) const CONFIRM_SCRIPT: &str = "assets/local-confirm-v1.js";

/// The script: no inline code and nothing third-party. It posts the form with the CSRF header and
/// shows the answer's fixed message; it never reads, stores or echoes the password beyond the form.
pub(crate) const CONFIRM_JS: &str = r#""use strict";
(function () {
  var form = document.querySelector("form[data-fort-confirm]");
  var meta = document.querySelector('meta[name="fort-csrf"]');
  var note = document.querySelector("[data-fort-note]");
  if (!form || !meta) { return; }
  form.addEventListener("submit", function (ev) {
    ev.preventDefault();
    var button = form.querySelector("button");
    if (button) { button.disabled = true; }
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
      form.reset();
      if (note) { note.textContent = res.j.message || "That did not work."; }
      if (res.ok && res.j.done) { form.hidden = true; return; }
      if (button && !res.j.final) { button.disabled = false; }
    }).catch(function () {
      if (note) { note.textContent = "Fort did not answer. Try again."; }
      if (button) { button.disabled = false; }
    });
  });
})();
"#;

/// `& < > " '` escaped, so the text is data wherever it lands in markup or an attribute.
pub(crate) fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

pub(crate) fn html(status: StatusCode, body: String) -> Response {
    let mut resp = (status, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    no_store(resp)
}

/// A plain local page: the shared frame, narrow, with `title` escaped.
pub(crate) fn shell(title: &str, head: &str, inner: &str) -> String {
    frame::page(&escape_html(title), head, inner, Width::Narrow)
}

/// The one page every authority failure shows: nothing about the call, the person or why.
pub(crate) fn neutral() -> Response {
    html(
        StatusCode::NOT_FOUND,
        shell(
            "Confirmation not available",
            "",
            "<p>This confirmation is no longer valid or is not for you. Return to the console and \
             start it again.</p>",
        ),
    )
}

/// What a signed-in person sees when the challenge ended after the authority checks passed.
pub(crate) fn ended() -> Response {
    html(
        StatusCode::GONE,
        shell(
            "Confirmation no longer valid",
            "",
            "<p>This confirmation expired, was used or was cancelled. Return to the console and \
             start it again.</p>",
        ),
    )
}

/// No session: only a request to sign in, with no approval details.
pub(crate) fn sign_in_first() -> Response {
    html(
        StatusCode::UNAUTHORIZED,
        shell(
            "Sign in first",
            "",
            "<p>Sign in to the console first, then open this confirmation again from the \
             console.</p><p><a href=\"/auth/local/login\">Sign in</a></p>",
        ),
    )
}

fn verb(d: Decision, s: GrantScope) -> String {
    match d {
        Decision::Approve => format!("Approve ({})", s.as_str()),
        Decision::Deny => "Deny".to_owned(),
    }
}

/// The quorum progress of a multi-person approval (APR-025): how many approves count, who
/// recorded each, and a voided one shown as no longer counting.
fn quorum_html(q: &QuorumProgress) -> String {
    let counted = q.votes.iter().filter(|x| x.counts).count();
    let mut out = format!(
        "<p>{counted} of {} approvals recorded.</p>\n<ul>\n",
        q.required
    );
    for vote in &q.votes {
        let note = if vote.counts {
            ""
        } else {
            " (no longer counts)"
        };
        let _ = writeln!(out, "<li>{}{note}</li>", escape_html(&vote.approver));
    }
    out.push_str("</ul>\n");
    out
}

/// The page for `v`, with the session's CSRF token in its meta tag and the form's action `action`.
/// A call that was cut shows no password field: it cannot be confirmed here.
pub(crate) fn render(v: &ConfirmationView, csrf: &str, action: &str) -> Response {
    let mut body = String::new();
    let _ = write!(
        body,
        "<p>{}</p>\n<dl>\n<dt>Agent</dt><dd>{}</dd>\n<dt>Project</dt><dd>{}</dd>\n\
         <dt>Server</dt><dd>{}</dd>\n<dt>Tool</dt><dd>{}</dd>\n\
         <dt>Decision</dt><dd>{}</dd>\n<dt>Call hash</dt><dd>{}</dd>\n</dl>\n\
         <pre>{}</pre>\n",
        escape_html(v.notice),
        escape_html(&v.agent),
        escape_html(&v.project),
        escape_html(&v.server),
        escape_html(&v.tool),
        escape_html(&verb(v.decision, v.scope)),
        escape_html(&v.grant_hash_prefix),
        escape_html(&v.arguments),
    );
    if let Some(c) = &v.comment {
        let _ = writeln!(body, "<p>Comment: <q>{}</q></p>", escape_html(c));
    }
    if let Some(q) = &v.quorum {
        body.push_str(&quorum_html(q));
    }
    let head = if v.truncated {
        String::new()
    } else {
        format!(
            "<meta name=\"fort-csrf\" content=\"{}\">\n<script src=\"/{CONFIRM_SCRIPT}\" defer></script>\n",
            escape_html(csrf)
        )
    };
    if v.truncated {
        body.push_str(
            "<p>This call is too long to show in full, so it cannot be confirmed here. The hash \
             above covers the whole call. Ask for it to be decided in Slack or with your \
             organisation's sign-in.</p>\n",
        );
    } else {
        let _ = write!(
            body,
            "<form method=\"post\" action=\"{}\" data-fort-confirm>\n\
             <label>Your password <input name=\"password\" type=\"password\" \
             autocomplete=\"current-password\" required maxlength=\"1024\"></label>\n\
             <button type=\"submit\">Confirm</button>\n</form>\n",
            escape_html(action)
        );
    }
    body.push_str("<p data-fort-note role=\"status\"></p>\n");
    html(
        StatusCode::OK,
        frame::page(
            &escape_html("Confirm with your password"),
            &head,
            &body,
            Width::Wide,
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_html_covers_every_markup_character() {
        assert_eq!(
            escape_html(r#"</pre><script>"a" & 'b'"#),
            "&lt;/pre&gt;&lt;script&gt;&quot;a&quot; &amp; &#39;b&#39;"
        );
    }
}
