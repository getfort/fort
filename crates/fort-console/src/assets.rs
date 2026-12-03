//! The embedded `console/dist` (design/17 §2.2, §2.5): content-hashed files under `/assets/`,
//! `index.html` for every other `GET` path, and a one-line "console not built" page when fortd
//! was built without `console/dist`. The router calls it only for `GET` (§2.2: every other
//! method is 405).

use std::collections::HashMap;
use std::sync::Arc;

use http_body_util::Full;
use hyper::body::Bytes;
use tonic::body::Body;
use tonic::codegen::http::{self, HeaderValue, StatusCode, header};

/// `console/dist`, relative to this crate's root. `allow_missing`: fortd builds without it and
/// serves the not-built page (§2.5); `build.rs` makes Cargo rebuild when it appears or changes.
#[derive(rust_embed::Embed)]
#[folder = "../../console/dist"]
#[allow_missing = true]
struct Dist;

/// The page `/` shows when `console/dist` was missing at build time.
pub(crate) const NOT_BUILT: &str =
    "console not built: run cargo xtask console build, then rebuild fortd\n";

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const NO_STORE: &str = "no-store";

/// The embedded files by path (`index.html`, `assets/app-1a2b3c.js`, …).
#[derive(Clone)]
pub(crate) struct Assets {
    files: Arc<HashMap<String, Bytes>>,
}

impl Assets {
    /// What fortd was built with.
    pub(crate) fn embedded() -> Self {
        let mut files: HashMap<String, Bytes> = Dist::iter()
            .filter_map(|name| {
                let file = Dist::get(&name)?;
                Some((name.into_owned(), Bytes::from(file.data.into_owned())))
            })
            .collect();
        // The local sign-in pages' one script, served like any other asset (design/18 §6).
        files.insert(
            crate::local::pages::FORM_SCRIPT.to_owned(),
            Bytes::from_static(crate::local::pages::FORM_JS.as_bytes()),
        );
        // The local pages' one stylesheet, the same way (SPA-659).
        files.insert(
            crate::local::frame::STYLE_SHEET.to_owned(),
            Bytes::from_static(crate::local::frame::STYLE_CSS.as_bytes()),
        );
        // The confirmation page's script, the same way (design/18 §4).
        files.insert(
            crate::local::confirm_page::CONFIRM_SCRIPT.to_owned(),
            Bytes::from_static(crate::local::confirm_page::CONFIRM_JS.as_bytes()),
        );
        Self {
            files: Arc::new(files),
        }
    }

    /// A table for tests.
    #[cfg(test)]
    pub(crate) fn from_files(files: &[(&str, &[u8])]) -> Self {
        let files = files
            .iter()
            .map(|(name, data)| ((*name).to_owned(), Bytes::copy_from_slice(data)))
            .collect();
        Self {
            files: Arc::new(files),
        }
    }

    /// Whether `index.html` was embedded.
    #[cfg(test)]
    pub(crate) fn built(&self) -> bool {
        self.files.contains_key("index.html")
    }

    /// The answer to `GET path`.
    pub(crate) fn respond(&self, path: &str) -> http::Response<Body> {
        if let Some(name) = path.strip_prefix("/assets/") {
            // A stale or unknown chunk is a visible 404, never the SPA shell.
            return match plain_name(name).then(|| self.files.get(&format!("assets/{name}"))) {
                Some(Some(data)) => {
                    answer(StatusCode::OK, content_type(name), IMMUTABLE, data.clone())
                }
                _ => answer(
                    StatusCode::NOT_FOUND,
                    "application/json",
                    NO_STORE,
                    Bytes::from_static(br#"{"error":"not_found"}"#),
                ),
            };
        }
        match self.files.get("index.html") {
            Some(index) => answer(
                StatusCode::OK,
                "text/html; charset=utf-8",
                NO_STORE,
                index.clone(),
            ),
            None => answer(
                StatusCode::OK,
                "text/plain; charset=utf-8",
                NO_STORE,
                Bytes::from_static(NOT_BUILT.as_bytes()),
            ),
        }
    }
}

/// One plain file name: `[A-Za-z0-9._-]`, not starting with a dot, so no path, no `..`.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// The content type of a built file, by extension.
fn content_type(name: &str) -> &'static str {
    match name.rsplit_once('.').map(|(_, ext)| ext) {
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("html") => "text/html; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("json") => "application/json",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn answer(
    status: StatusCode,
    kind: &'static str,
    cache: &'static str,
    body: Bytes,
) -> http::Response<Body> {
    let mut resp = http::Response::new(Body::new(Full::new(body)));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    resp
}

#[cfg(test)]
#[path = "assets_tests.rs"]
mod tests;
