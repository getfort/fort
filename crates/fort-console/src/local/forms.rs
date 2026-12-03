//! The checks every local POST makes before and while reading its body (design/18 §6, CON-003):
//! exact `Origin`, a form content type and a declared length within [`FORM_LIMIT`] before any
//! byte is read; then at most that many bytes within [`BODY_WAIT`]. Field values are decoded
//! here and never logged.

use std::collections::HashMap;
use std::time::Duration;

use axum::body::Body;
use http_body_util::{BodyExt as _, Limited};
use tonic::codegen::http::{HeaderMap, StatusCode, header};
use zeroize::Zeroizing;

use crate::guard::one;

/// Largest local form, encoded: the password change's three 128-code-point passwords of 4-byte
/// characters are about 4.7 KiB percent-encoded.
pub(crate) const FORM_LIMIT: usize = 8 * 1024;
/// Longest wait for the whole body.
pub(crate) const BODY_WAIT: Duration = Duration::from_secs(5);

const FORM: &str = "application/x-www-form-urlencoded";

/// A refusal before or while reading: status and the JSON body's code.
pub(crate) type Refusal = (StatusCode, &'static str);

/// Origin, content type and declared length, checked before the body is touched.
pub(crate) fn preflight(headers: &HeaderMap, origin: &str) -> Result<(), Refusal> {
    if one(headers, "origin") != Some(origin) {
        return Err((StatusCode::FORBIDDEN, "origin"));
    }
    let form = one(headers, "content-type").is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case(FORM)
    });
    if !form {
        return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, "content_type"));
    }
    let length = one(headers, header::CONTENT_LENGTH.as_str())
        .ok_or((StatusCode::LENGTH_REQUIRED, "length_required"))?
        .parse::<usize>()
        .map_err(|_| (StatusCode::BAD_REQUEST, "bad_length"))?;
    if length > FORM_LIMIT {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, "too_large"));
    }
    Ok(())
}

/// Reads at most [`FORM_LIMIT`] bytes within [`BODY_WAIT`] and decodes the form.
pub(crate) async fn read(body: Body) -> Result<Fields, Refusal> {
    let collect = Limited::new(body, FORM_LIMIT).collect();
    let bytes = tokio::time::timeout(BODY_WAIT, collect)
        .await
        .map_err(|_| (StatusCode::REQUEST_TIMEOUT, "body_timeout"))?
        .map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "too_large"))?
        .to_bytes();
    let text = std::str::from_utf8(&bytes).map_err(|_| (StatusCode::BAD_REQUEST, "bad_form"))?;
    parse(text).ok_or((StatusCode::BAD_REQUEST, "bad_form"))
}

/// A decoded form; values are zeroised when dropped.
pub(crate) struct Fields(HashMap<String, Zeroizing<String>>);

impl Fields {
    /// The value of `name`, if sent once.
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(|v| v.as_str())
    }
}

/// `a=1&b=x%20y`: `+` is a space; a repeated field or bad escape refuses the whole form.
fn parse(text: &str) -> Option<Fields> {
    let mut out = HashMap::new();
    for pair in text.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let (k, v) = (decode(k)?, Zeroizing::new(decode(v)?));
        if out.insert(k, v).is_some() {
            return None;
        }
    }
    Some(Fields(out))
}

fn decode(s: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(s.len());
    let mut it = s.bytes();
    while let Some(b) = it.next() {
        match b {
            b'+' => bytes.push(b' '),
            b'%' => {
                let hi = char::from(it.next()?).to_digit(16)?;
                let lo = char::from(it.next()?).to_digit(16)?;
                bytes.push(u8::try_from(hi * 16 + lo).ok()?);
            }
            other => bytes.push(other),
        }
    }
    String::from_utf8(bytes).ok()
}
