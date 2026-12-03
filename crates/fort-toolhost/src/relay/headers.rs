//! Header hygiene (design/10 §3.8, TLH-008): the request and response allowlists. Pure, so the
//! `relay_headers` fuzz target drives it directly.

use std::net::SocketAddr;

use hyper::Method;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};

use super::RelayError;

/// The attestation header.
pub(crate) const ATTEST: &str = "x-fort-attest";

/// Inbound request headers copied upstream unchanged; everything else is dropped.
const REQUEST_ALLOW: [&str; 5] = [
    "content-type",
    "accept",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
];

/// Upstream response headers returned to the supervisor; everything else is dropped.
const RESPONSE_ALLOW: [&str; 3] = ["content-type", "mcp-session-id", "cache-control"];

/// The `accept` a POST without one gets.
const POST_ACCEPT: &str = "application/json, text/event-stream";

/// The four headers the relay adds; nothing inbound can shadow them.
pub struct Added<'a> {
    /// `x-fort-agent`: the agent id.
    pub agent: &'a str,
    /// `x-fort-project`: the project name.
    pub project: &'a str,
    /// `x-fort-request`: the attestation's decision id.
    pub request: &'a str,
    /// `x-fort-relay-token`: the container's token.
    pub token: &'a str,
}

/// Step 4: exactly one `x-fort-attest` (0 → 401 missing, more → 400), as visible ASCII.
pub(crate) fn attest_header(h: &HeaderMap) -> Result<&str, RelayError> {
    let mut all = h.get_all(ATTEST).iter();
    let (Some(v), None) = (all.next(), all.next()) else {
        return Err(if h.contains_key(ATTEST) {
            RelayError::BadRequest
        } else {
            RelayError::AttestMissing
        });
    };
    v.to_str()
        .ok()
        .filter(|s| s.bytes().all(|c| c.is_ascii_graphic()))
        .ok_or(RelayError::AttestInvalid)
}

/// The upstream request headers: the allowlist, `accept` defaulted on POST, `content-length`
/// recomputed, `host` set and the four `x-fort-*` added last. A value that is not a valid header
/// is refused: the relay never forwards a request without one of the headers it must add.
pub fn upstream_headers(
    inbound: &HeaderMap,
    method: &Method,
    body_len: usize,
    host: SocketAddr,
    added: &Added<'_>,
) -> Result<HeaderMap, RelayError> {
    let mut out = HeaderMap::new();
    for name in REQUEST_ALLOW {
        for v in inbound.get_all(name) {
            out.append(HeaderName::from_static(name), v.clone());
        }
    }
    if *method == Method::POST && !out.contains_key(header::ACCEPT) {
        out.insert(header::ACCEPT, HeaderValue::from_static(POST_ACCEPT));
    }
    out.insert(header::CONTENT_LENGTH, HeaderValue::from(body_len));
    for (name, value) in [
        (header::HOST, host.to_string().as_str()),
        (HeaderName::from_static("x-fort-agent"), added.agent),
        (HeaderName::from_static("x-fort-project"), added.project),
        (HeaderName::from_static("x-fort-request"), added.request),
        (HeaderName::from_static("x-fort-relay-token"), added.token),
    ] {
        let v = HeaderValue::from_str(value).map_err(|_| RelayError::ToolUnreachable)?;
        out.insert(name, v);
    }
    Ok(out)
}

/// The response headers: the allowlist, `content-length` only when not streaming, and
/// `x-accel-buffering: no` on SSE.
pub(crate) fn downstream_headers(upstream: &HeaderMap, sse: bool) -> HeaderMap {
    let mut out = HeaderMap::new();
    for name in RESPONSE_ALLOW {
        for v in upstream.get_all(name) {
            out.append(HeaderName::from_static(name), v.clone());
        }
    }
    if sse {
        out.insert(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        );
    } else if let Some(v) = upstream.get(header::CONTENT_LENGTH) {
        out.insert(header::CONTENT_LENGTH, v.clone());
    }
    out
}

/// Whether a response is an SSE stream.
pub(crate) fn is_sse(h: &HeaderMap) -> bool {
    h.get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/event-stream"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    #[test]
    fn headers_attest_count() {
        assert_eq!(attest_header(&map(&[])), Err(RelayError::AttestMissing));
        let two = map(&[(ATTEST, "v1.a.b"), (ATTEST, "v1.a.b")]);
        assert_eq!(attest_header(&two), Err(RelayError::BadRequest));
        assert_eq!(attest_header(&map(&[(ATTEST, "v1.a.b")])), Ok("v1.a.b"));
        assert_eq!(
            attest_header(&map(&[(ATTEST, "v1 a")])),
            Err(RelayError::AttestInvalid)
        );
    }

    #[test]
    fn headers_accept_default_and_sse() {
        let added = Added {
            agent: "a",
            project: "p",
            request: "r",
            token: "t",
        };
        let host: SocketAddr = "172.30.0.2:8080".parse().unwrap();
        let up = upstream_headers(&map(&[]), &Method::POST, 3, host, &added).unwrap();
        assert_eq!(up[header::ACCEPT], POST_ACCEPT);
        assert_eq!(up[header::CONTENT_LENGTH], "3");
        assert_eq!(up[header::HOST], "172.30.0.2:8080");
        let get = upstream_headers(&map(&[]), &Method::GET, 0, host, &added).unwrap();
        let bad = Added {
            token: "bad\ntoken",
            ..added
        };
        assert_eq!(
            upstream_headers(&map(&[]), &Method::POST, 3, host, &bad),
            Err(RelayError::ToolUnreachable),
            "never forwarded without the token"
        );
        assert!(!get.contains_key(header::ACCEPT));
        let sse = map(&[
            ("content-type", "text/event-stream; charset=utf-8"),
            ("content-length", "9"),
        ]);
        assert!(is_sse(&sse));
        let down = downstream_headers(&sse, true);
        assert_eq!(down["x-accel-buffering"], "no");
        assert!(!down.contains_key(header::CONTENT_LENGTH));
        let json = map(&[
            ("content-type", "application/json"),
            ("content-length", "9"),
        ]);
        assert!(!is_sse(&json));
        assert_eq!(
            downstream_headers(&json, false)[header::CONTENT_LENGTH],
            "9"
        );
    }
}
