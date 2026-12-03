//! `HttpView`, the method, content-type and accept rules, and `parse_mcp` (design/02 §5.1).

use std::fmt;

use crate::error::ParseError;
use crate::json;
use crate::jsonrpc::{self, McpMessage};
use crate::limits::ParseLimits;
use crate::revision::{self, McpRevision};

/// The HTTP request as the gate sees it.
#[derive(Clone, Copy)]
pub struct HttpView<'a> {
    /// `GET`, `POST`, `DELETE`, …
    pub method: &'a str,
    /// Lowercase names.
    pub headers: &'a [(String, String)],
    /// The body.
    pub body: &'a [u8],
}

/// Never prints header values or the body (SEC-002).
impl fmt::Debug for HttpView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpView")
            .field("method", &self.method)
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Parses one MCP request under `limits` (design/02 §5.1, in order; the first failure is
/// returned). Every error denies (ENF-011).
pub fn parse_mcp(req: &HttpView<'_>, limits: &ParseLimits) -> Result<McpMessage, ParseError> {
    match req.method {
        "GET" => {
            transport(req)?;
            if !accepts_event_stream(req.headers) {
                return Err(ParseError::HttpMethod);
            }
            Ok(McpMessage::ReceiveStream {
                revision: legacy_revision(req)?,
            })
        }
        "DELETE" => {
            transport(req)?;
            Ok(McpMessage::SessionDelete {
                revision: legacy_revision(req)?,
            })
        }
        "POST" => post(req, limits),
        _ => Err(ParseError::HttpMethod),
    }
}

/// A transport operation (GET stream, DELETE) has no body (MCP-009).
fn transport(req: &HttpView<'_>) -> Result<(), ParseError> {
    if req.body.is_empty() {
        Ok(())
    } else {
        Err(ParseError::BodyOnBodylessMethod)
    }
}

/// GET streams and DELETE belong to the session revisions; 2026-07-28 is POST only (MCP-008).
fn legacy_revision(req: &HttpView<'_>) -> Result<McpRevision, ParseError> {
    match revision::from_headers(req.headers)? {
        McpRevision::V2026_07_28 => Err(ParseError::HttpMethod),
        legacy => Ok(legacy),
    }
}

fn post(req: &HttpView<'_>, limits: &ParseLimits) -> Result<McpMessage, ParseError> {
    content_type(req.headers)?;
    if req.body.len() > limits.max_body_bytes {
        return Err(ParseError::TooLarge);
    }
    let value = json::parse(req.body, limits)?;
    let classified = jsonrpc::classify(value, limits)?;
    revision::select(req.headers, classified)
}

/// The values of header `name` (compared without case: a missed version header would select the
/// 2025-03-26 fallback), trimmed of spaces and tabs only, as OpenShell trims them.
pub(crate) fn header_values<'a>(
    headers: &'a [(String, String)],
    name: &'a str,
) -> impl Iterator<Item = &'a str> + 'a {
    headers
        .iter()
        .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim_matches([' ', '\t']))
}

/// The media type of a header value: before any `;`, trimmed.
fn media_type(value: &str) -> &str {
    value.split(';').next().unwrap_or_default().trim()
}

/// Any `accept` value lists `text/event-stream` (OpenShell's `request_accepts_sse`).
fn accepts_event_stream(headers: &[(String, String)]) -> bool {
    header_values(headers, "accept")
        .flat_map(|v| v.split(','))
        .any(|part| media_type(part).eq_ignore_ascii_case("text/event-stream"))
}

/// Exactly one `content-type`, whose media type is `application/json` and whose `charset`, if
/// any, is `utf-8`. The body is parsed as UTF-8, and a server that honoured another charset
/// (`utf-7`) could decode different bytes than the gate checked.
fn content_type(headers: &[(String, String)]) -> Result<(), ParseError> {
    let mut values = header_values(headers, "content-type");
    match (values.next(), values.next()) {
        (Some(v), None)
            if media_type(v).eq_ignore_ascii_case("application/json") && utf8_charset(v) =>
        {
            Ok(())
        }
        _ => Err(ParseError::ContentType),
    }
}

/// No `charset` parameter, or exactly one whose value (unquoted, any case) is `utf-8`. The
/// RFC 2231 forms (`charset*=us-ascii''utf-7`, `charset*0=…`) are refused, not skipped: a server
/// that decodes them would read the body in another charset.
fn utf8_charset(value: &str) -> bool {
    let mut charsets = Vec::new();
    for param in value.split(';').skip(1) {
        let (name, v) = param.split_once('=').unwrap_or((param, ""));
        let name = name.trim().to_ascii_lowercase();
        if name == "charset" {
            charsets.push(v.trim().trim_matches('"'));
        } else if name.starts_with("charset") {
            return false;
        }
    }
    match charsets.as_slice() {
        [] => true,
        [charset] => charset.eq_ignore_ascii_case("utf-8"),
        _ => false,
    }
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
