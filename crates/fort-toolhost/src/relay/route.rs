//! The relay's two routes (design/10 §2.5, §3.7 steps 2–3). Every route requires an attestation
//! (TLH-013): there is no health, metrics or other unauthenticated path.

use fort_core::toolhost::ToolServerName;
use hyper::Method;

use super::RelayError;

/// A matched route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// `/tools/{server}/mcp`.
    Tool(ToolServerName),
    /// `/agents/{agent_id}/mcp`, reserved (answered 404 `relay_route_reserved` after
    /// verification).
    Agent,
}

/// Steps 2–3: the method is GET, POST or DELETE (else 405), the query is empty and the path is
/// one of the two routes (else 404).
pub fn route(method: &str, path: &str, query: Option<&str>) -> Result<(Route, Method), RelayError> {
    let method = match method {
        "GET" => Method::GET,
        "POST" => Method::POST,
        "DELETE" => Method::DELETE,
        _ => return Err(RelayError::MethodNotAllowed),
    };
    if query.is_some_and(|q| !q.is_empty()) {
        return Err(RelayError::UnknownRoute);
    }
    let rest = |prefix: &str| path.strip_prefix(prefix)?.strip_suffix("/mcp");
    if let Some(name) = rest("/tools/") {
        if is_server(name) {
            let name = ToolServerName::new(name).map_err(|_| RelayError::UnknownRoute)?;
            return Ok((Route::Tool(name), method));
        }
    } else if let Some(id) = rest("/agents/")
        && is_agent_ulid(id)
    {
        return Ok((Route::Agent, method));
    }
    Err(RelayError::UnknownRoute)
}

/// `^[a-z0-9][a-z0-9-]{0,62}$`.
fn is_server(s: &str) -> bool {
    let b = s.as_bytes();
    let first = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&b.len())
        && b.first().is_some_and(first)
        && b.iter().all(|c| first(c) || *c == b'-')
}

/// `^[0-7][0-9A-HJKMNP-TV-Z]{25}$`, uppercase Crockford base32 (R61).
fn is_agent_ulid(s: &str) -> bool {
    let b = s.as_bytes();
    let crockford = |c: &u8| {
        c.is_ascii_digit() || (c.is_ascii_uppercase() && !matches!(c, b'I' | b'L' | b'O' | b'U'))
    };
    match b.split_first() {
        Some((first, rest)) => {
            b.len() == 26 && (b'0'..=b'7').contains(first) && rest.iter().all(crockford)
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_shapes() {
        let ok = route("POST", "/tools/ops/mcp", None).unwrap();
        assert_eq!(ok.0, Route::Tool(ToolServerName::new("ops").unwrap()));
        assert_eq!(ok.1, Method::POST);
        assert_eq!(
            route("GET", "/tools/ops/mcp", Some("")).unwrap().1,
            Method::GET
        );
        let agent = "/agents/01JB8Z5Q3W4X6Y7Z8A9BCDEFGH/mcp";
        assert_eq!(route("DELETE", agent, None).unwrap().0, Route::Agent);
        for (m, p, q, want) in [
            ("PUT", "/tools/ops/mcp", None, RelayError::MethodNotAllowed),
            ("get", "/tools/ops/mcp", None, RelayError::MethodNotAllowed),
            (
                "POST",
                "/tools/ops/mcp",
                Some("a=1"),
                RelayError::UnknownRoute,
            ),
            ("POST", "/tools/Ops/mcp", None, RelayError::UnknownRoute),
            ("POST", "/tools/-ops/mcp", None, RelayError::UnknownRoute),
            ("POST", "/tools//mcp", None, RelayError::UnknownRoute),
            ("POST", "/tools/ops/mcp/", None, RelayError::UnknownRoute),
            ("POST", "/tools/a/b/mcp", None, RelayError::UnknownRoute),
            ("POST", "/health", None, RelayError::UnknownRoute),
            ("POST", "/", None, RelayError::UnknownRoute),
            (
                "POST",
                "/agents/01jb8z5q3w4x6y7z8a9bcdefgh/mcp",
                None,
                RelayError::UnknownRoute,
            ),
            (
                "POST",
                "/agents/81JB8Z5Q3W4X6Y7Z8A9BCDEFGH/mcp",
                None,
                RelayError::UnknownRoute,
            ),
            (
                "POST",
                "/agents/01JB8Z5Q3W4X6Y7Z8A9BCDEFGI/mcp",
                None,
                RelayError::UnknownRoute,
            ),
            (
                "POST",
                "/agents/01JB8Z5Q3W4X6Y7Z8A9BCDEFG/mcp",
                None,
                RelayError::UnknownRoute,
            ),
        ] {
            assert_eq!(route(m, p, q), Err(want), "{m} {p} {q:?}");
        }
        let long = format!("/tools/{}/mcp", "a".repeat(64));
        assert_eq!(route("POST", &long, None), Err(RelayError::UnknownRoute));
        let max = format!("/tools/{}/mcp", "a".repeat(63));
        assert!(route("POST", &max, None).is_ok());
    }
}
