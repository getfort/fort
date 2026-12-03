//! The relay's route matcher and header allowlist (design/10 §3.7 steps 2–3, §3.8, TLH-008) on
//! arbitrary methods, paths and header maps: never panics, no dropped header survives, and the
//! four added `x-fort-*` headers are always present with the relay's values.

#![no_main]

use std::net::SocketAddr;

use fort_toolhost::relay::{Added, route, upstream_headers};
use hyper::Method;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;

/// Allowed upstream: the request allowlist plus what the relay sets.
const KEPT: [&str; 11] = [
    "content-type",
    "accept",
    "mcp-session-id",
    "mcp-protocol-version",
    "last-event-id",
    "content-length",
    "host",
    "x-fort-agent",
    "x-fort-project",
    "x-fort-request",
    "x-fort-relay-token",
];

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.split('\n');
    let first = lines.next().unwrap_or("");
    let (method, target) = first.split_once(' ').unwrap_or((first, ""));
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let _ = route(method, path, query);
    let mut inbound = HeaderMap::new();
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if let (Ok(k), Ok(v)) = (
            HeaderName::from_bytes(k.trim().as_bytes()),
            HeaderValue::from_str(v.trim()),
        ) {
            inbound.append(k, v);
        }
    }
    let added = Added {
        agent: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH",
        project: "sre",
        request: "01JBA0000000000000000000AT",
        token: "tok",
    };
    let host: SocketAddr = "172.30.0.2:8080"
        .parse()
        .unwrap_or(SocketAddr::from(([0, 0, 0, 0], 0)));
    let m = Method::from_bytes(method.as_bytes()).unwrap_or(Method::POST);
    let Ok(out) = upstream_headers(&inbound, &m, data.len(), host, &added) else {
        panic!("valid added values were refused");
    };
    for name in out.keys() {
        assert!(KEPT.contains(&name.as_str()), "{name} survived");
    }
    for (k, v) in [
        ("x-fort-agent", added.agent),
        ("x-fort-project", added.project),
        ("x-fort-request", added.request),
        ("x-fort-relay-token", added.token),
    ] {
        let all: Vec<_> = out.get_all(k).iter().collect();
        assert_eq!(all, [v], "{k}");
    }
    assert_eq!(out.get_all("content-length").iter().count(), 1);
});
