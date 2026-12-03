#![allow(clippy::unwrap_used, reason = "tests")]

use tonic::codegen::http::{HeaderMap, HeaderValue};

use super::*;

fn map(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(*k, HeaderValue::from_static(v));
    }
    h
}

#[test]
fn only_binary_grpc_web_passes() {
    // contract: CON-003
    let ok = [
        "application/grpc-web+proto",
        "application/grpc-web+proto; charset=utf-8",
        "Application/GRPC-Web+Proto",
    ];
    for ct in ok {
        assert!(binary_grpc_web(&map(&[("content-type", ct)])), "{ct}");
    }
    let bad = [
        "application/grpc-web",
        "application/grpc-web-text+proto",
        "application/grpc",
        "application/json",
        "",
    ];
    for ct in bad {
        assert!(!binary_grpc_web(&map(&[("content-type", ct)])), "{ct}");
    }
    assert!(!binary_grpc_web(&HeaderMap::new()));
    let twice = map(&[
        ("content-type", "application/grpc-web+proto"),
        ("content-type", "application/grpc-web+proto"),
    ]);
    assert!(!binary_grpc_web(&twice));
}

#[test]
fn forwarded_headers_drop_every_client_credential() {
    // contract: CON-004
    let client = map(&[
        ("authorization", "Bearer client"),
        ("authorization", "Bearer two"),
        ("cookie", "__Host-fort_session=abc"),
        ("x-fort-csrf", "c"),
        ("x-fort-session-generation", "forged-generation"),
        ("accept", "application/grpc-web-text"),
        ("content-type", "application/grpc-web+proto"),
        ("grpc-timeout", "5S"),
    ]);
    let out = forwarded(&client, Some("session-bearer")).unwrap();
    let auth: Vec<_> = out.get_all("authorization").iter().collect();
    assert_eq!(auth, [&HeaderValue::from_static("Bearer session-bearer")]);
    assert!(auth[0].is_sensitive());
    assert!(out.get("cookie").is_none());
    assert!(out.get("x-fort-csrf").is_none());
    assert!(out.get("x-fort-session-generation").is_none());
    assert_eq!(out["accept"], GRPC_WEB_PROTO);
    assert_eq!(out["grpc-timeout"], "5S");
}

#[test]
fn cookie_values_must_be_single() {
    use crate::auth_routes::cookie_value;
    let one = map(&[("cookie", "a=1; __Host-fort_session=xyz; b=2")]);
    assert_eq!(cookie_value(&one, "__Host-fort_session"), Some("xyz"));
    let twice = map(&[
        ("cookie", "__Host-fort_session=x"),
        ("cookie", "__Host-fort_session=y"),
    ]);
    assert_eq!(cookie_value(&twice, "__Host-fort_session"), None);
    let lookalike = map(&[("cookie", "fort_session=x; __Host-fort_session_x=y")]);
    assert_eq!(cookie_value(&lookalike, "__Host-fort_session"), None);
}
