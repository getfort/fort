#![allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]

use std::path::Path;

use http_body_util::BodyExt as _;

use super::*;

async fn read(resp: http::Response<Body>) -> (StatusCode, http::HeaderMap, Vec<u8>) {
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes().to_vec();
    (parts.status, parts.headers, bytes)
}

#[tokio::test]
async fn serves_assets_and_the_shell() {
    let a = Assets::from_files(&[
        ("index.html", b"<!doctype html>"),
        ("assets/app-1a2b.js", b"x()"),
    ]);
    let (status, h, body) = read(a.respond("/assets/app-1a2b.js")).await;
    assert_eq!(
        (status, body.as_slice()),
        (StatusCode::OK, b"x()".as_slice())
    );
    assert_eq!(h[header::CACHE_CONTROL], IMMUTABLE);
    assert_eq!(h[header::CONTENT_TYPE], "text/javascript; charset=utf-8");
    for path in ["/", "/agents/platform-ops/sre-agent", "/policy"] {
        let (status, h, body) = read(a.respond(path)).await;
        assert_eq!(
            (status, body.as_slice()),
            (StatusCode::OK, b"<!doctype html>".as_slice()),
            "{path}"
        );
        assert_eq!(h[header::CACHE_CONTROL], NO_STORE);
    }
    for path in [
        "/assets/missing.js",
        "/assets/../index.html",
        "/assets/.hidden",
        "/assets/a/b.js",
        "/assets/",
    ] {
        assert_eq!(
            read(a.respond(path)).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

#[tokio::test]
async fn not_built_page() {
    let a = Assets::from_files(&[]);
    assert!(!a.built());
    let (status, h, body) = read(a.respond("/")).await;
    assert_eq!(
        (status, String::from_utf8(body).unwrap()),
        (StatusCode::OK, NOT_BUILT.to_owned())
    );
    assert_eq!(h[header::CACHE_CONTROL], NO_STORE);
}

#[tokio::test]
async fn assets_embed_real_dist() {
    // Proves the embed path: whatever `console/dist` holds at build time is what fortd serves.
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../console/dist");
    let a = Assets::embedded();
    let index = dist.join("index.html");
    if !index.exists() {
        assert!(!a.built());
        assert_eq!(read(a.respond("/")).await.2, NOT_BUILT.as_bytes());
        return;
    }
    assert!(a.built());
    assert_eq!(read(a.respond("/")).await.2, std::fs::read(&index).unwrap());
    for entry in std::fs::read_dir(dist.join("assets"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = entry.file_name().into_string().unwrap();
        let (status, _, body) = read(a.respond(&format!("/assets/{name}"))).await;
        assert_eq!(status, StatusCode::OK, "{name}");
        assert_eq!(body, std::fs::read(entry.path()).unwrap(), "{name}");
    }
}
