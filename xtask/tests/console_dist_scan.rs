//! The `console/dist` scan of `cargo xtask console {check,build}` (CON-005, design/17 §3.8, C-14),
//! over the fixture trees in `tests/fixtures/console_dist/`. No node needed.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{fixtures, scratch, strings, write};
use xtask::console::dist_scan::scan;

fn run(case: &str) -> Vec<String> {
    let dir = fixtures().join("console_dist");
    let allow = std::fs::read_to_string(dir.join("urls.allow")).unwrap();
    strings(&scan(&dir.join(case), &allow).unwrap())
}

#[test]
fn con_005_dist_no_external_origin() {
    // contract: CON-005
    assert_eq!(run("clean"), Vec::<String>::new());
    assert_eq!(
        run("external_url"),
        [
            "CON-005: assets/index-abc123.js: absolute URL not in console/urls.allow: https://cdn.example/x.js"
        ]
    );
    assert_eq!(
        run("inline_script"),
        ["CON-005: index.html: inline <script> without src"]
    );
    assert_eq!(
        run("inline_style"),
        [
            "CON-005: index.html: <style> element",
            "CON-005: index.html: inline style attribute",
        ]
    );
    assert_eq!(
        run("protocol_relative"),
        [
            "CON-005: assets/index-def456.css: protocol-relative URL: //cdn.example/bg.png",
            "CON-005: index.html: protocol-relative URL: //cdn.example/a.css",
        ]
    );
    assert_eq!(
        run("demo_marker"),
        [
            "CON-005: assets/index-abc123.js: contains the demo seed (__FORT_DEMO_SEED__); demo code must not reach a production build"
        ]
    );
}

#[test]
fn con_005_dist_scan_edge_cases() {
    // contract: CON-005
    let root = scratch("console-dist-edges");
    // No index.html at all.
    write(&root, "empty/assets/a.js", "1;\n");
    assert_eq!(
        strings(&scan(&root.join("empty"), "").unwrap()),
        ["CON-005: index.html: missing; the build did not produce the SPA shell"]
    );
    // Websocket URLs and an allowlist entry that is a prefix of a longer host are both caught.
    write(
        &root,
        "ws/index.html",
        "<script type=\"module\" src=\"/assets/a.js\"></script>\n",
    );
    write(
        &root,
        "ws/assets/a.js",
        "new WebSocket(\"wss://evil.example/s\");\nfetch('https://react.dev.evil.example/x');\n",
    );
    assert_eq!(
        strings(&scan(&root.join("ws"), "https://react.dev/\n").unwrap()),
        [
            "CON-005: assets/a.js: absolute URL not in console/urls.allow: https://react.dev.evil.example/x",
            "CON-005: assets/a.js: absolute URL not in console/urls.allow: wss://evil.example/s",
        ]
    );
    // An allowlist line that isn't an absolute http(s) URL is itself a finding.
    write(&root, "ok/index.html", "<script src=\"/a.js\"></script>\n");
    assert_eq!(
        strings(&scan(&root.join("ok"), "cdn.example\n# comment\n\n").unwrap()),
        ["CON-005: console/urls.allow: entry must be an absolute http(s) URL: cdn.example"]
    );
    // An entry with no path matches that exact URL only: not a longer host, a port or a path.
    write(
        &root,
        "exact/index.html",
        "<script src=\"/a.js\"></script>\n",
    );
    write(
        &root,
        "exact/a.js",
        "u(`http://localhost`);u(`http://localhost.evil.example/x`);u(`http://localhost:8080`);u(`http://localhost/p`);\n",
    );
    assert_eq!(
        strings(&scan(&root.join("exact"), "http://localhost\n").unwrap()),
        [
            "CON-005: a.js: absolute URL not in console/urls.allow: http://localhost.evil.example/x",
            "CON-005: a.js: absolute URL not in console/urls.allow: http://localhost/p",
            "CON-005: a.js: absolute URL not in console/urls.allow: http://localhost:8080",
        ]
    );
    // Upper-case tags and attributes are still found.
    write(
        &root,
        "upper/index.html",
        "<SCRIPT>x()</SCRIPT><DIV STYLE=\"a\"></DIV>\n",
    );
    assert_eq!(
        strings(&scan(&root.join("upper"), "").unwrap()),
        [
            "CON-005: index.html: inline <script> without src",
            "CON-005: index.html: inline style attribute",
        ]
    );
}

#[test]
fn con_005_dist_scan_catches_every_form() {
    // contract: CON-005 (forms a built bundle or a copied public/ file can take)
    let root = scratch("console-dist-forms");
    write(
        &root,
        "index.html",
        "<script type=\"module\" src=\"/assets/a.js\"></script>\n",
    );
    write(
        &root,
        "assets/a.js",
        "import(\"//cdn.example/x.js\");fetch(`//evil.example/api`);a.src = '//t.example/p';\nconst j=\"https:\\/\\/esc.example\\/y\";\n",
    );
    write(
        &root,
        "assets/b.css",
        "a{background:url( //css.example/bg.png)}\n",
    );
    write(
        &root,
        "extra.html",
        "<link href = \"//sp.example/a.css\"><img srcset=\"/a.png 1x, //set.example/b.png 2x\" onerror = \"x()\"><a href=\"javascript:alert(1)\">x</a>\n",
    );
    // Hosts without a dot: an IPv4 address, a single label and an IPv6 literal.
    write(
        &root,
        "assets/d.js",
        "u(\"//203.0.113.10/a.js\");u('//cdn/a.js');u(`//[2001:db8::1]/a.js`);\n",
    );
    // Not URLs: a regex-like `//` and a path with no host.
    write(
        &root,
        "assets/c.js",
        "const r=x.split(\"//\");const p=\"//\"+\"a\";\n",
    );
    assert_eq!(
        strings(&scan(&root, "").unwrap()),
        [
            "CON-005: assets/a.js: absolute URL not in console/urls.allow: https://esc.example/y",
            "CON-005: assets/a.js: protocol-relative URL: //cdn.example/x.js",
            "CON-005: assets/a.js: protocol-relative URL: //evil.example/api",
            "CON-005: assets/a.js: protocol-relative URL: //t.example/p",
            "CON-005: assets/b.css: protocol-relative URL: //css.example/bg.png",
            "CON-005: assets/d.js: protocol-relative URL: //203.0.113.10/a.js",
            "CON-005: assets/d.js: protocol-relative URL: //[2001:db8::1]/a.js",
            "CON-005: assets/d.js: protocol-relative URL: //cdn/a.js",
            "CON-005: extra.html: inline event handler attribute",
            "CON-005: extra.html: javascript: URL",
            "CON-005: extra.html: protocol-relative URL: //set.example/b.png",
            "CON-005: extra.html: protocol-relative URL: //sp.example/a.css",
        ]
    );
}

#[test]
fn con_005_real_allowlist_is_valid() {
    // contract: CON-005 (console/urls.allow parses, and every entry is an absolute URL)
    let allow = std::fs::read_to_string(common::repo_root().join("console/urls.allow")).unwrap();
    let root = scratch("console-dist-real-allow");
    write(
        &root,
        "index.html",
        "<script type=\"module\" src=\"/assets/a.js\"></script>\n",
    );
    assert_eq!(strings(&scan(&root, &allow).unwrap()), Vec::<String>::new());
}
