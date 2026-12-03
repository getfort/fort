#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::sync::Arc;

use fort_core::SystemClock;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::errors::ErrorCode;
use crate::limits::resolve_under_roots;
use crate::quote::{UntrustedSource, quote};
use crate::test_support::{World, assert_tool_error, base_config, fresh_root, probe};
use crate::{McpError, Settings};

// contract: OPM-008
#[test]
fn opm_008_paths() {
    let root = fs::canonicalize(fresh_root()).unwrap();
    fs::create_dir(root.join("bundle")).unwrap();
    fs::write(root.join("bundle/a.yaml"), "x").unwrap();
    let outside = fs::canonicalize(fresh_root()).unwrap();
    fs::write(outside.join("secret"), "x").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
    let evil = format!("{}-evil", root.display());
    fs::create_dir_all(&evil).unwrap();
    let roots = [root.clone()];
    let (long, secret) = ("a".repeat(4_097), outside.join("secret"));
    #[rustfmt::skip]
    let bad = ["../..", "escape", "escape/secret", secret.to_str().unwrap(), &evil, "missing", "a\0b", &long, ""];
    for b in bad {
        let e = resolve_under_roots(b, &roots, &root).unwrap_err();
        assert_eq!(e.code, ErrorCode::PathNotAllowed, "{b:?}");
    }
    let inside = resolve_under_roots("bundle/a.yaml", &roots, &root).unwrap();
    assert_eq!(inside, root.join("bundle/a.yaml"));
    assert_eq!(resolve_under_roots(".", &roots, &root).unwrap(), root);

    let mut cfg = base_config("127.0.0.1:7443", "/x/fort/credentials/default.json".into());
    cfg.policy_roots = vec![root.join("missing")];
    let r = Settings::from_config(&cfg, &root, Arc::new(SystemClock));
    assert!(matches!(
        r,
        Err(McpError::Config {
            key: "mcp.policy_roots",
            ..
        })
    ));
}

// contract: OPM-009
#[tokio::test]
async fn opm_009_limits() {
    // 1 MiB whose 2,048-byte cut falls inside a 2-byte character.
    let full = format!("a{}b", "é".repeat(524_287));
    let quoted = quote(UntrustedSource::Agent, &full, 2_048);
    let hex: String = Sha256::digest(full.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .concat();
    assert!(quoted.truncated && full.starts_with(&quoted.value));
    assert_eq!(
        (quoted.bytes, quoted.value.len(), quoted.sha256),
        (1_048_576, 2_047, hex)
    );
    assert!(quote(UntrustedSource::Runtime, &full, 8_192).value.len() <= 8_192);
    let small = quote(UntrustedSource::Agent, "ok", 2_048);
    assert!(!small.truncated && small.value == "ok" && small.bytes == 2);

    // Every result passes the backstop: nothing over `result_bytes` is sent.
    let w = World::new();
    let session = w.session(&w.user()).await;
    let big = probe(&session, json!({"bytes": 1 << 20})).await;
    assert_tool_error(&big, "internal", None, None);
    let sc = big.structured_content.unwrap();
    assert_eq!(sc["error"]["message"], "result too large");
    assert!(serde_json::to_vec(&sc).unwrap().len() <= 65_536);
    assert_eq!(
        probe(&session, json!({"bytes": 1_000})).await.is_error,
        Some(false)
    );
    // The cap is over structuredContent (40 KB here), not its escaped text copy (80 KB).
    let escaped = json!({"bytes": 20_000, "fill": "\""});
    assert_eq!(probe(&session, escaped).await.is_error, Some(false));
}
