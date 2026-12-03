#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;

use serde_json::json;

use crate::McpError;
use crate::auth::context_of;
use crate::errors::TOKEN_FILE;
use crate::test_support::{BOB_TOKEN, World, probe_err, probe_ok};

// contract: OPM-002
// contract: OPM-008
#[tokio::test]
async fn opm_002_token_file_perms() {
    let w = World::new();
    // A valid CLI cache exists: a refused token file must never fall back to it.
    let (mut u, _) = w.two_users();
    let link = u.root.join("link");
    std::os::unix::fs::symlink(u.root.join("token"), &link).unwrap();
    #[rustfmt::skip]
    let refused = [(BOB_TOKEN, 0o644, None), (BOB_TOKEN, 0o640, None), ("not-an-arc-pat", 0o600, None),
        (BOB_TOKEN, 0o600, Some(link.into_os_string())), (BOB_TOKEN, 0o600, Some("token".into())),
        (BOB_TOKEN, 0o600, Some("".into()))];
    for (content, mode, path) in refused {
        u.token_file(content, mode);
        u.token_file = path.or(u.token_file.take());
        probe_err(
            &w.session(&u).await,
            json!({}),
            "not_authenticated",
            Some(TOKEN_FILE),
        )
        .await;
    }
    assert!(
        w.api.calls().is_empty(),
        "no RPC without a usable token file"
    );

    u.token_file(BOB_TOKEN, 0o600);
    probe_ok(&w.session(&u).await, json!({})).await;
    assert_eq!(
        w.api.calls()[0].metadata["authorization"],
        format!("Bearer {BOB_TOKEN}")
    );
}

#[test]
fn credentials_path_names_the_context() {
    let (dir, name) = context_of(Path::new("/h/.config/fort/credentials/work.json")).unwrap();
    assert_eq!(
        (dir.as_path(), name.as_str()),
        (Path::new("/h/.config/fort"), "work")
    );
    for bad in [
        "/h/fort/creds/w.json",
        "/h/fort/credentials/W.json",
        "/h/fort/credentials/w.toml",
        "w.json",
    ] {
        let r = context_of(Path::new(bad));
        assert!(
            matches!(
                r,
                Err(McpError::Config {
                    key: "credentials",
                    ..
                })
            ),
            "{bad}"
        );
    }
}
