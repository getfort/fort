//! AUTH-003 (the CLI pins the CA and refuses a changed one) and AUTH-008 (credential files
//! only 0600 in a 0700 directory, broader ones refused), through the `fort` command line.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::os::unix::fs::PermissionsExt as _;

use fort_authn::client::Fingerprint;
use support::{Fake, TOKEN, config_dir, run};

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn chmod(p: &std::path::Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

#[tokio::test]
async fn auth_003_cli_refuses_changed_ca() {
    // contract: AUTH-003
    let dir = config_dir();
    let one = Fake::start(false).await;
    let pin_one = Fingerprint::of_der(&one.ca_der).to_string();
    let login = format!("--server {} login --token-stdin", one.server());
    let r = run(&dir, &login, TOKEN, None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let config = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    assert!(config.contains(&pin_one), "{config}");
    assert_eq!(run(&dir, "whoami", "", None).await.code, 0);

    // The same context, a server with another CA: refused, naming both pins and the fix.
    let two = Fake::start(false).await;
    let pin_two = Fingerprint::of_der(&two.ca_der).to_string();
    let r = run(&dir, &format!("--server {} whoami", two.server()), "", None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(
        r.err.contains(&pin_one) && r.err.contains(&pin_two),
        "{}",
        r.err
    );
    assert!(r.err.contains("--reset-trust"), "{}", r.err);
    assert!(two.calls().is_empty(), "no RPC reached the impostor");
    // A plain login does not replace the pin either.
    let r = run(
        &dir,
        &format!("--server {} login --token-stdin", two.server()),
        TOKEN,
        None,
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.err);

    // --reset-trust re-pins CA 2.
    let reset = format!(
        "--server {} login --token-stdin --reset-trust",
        two.server()
    );
    assert_eq!(run(&dir, &reset, TOKEN, None).await.code, 0);
    let config = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    assert!(
        config.contains(&pin_two) && !config.contains(&pin_one),
        "{config}"
    );
    assert_eq!(run(&dir, "whoami", "", None).await.code, 0);

    // A wrong --ca-fingerprint is refused, and nothing is saved for that context.
    let wrong = format!(
        "--context other --server {} login --token-stdin --ca-fingerprint {pin_one}",
        two.server()
    );
    let r = run(&dir, &wrong, TOKEN, None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(!dir.join("credentials/other.json").exists());
    let config = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    assert!(!config.contains("[contexts.other]"), "{config}");
}

#[tokio::test]
async fn auth_003_chain_without_ca_is_refused() {
    // contract: AUTH-003
    let dir = config_dir();
    // A server that sends no CA in its chain cannot be pinned.
    let bare = Fake::start(true).await;
    let r = run(
        &dir,
        &format!(
            "--context bare --server {} login --token-stdin",
            bare.server()
        ),
        TOKEN,
        None,
    )
    .await;
    assert_eq!(r.code, 7, "{}", r.err);
    assert!(r.err.contains("no CA certificate"), "{}", r.err);
    assert!(!dir.join("credentials/bare.json").exists());
}

#[tokio::test]
async fn auth_008_cli_refuses_broad_modes() {
    // contract: AUTH-008
    let dir = config_dir();
    let fake = Fake::start(false).await;
    let login = format!("--server {} login --token-stdin", fake.server());
    assert_eq!(run(&dir, &login, TOKEN, None).await.code, 0);
    let cred = dir.join("credentials/default.json");
    assert_eq!(mode(&cred), 0o600);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("credentials")), 0o700);
    assert!(
        std::fs::read_to_string(&cred)
            .unwrap()
            .contains("\"kind\":\"token\"")
            || std::fs::read_to_string(&cred)
                .unwrap()
                .contains("\"kind\": \"token\"")
    );

    chmod(&cred, 0o644);
    let r = run(&dir, "whoami", "", None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(
        r.err.contains("AUTH-008") && r.err.contains("credentials/default.json"),
        "{}",
        r.err
    );
    chmod(&cred, 0o600);
    assert_eq!(run(&dir, "whoami", "", None).await.code, 0);

    chmod(&dir.join("credentials"), 0o755);
    let r = run(&dir, "whoami", "", None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("AUTH-008"), "{}", r.err);
}
