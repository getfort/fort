//! `fort login` (device flow and `--token-stdin`), the bearer kind, refresh on
//! `TOKEN_EXPIRED`, `FORT_TOKEN`, `logout` and `status`, against the fake API and `FakeIdp`.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_cli::Sink;
use fort_proto::v1::AuthIssuer;
use fort_testkit::idp::FakeIdp;
use support::{Fake, PRINCIPAL, TOKEN, config_dir, run};

fn issuer(idp: &FakeIdp, bearer: &str) -> AuthIssuer {
    AuthIssuer {
        name: "corp".into(),
        issuer: idp.issuer(),
        client_id: "fort".into(),
        scopes: vec!["openid".into(), "offline_access".into()],
        default: true,
        bearer: bearer.into(),
    }
}

/// `fort <line>` with the device flow: approves the code it prints as `sub`.
async fn device_login(dir: &std::path::Path, idp: &FakeIdp, line: &str) -> (u8, String) {
    let err = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (o, e): (Sink, Sink) = (Arc::new(Mutex::new(Vec::<u8>::new())), err.clone());
    let ctx = support::ctx(dir, "", None, o, e);
    let args: Vec<String> = std::iter::once("fort".to_owned())
        .chain(line.split_whitespace().map(str::to_owned))
        .collect();
    let cli = tokio::spawn(async move { fort_cli::run_args(args, &ctx).await });
    let mut approved = false;
    for _ in 0..200 {
        let text = String::from_utf8(err.lock().unwrap().clone()).unwrap();
        if let Some(code) = text.split("enter the code ").nth(1) {
            approved = idp.approve(code.trim(), "ada");
            break;
        }
        if cli.is_finished() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let code = cli.await.unwrap();
    let text = String::from_utf8(err.lock().unwrap().clone()).unwrap();
    assert!(approved || code != 0, "{text}");
    (code, text)
}

#[tokio::test]
async fn login_device_flow_saves_after_whoami() {
    let idp = FakeIdp::start().await.unwrap();
    let fake = Fake::start(false).await;
    fake.api.0.lock().unwrap().issuers = vec![issuer(&idp, "")];
    let dir = config_dir();

    // WhoAmI refused: nothing saved, nothing pinned.
    fake.api.0.lock().unwrap().whoami_fails = true;
    let (code, err) = device_login(
        &dir,
        &idp,
        &format!("--server {} login --no-browser", fake.server()),
    )
    .await;
    assert_eq!(code, 4, "{err}");
    assert!(!dir.join("credentials/default.json").exists());
    assert!(!dir.join("config.toml").exists());

    fake.api.0.lock().unwrap().whoami_fails = false;
    let (code, err) = device_login(
        &dir,
        &idp,
        &format!("--server {} login --no-browser", fake.server()),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    let cred = std::fs::read_to_string(dir.join("credentials/default.json")).unwrap();
    assert!(
        cred.contains(PRINCIPAL) && cred.contains("\"oidc\""),
        "{cred}"
    );
    let config = std::fs::read_to_string(dir.join("config.toml")).unwrap();
    assert!(
        config.contains("issuer = \"corp\"") && config.contains(&fake.server()),
        "{config}"
    );
    // The ID token was the bearer (the default kind).
    let bearers = fake.bearers();
    assert!(
        bearers.last().unwrap().starts_with("Bearer ey"),
        "{bearers:?}"
    );
}

#[tokio::test]
async fn login_bearer_kind_from_auth_config() {
    let idp = FakeIdp::start().await.unwrap();
    let fake = Fake::start(false).await;
    let dir = config_dir();
    fake.api.0.lock().unwrap().issuers = vec![issuer(&idp, "access_token")];
    let (code, err) = device_login(
        &dir,
        &idp,
        &format!("--server {} login --no-browser", fake.server()),
    )
    .await;
    assert_eq!(code, 0, "{err}");
    assert!(
        fake.bearers()
            .last()
            .unwrap()
            .starts_with("Bearer fake-access-")
    );
    assert_eq!(run(&dir, "whoami", "", None).await.code, 0);
    assert!(
        fake.bearers()
            .last()
            .unwrap()
            .starts_with("Bearer fake-access-")
    );

    // An unknown kind is a usage error; nothing is saved for that context.
    fake.api.0.lock().unwrap().issuers = vec![issuer(&idp, "bogus")];
    let line = format!("--context x --server {} login --no-browser", fake.server());
    let r = run(&dir, &line, "", None).await;
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(!dir.join("credentials/x.json").exists());
}

#[tokio::test]
async fn login_token_stdin_and_fort_token() {
    let fake = Fake::start(false).await;
    let dir = config_dir();
    let login = format!("--server {} login --token-stdin", fake.server());
    for bad in ["", "not-a-token\n"] {
        assert_eq!(run(&dir, &login, bad, None).await.code, 2);
    }
    let r = run(&dir, &login, &format!("{TOKEN}\n"), None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let cred = std::fs::read_to_string(dir.join("credentials/default.json")).unwrap();
    assert!(cred.contains(TOKEN));
    // FORT_TOKEN wins over the file and is never written.
    let other = TOKEN.replace("abcdefghij_", "zzzzzzzzzz_");
    assert_eq!(run(&dir, "whoami", "", Some(&other)).await.code, 0);
    assert_eq!(fake.bearers().last().unwrap(), &format!("Bearer {other}"));
    let cred = std::fs::read_to_string(dir.join("credentials/default.json")).unwrap();
    assert!(cred.contains(TOKEN) && !cred.contains(&other));
}

#[tokio::test]
async fn login_token_expired_refreshes_once() {
    let idp = FakeIdp::start().await.unwrap();
    let fake = Fake::start(false).await;
    fake.api.0.lock().unwrap().issuers = vec![issuer(&idp, "")];
    let dir = config_dir();
    let (code, err) = device_login(
        &dir,
        &idp,
        &format!("--server {} login --no-browser", fake.server()),
    )
    .await;
    assert_eq!(code, 0, "{err}");

    // TOKEN_EXPIRED once: one refresh (a new credential is saved), one retry, success.
    let cred = || std::fs::read_to_string(dir.join("credentials/default.json")).unwrap();
    let (before, saved) = (fake.calls().len(), cred());
    fake.api.0.lock().unwrap().expire = 1;
    let r = run(&dir, "whoami", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(fake.calls().len(), before + 2);
    assert_ne!(cred(), saved, "the refresh replaced the credential");

    // Always TOKEN_EXPIRED: exit 3 after exactly one retry.
    let before = fake.calls().len();
    fake.api.0.lock().unwrap().expire = u32::MAX;
    let r = run(&dir, "whoami", "", None).await;
    assert_eq!(r.code, 3, "{}", r.err);
    assert_eq!(fake.calls().len(), before + 2);
}

#[tokio::test]
async fn logout_deletes_only_the_context() {
    let fake = Fake::start(false).await;
    let dir = config_dir();
    for c in ["a", "b"] {
        let line = format!(
            "--context {c} --server {} login --token-stdin",
            fake.server()
        );
        assert_eq!(run(&dir, &line, TOKEN, None).await.code, 0);
    }
    assert_eq!(run(&dir, "--context a logout", "", None).await.code, 0);
    assert!(!dir.join("credentials/a.json").exists());
    assert!(dir.join("credentials/b.json").exists());
    assert_eq!(run(&dir, "--context a whoami", "", None).await.code, 3);
    assert_eq!(run(&dir, "--context b whoami", "", None).await.code, 0);
}

#[tokio::test]
async fn status_calls_three_rpcs() {
    let fake = Fake::start(false).await;
    let dir = config_dir();
    let login = format!("--server {} login --token-stdin", fake.server());
    assert_eq!(run(&dir, &login, TOKEN, None).await.code, 0);
    let r = run(&dir, "status", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        fake.calls(),
        ["WhoAmI", "Health", "GetRuntimeInfo", "GetStats"]
    );
    let bearers = fake.bearers();
    assert_eq!(bearers[1], "", "Health is anonymous");
    assert_eq!(bearers[2], format!("Bearer {TOKEN}"));
    let v: serde_json::Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(v["health"]["version"], "0.1.0");
    assert_eq!(v["runtimeInfo"]["governed"], true);
    assert_eq!(v["stats"]["approvalsPending"], 2);
    let r = run(&dir, "-o table status", "", None).await;
    assert!(r.out.contains("approvals pending  2"), "{}", r.out);
}

#[tokio::test]
async fn slow_call_hits_the_local_deadline() {
    let fake = Fake::start(false).await;
    let dir = config_dir();
    let login = format!("--server {} login --token-stdin", fake.server());
    assert_eq!(run(&dir, &login, &format!("{TOKEN}\n"), None).await.code, 0);
    fake.api.0.lock().unwrap().whoami_delay = Some(Duration::from_secs(5));
    let started = std::time::Instant::now();
    let r = run(&dir, "--timeout 1s whoami", "", None).await;
    assert_eq!(r.code, 7, "a call past --timeout is exit 7: {}", r.err);
    assert!(r.err.contains("timed out"), "{}", r.err);
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn help_and_version_go_to_stdout() {
    let dir = config_dir();
    for line in ["--help", "--version"] {
        let r = run(&dir, line, "", None).await;
        assert_eq!(r.code, 0, "{line}");
        assert!(!r.out.is_empty() && r.err.is_empty(), "{line}: {}", r.err);
    }
    let r = run(&dir, "--no-such-flag", "", None).await;
    assert_eq!(r.code, 2);
    assert!(r.out.is_empty() && !r.err.is_empty());
}

/// A stdin that sends nothing for 10 s, like a terminal nobody types into.
struct Silent;

impl std::io::Read for Silent {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(Duration::from_secs(10));
        Ok(0)
    }
}

impl std::io::BufRead for Silent {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        std::thread::sleep(Duration::from_secs(10));
        Ok(&[])
    }
    fn consume(&mut self, _: usize) {}
}

#[tokio::test]
async fn token_stdin_read_does_not_block_the_runtime() {
    // A blocking read on the (current-thread) runtime would starve the timer below, and so
    // Ctrl-C's `select!` branch too.
    let fake = Fake::start(false).await;
    let dir = config_dir();
    let out: Sink = Arc::new(Mutex::new(Vec::<u8>::new()));
    let err: Sink = Arc::new(Mutex::new(Vec::<u8>::new()));
    let mut ctx = support::ctx(&dir, "", None, out, err);
    ctx.stdin = Mutex::new(Box::new(Silent));
    let line = format!("--server {} login --token-stdin", fake.server());
    let args: Vec<String> = std::iter::once("fort".to_owned())
        .chain(line.split_whitespace().map(str::to_owned))
        .collect();
    let started = std::time::Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(2), fort_cli::run_args(args, &ctx)).await;
    assert!(r.is_err(), "still waiting for stdin");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!dir.join("credentials/default.json").exists());
}

#[tokio::test]
async fn refresh_never_sends_a_newer_login_to_this_server() {
    // A concurrent `fort login` replaces the context's credential while `whoami` waits on this
    // server; this server then answers TOKEN_EXPIRED. The retry must not carry the new login.
    let idp = FakeIdp::start().await.unwrap();
    let fake = Fake::start(false).await;
    fake.api.0.lock().unwrap().issuers = vec![issuer(&idp, "")];
    let dir = config_dir();
    let login = format!("--server {} login --no-browser", fake.server());
    assert_eq!(device_login(&dir, &idp, &login).await.0, 0);

    {
        let mut s = fake.api.0.lock().unwrap();
        s.expire = 1;
        s.whoami_delay = Some(Duration::from_millis(500));
    }
    let before = fake.bearers().len();
    let whoami = tokio::spawn({
        let dir = dir.clone();
        async move { run(&dir, "whoami", "", None).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let other = fort_authn::client::Credential::Token {
        token: zeroize::Zeroizing::new(TOKEN.to_owned()),
    };
    fort_authn::client::CredentialStore::new(&dir)
        .save("default", &other)
        .unwrap();
    let r = whoami.await.unwrap();

    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.err.contains("signed in again"), "{}", r.err);
    let sent = &fake.bearers()[before..];
    assert_eq!(sent.len(), 1, "no retry: {sent:?}");
    assert!(!sent.iter().any(|b| b.contains(TOKEN)), "{sent:?}");
}
