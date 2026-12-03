#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_authn::client::{Credential, Fingerprint, TrustDecision, TrustStore};
use fort_core::SystemClock;

use super::save;
use crate::args::OutputFormat;
use crate::client::store;
use crate::{Ctx, Settings};

fn ctx(name: &str) -> Ctx {
    let base = std::env::temp_dir().join(format!("fort-cli-login-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    Ctx {
        config_dir: Some(base.join("fort")),
        fort_token: None,
        stdin: Mutex::new(Box::new(std::io::empty())),
        out: Arc::new(Mutex::new(Vec::<u8>::new())),
        err: Arc::new(Mutex::new(Vec::<u8>::new())),
        is_tty: false,
        stdin_tty: false,
        clock: Arc::new(SystemClock),
        admin_socket: PathBuf::from("/nonexistent"),
        browser: false,
    }
}

fn settings(server: &str) -> Settings {
    Settings {
        context: "default".into(),
        server: server.into(),
        project: None,
        format: OutputFormat::Json,
        timeout: Duration::from_secs(5),
        quiet: true,
        color: false,
        socket: false,
    }
}

fn token(c: char) -> Credential {
    Credential::Token {
        token: zeroize::Zeroizing::new(format!(
            "arc_pat_{}_{}",
            "a".repeat(10),
            c.to_string().repeat(52)
        )),
    }
}

#[test]
fn overlapping_first_logins_keep_one_consistent_context() {
    // contract: AUTH-003 (a stale pin decision never leaves a token beside another server's pin)
    let ctx = ctx("overlap");
    let store = store(&ctx).unwrap();
    let trust = TrustStore::new(store.clone());
    // Both logins decide before either commits: each sees "nothing pinned".
    let a = trust.decide("default", b"ca-a", None, false).unwrap();
    let b = trust.decide("default", b"ca-b", None, false).unwrap();
    assert!(matches!(
        (a, b),
        (TrustDecision::Pin(_), TrustDecision::Pin(_))
    ));
    let (fa, fb) = (Fingerprint::of_der(b"ca-a"), Fingerprint::of_der(b"ca-b"));

    save(&ctx, &settings("a.example:7443"), &token('a'), a, fa, None).unwrap();
    assert!(save(&ctx, &settings("b.example:7443"), &token('b'), b, fb, None).is_err());

    // A's token, server and pin, untouched by B.
    assert_eq!(store.load("default").unwrap(), token('a'));
    let cfg = store.load_config().unwrap();
    let c = &cfg.contexts["default"];
    assert_eq!(c.server, "a.example:7443");
    assert_eq!(c.ca_fingerprint.as_deref(), Some(fa.to_string().as_str()));

    // A login that saw A's pin as Trusted, but whose connection trusted another CA, is refused
    // too, so the guard does not depend on the decision alone.
    assert!(
        save(
            &ctx,
            &settings("b.example:7443"),
            &token('b'),
            TrustDecision::Trusted,
            fb,
            None
        )
        .is_err()
    );
    assert_eq!(store.load("default").unwrap(), token('a'));
}

#[test]
fn a_failed_save_leaves_the_previous_context_intact() {
    // contract: AUTH-003 (a login that cannot be saved changes neither the pin nor the server)
    let mut ctx = ctx("failed");
    let st = store(&ctx).unwrap();
    let fa = Fingerprint::of_der(b"ca-a");
    let a = TrustStore::new(st.clone())
        .decide("default", b"ca-a", None, false)
        .unwrap();
    save(&ctx, &settings("a.example:7443"), &token('a'), a, fa, None).unwrap();

    // `login --reset-trust` to B with a stdin token that is also FORT_TOKEN: the store refuses
    // to write it, after WhoAmI succeeded and the new pin was decided.
    let Credential::Token { token: b_token } = token('b') else {
        panic!("a token credential")
    };
    ctx.fort_token = Some(b_token.as_str().to_owned());
    let st = store(&ctx).unwrap();
    let fb = Fingerprint::of_der(b"ca-b");
    let replace = TrustStore::new(st.clone())
        .decide("default", b"ca-b", None, true)
        .unwrap();
    assert!(matches!(replace, TrustDecision::Replace { .. }));
    assert!(
        save(
            &ctx,
            &settings("b.example:7443"),
            &token('b'),
            replace,
            fb,
            None
        )
        .is_err()
    );

    let files = fort_authn::client::CredentialStore::new(st.dir());
    assert_eq!(files.load("default").unwrap(), token('a'));
    let cfg = files.load_config().unwrap();
    let c = &cfg.contexts["default"];
    assert_eq!(c.server, "a.example:7443");
    assert_eq!(c.ca_fingerprint.as_deref(), Some(fa.to_string().as_str()));
}

#[tokio::test]
async fn a_reader_never_pairs_a_credential_with_another_server() {
    // contract: AUTH-003 (each credential is saved bound to its server's CA, in the same file;
    // the initial load sends it only over a connection that trusted that CA). A `whoami`, then a
    // `login --reset-trust` from A to B: whichever moment the reader loads at, and whichever
    // server it connected to, it never sends one server's credential to the other.
    let ctx = ctx("reader");
    let st = store(&ctx).unwrap();
    let trust = TrustStore::new(st.clone());
    let (fa, fb) = (Fingerprint::of_der(b"ca-a"), Fingerprint::of_der(b"ca-b"));
    let a = trust.decide("default", b"ca-a", None, false).unwrap();
    save(&ctx, &settings("a.example:7443"), &token('a'), a, fa, None).unwrap();
    let s = settings("a.example:7443");
    let (c, sr) = (&ctx, &s);
    let read = |ca| async move { crate::client::Conn::trusting(ca).with_cached(c, sr).await };
    assert_eq!(read(fa).await.unwrap().credential(), Some(&token('a')));

    // B's step 1 only: B's pin beside A's credential, still bound to A. A reader connected to
    // B (round 8's case) does not take A's credential; one connected to A does, correctly.
    let b = trust.decide("default", b"ca-b", None, true).unwrap();
    st.update_config(|cfg| {
        let c = cfg.contexts.get_mut("default").unwrap();
        c.ca_fingerprint = Some(fb.to_string());
        c.server = "b.example:7443".into();
        Ok(())
    })
    .unwrap();
    assert!(read(fb).await.is_err());
    assert_eq!(read(fa).await.unwrap().credential(), Some(&token('a')));

    // B's whole save: B's credential, bound to B, goes only to B.
    st.update_config(|cfg| {
        cfg.contexts.get_mut("default").unwrap().ca_fingerprint = Some(fa.to_string());
        Ok(())
    })
    .unwrap();
    save(&ctx, &settings("b.example:7443"), &token('b'), b, fb, None).unwrap();
    assert!(read(fa).await.is_err());
    assert_eq!(read(fb).await.unwrap().credential(), Some(&token('b')));
    assert_eq!(st.load_bound("default").unwrap().1, Some(fb));
}

#[test]
fn a_failed_credential_write_rolls_the_pin_back() {
    // contract: AUTH-003 (no pin is left behind for a login whose credential was not written)
    use std::os::unix::fs::PermissionsExt as _;
    let ctx = ctx("rollback");
    let st = store(&ctx).unwrap();
    let trust = TrustStore::new(st.clone());
    let (fa, fb) = (Fingerprint::of_der(b"ca-a"), Fingerprint::of_der(b"ca-b"));
    let a = trust.decide("default", b"ca-a", None, false).unwrap();
    save(&ctx, &settings("a.example:7443"), &token('a'), a, fa, None).unwrap();
    let b = trust.decide("default", b"ca-b", None, true).unwrap();
    let creds = st.dir().join("credentials");
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = save(&ctx, &settings("b.example:7443"), &token('b'), b, fb, None);
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_err());
    let cfg = st.load_config().unwrap();
    let c = &cfg.contexts["default"];
    assert_eq!(c.server, "a.example:7443");
    assert_eq!(c.ca_fingerprint.as_deref(), Some(fa.to_string().as_str()));
    assert_eq!(st.load("default").unwrap(), token('a'));
}

#[tokio::test]
async fn a_saved_credential_without_a_server_is_never_sent() {
    // contract: AUTH-003 (an unbound credential on disk could be another server's: refused, even
    // under a matching pin; only FORT_TOKEN, never saved, falls back to the pin)
    let mut ctx = ctx("unbound");
    let st = store(&ctx).unwrap();
    let fa = Fingerprint::of_der(b"ca-a");
    let a = TrustStore::new(st.clone())
        .decide("default", b"ca-a", None, false)
        .unwrap();
    save(&ctx, &settings("a.example:7443"), &token('a'), a, fa, None).unwrap();
    st.save("default", &token('a')).unwrap();
    assert_eq!(st.load_bound("default").unwrap().1, None);
    let s = settings("a.example:7443");
    let r = crate::client::Conn::trusting(fa)
        .with_cached(&ctx, &s)
        .await;
    assert_eq!(
        r.err().map(|e| e.exit_code()),
        Some(crate::exit::UNAUTHENTICATED)
    );
    let Credential::Token { token: env } = token('e') else {
        panic!("a token credential")
    };
    ctx.fort_token = Some(env.as_str().to_owned());
    let conn = crate::client::Conn::trusting(fa)
        .with_cached(&ctx, &s)
        .await
        .unwrap();
    assert_eq!(conn.credential(), Some(&token('e')));
}
