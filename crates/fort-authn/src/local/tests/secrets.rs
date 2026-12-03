//! No local secret in `Debug` or logs (SEC-002); the local pepper is its own key (SEC-010).

use std::os::unix::fs::PermissionsExt as _;
use std::sync::{Arc, Mutex};

use fort_core::local_auth::LocalSessionHandle;
use fort_store::repos::LocalAccountRepo;
use fort_store::types::OrgId;
use tracing_subscriber::fmt::MakeWriter;

use super::*;

/// Captures every log line written while it is the default subscriber.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[tokio::test]
async fn sec_002_local_secrets_redacted() {
    // contract: SEC-002
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let h = harness();
    let (id, name) = h.person(1).await;
    let LoginOutcome::Setup(t) = h.auth.login(name.as_str(), &pw(TEMP), ip(1)).await.unwrap()
    else {
        panic!("setup only");
    };
    let login = h
        .auth
        .setup(&t.handle, &pw(GOOD), &pw(GOOD), ip(1))
        .await
        .unwrap();
    let _ = h.auth.login(name.as_str(), &pw(NEXT), ip(2)).await;
    h.auth
        .change_password(&login.handle, &pw(GOOD), &pw(NEXT), &pw(NEXT), ip(1))
        .await
        .unwrap();
    let phc = h
        .store
        .get_local(&OrgId::default(), &id)
        .await
        .unwrap()
        .unwrap()
        .password_phc
        .unwrap();

    let shown = format!(
        "{:?} {:?} {:?} {:?} {:?} {:?} {:?}",
        pw(GOOD),
        login,
        t,
        h.auth,
        LocalSessionHandle::from_bytes(*login.handle.as_bytes()),
        SetupError::Rejected(PasswordRule::Reused),
        load_local_pepper(&h.pepper).unwrap(),
    );
    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    for text in [&shown, &logs] {
        for secret in [GOOD, NEXT, TEMP, phc.0.as_str()] {
            assert!(!text.contains(secret), "a secret leaked: {text}");
        }
        for bytes in [login.handle.as_bytes(), t.handle.as_bytes(), &[7u8; 32]] {
            assert!(!text.contains(&hex(bytes)), "handle or key bytes leaked");
            assert!(
                !text.contains(&format!("{bytes:?}")),
                "handle or key bytes leaked"
            );
        }
    }
}

#[tokio::test]
async fn sec_010_local_pepper_separate() {
    // contract: SEC-010
    let dir = tmp_dir("local-pepper");
    let path = dir.join("local-password.pepper");
    assert!(matches!(
        load_local_pepper(&path),
        Err(LocalPepperError::Missing { .. })
    ));
    assert!(!path.exists(), "never created");

    let short = dir.join("short.pepper");
    std::fs::write(&short, [1u8; 31]).unwrap();
    std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        load_local_pepper(&short),
        Err(LocalPepperError::Unsafe { .. })
    ));
    let open = dir.join("open.pepper");
    std::fs::write(&open, [1u8; 32]).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        load_local_pepper(&open),
        Err(LocalPepperError::Unsafe { .. })
    ));
    let link = dir.join("link.pepper");
    std::os::unix::fs::symlink(pepper_file(&dir, 3), &link).unwrap();
    assert!(matches!(
        load_local_pepper(&link),
        Err(LocalPepperError::Unsafe { .. })
    ));
    let err = load_local_pepper(&open).unwrap_err().to_string();
    assert!(
        err.contains("open.pepper") && !err.contains("0101"),
        "path and reason, no key"
    );

    // A verifier made under another pepper (a token pepper, say) never verifies locally.
    let h = harness();
    let (_, name) = h.active(1).await;
    let other_dir = tmp_dir("token-pepper");
    let token_pepper = load_local_pepper(&pepper_file(&other_dir, 9)).unwrap();
    assert_ne!(
        token_pepper.id(),
        load_local_pepper(&h.pepper).unwrap().id()
    );
    let foreign = crate::tokens::phc_hash(&token_pepper, GOOD).unwrap();
    assert!(!crate::tokens::phc_verify(
        &load_local_pepper(&h.pepper).unwrap(),
        GOOD,
        &foreign
    ));
    assert!(h.auth.login(name.as_str(), &pw(GOOD), ip(1)).await.is_ok());
}
