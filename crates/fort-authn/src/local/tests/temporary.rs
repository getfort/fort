//! The server-made temporary password (M25d; AUTH-015, SEC-002): length, alphabet, freshness, a
//! verifier that matches under the pepper, and nothing printed.

use super::*;
use crate::local::{LocalProvisioner, ProvisionError, TEMPORARY_PASSWORD_CHARS};
use crate::tokens::phc_verify;

// contract: AUTH-015
#[tokio::test]
async fn auth_015_temporary_password_shape_and_verifier() {
    let h = harness();
    let p = LocalProvisioner::new(&h.auth);
    let (a, b) = (
        p.stage_credential().await.unwrap(),
        p.stage_credential().await.unwrap(),
    );
    for c in [&a, &b] {
        let text = c.password.as_str();
        assert_eq!(text.len(), TEMPORARY_PASSWORD_CHARS);
        assert!(
            text.bytes()
                .all(|x| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&x)),
            "Crockford base32 without I, L, O, U: {text}"
        );
    }
    assert_ne!(a.password.as_str(), b.password.as_str(), "fresh every time");
    // The verifier is the pepper's Argon2id for exactly that password, and for no other.
    let pepper = load_local_pepper(&h.pepper).unwrap();
    assert_eq!(a.pepper_id, pepper.id());
    assert!(phc_verify(&pepper, a.password.as_str(), &a.phc));
    assert!(!phc_verify(&pepper, b.password.as_str(), &a.phc));
    assert!(a.phc.0.starts_with("$argon2id$"));
    assert_ne!(a.phc, b.phc, "a fresh salt each time");
}

// contract: SEC-002
#[tokio::test]
async fn sec_002_temporary_password_is_never_printed() {
    let h = harness();
    let c = LocalProvisioner::new(&h.auth)
        .stage_credential()
        .await
        .unwrap();
    let shown = format!(
        "{:?} {:?} {:?}",
        c,
        c.password,
        LocalProvisioner::new(&h.auth)
    );
    assert!(!shown.contains(c.password.as_str()), "{shown}");
    assert!(!shown.contains(&c.phc.0), "{shown}");
}

// contract: AUTH-018
#[tokio::test]
async fn auth_018_a_busy_pool_makes_no_credential() {
    let h = harness();
    let held = h.workers.permit().await.unwrap();
    let all: Vec<_> = {
        let mut v = vec![held];
        while let Ok(p) = h.workers.permit().await {
            v.push(p);
        }
        v
    };
    let got = LocalProvisioner::new(&h.auth).stage_credential().await;
    assert_eq!(got.unwrap_err(), ProvisionError::Unavailable);
    drop(all);
}
