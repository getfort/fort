//! Verification: T-02, T-04 … T-08 and the pepper states.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use fort_core::identity::{AuthVia, Caller, CallerPrincipal, PrincipalKind};
use fort_store::types::OrgId;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use super::*;
use crate::principal::{Authenticator, AuthnError, AuthnStatus};

fn invalid<T>(r: &Result<T, AuthnError>) -> bool {
    matches!(r, Err(AuthnError::Invalid))
}

#[tokio::test]
async fn auth_002_t02_stored_as_peppered_argon2id() {
    // contract: AUTH-002
    let h = h().await;
    let (a, b) = (h.issue(&h.ci).await, h.issue(&h.ci).await);
    let org = OrgId::default();
    let state = Pepper::load_or_create(&h.pepper_path, h.store.as_ref(), &org).await;
    let Ok(PepperState::Ready(pepper)) = state else {
        panic!("pepper loads");
    };
    let mut salts = vec![];
    for t in [&a, &b] {
        let secret = &t.token[19..];
        let stored = h.stored(&t.info.prefix).await;
        let phc = &stored.phc_hash.0;
        assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
        assert!(!phc.contains(secret) && !format!("{stored:?}").contains(secret));
        salts.push(phc.split('$').nth(4).unwrap().to_owned());
        assert_eq!(stored.pepper_id, pepper.id());
        assert!(hash::verify(&pepper, secret, &stored.phc_hash));
        let other = Pepper::from_key(Zeroizing::new([7u8; 32]));
        assert!(!hash::verify(&other, secret, &stored.phc_hash), "peppered");
    }
    assert_ne!(salts[0], salts[1], "salts are unique");
}

#[tokio::test]
async fn auth_002_t06_revoked_expired_disabled_invalid() {
    // contract: AUTH-002
    // contract: AUTH-012
    let h = h().await;
    let revoked = h.issue(&h.ci).await;
    let ci2 = h.service_account("ci2").await;
    let disabled = h.issue(&ci2).await;
    let expiring = h.try_issue(&h.ci, Some(TTL_MIN)).await.unwrap();
    for t in [&revoked, &disabled, &expiring] {
        let (id, kind) = (t.info.principal_id, PrincipalKind::ServiceAccount);
        let want = Caller {
            principal: CallerPrincipal::Principal { id, kind },
            via: AuthVia::LocalToken { token: t.info.id },
            groups: vec![],
            credential_expires_at: Some(t.info.expires_at),
        };
        assert_eq!(h.tokens.verify(&t.token).await, Ok(want));
    }
    h.revoke(&revoked.info).await;
    assert!(invalid(&h.tokens.verify(&revoked.token).await), "revoked");
    h.disable(ci2.id).await;
    assert!(invalid(&h.tokens.verify(&disabled.token).await), "disabled");
    h.clock.advance(TTL_MIN);
    assert!(invalid(&h.tokens.verify(&expiring.token).await), "expired");
}

#[tokio::test]
async fn auth_002_t08_new_pepper_invalidates() {
    // contract: AUTH-002
    let h = h().await;
    let t = h.issue(&h.ci).await;
    assert!(h.tokens.verify(&t.token).await.is_ok());
    std::fs::write(&h.pepper_path, [9u8; 32]).unwrap();
    let org = OrgId::default();
    let state = Pepper::load_or_create(&h.pepper_path, h.store.as_ref(), &org).await;
    let stored = h.stored(&t.info.prefix).await;
    let Ok(state) = state else {
        panic!("loads");
    };
    let PepperState::Ready(p) = &state else {
        panic!("a replaced pepper loads");
    };
    assert_ne!(p.id(), stored.pepper_id, "a new pepper has a new id");
    let replaced = LocalTokens::new(h.store.clone(), h.clock.clone(), state);
    assert!(invalid(&replaced.verify(&t.token).await));
    assert_eq!(replaced.argon2_runs(), 0, "refused on pepper_id first");
}

#[tokio::test]
async fn auth_007_t04_unknown_prefix_skips_argon2() {
    // contract: AUTH-007
    let h = h().await;
    h.issue(&h.ci).await;
    let unknown = format::mint().unwrap();
    assert!(invalid(&h.tokens.verify(&unknown.token).await));
    assert_eq!(h.tokens.argon2_runs(), 0);
}

#[tokio::test]
async fn auth_007_t05_wrong_secret() {
    // contract: AUTH-007
    let h = h().await;
    let t = h.issue(&h.ci).await;
    let bad = wrong_secret(&t.token);
    assert!(invalid(&h.tokens.verify(&bad).await));
    assert_eq!(h.tokens.argon2_runs(), 1);
    assert_eq!(h.tokens.cached(), 0, "a failure is never cached");
}

#[tokio::test]
async fn auth_007_t07_revoke_evicts_before_return() {
    // contract: AUTH-007
    let h = h().await;
    let t = h.issue(&h.ci).await;
    assert!(h.tokens.verify(&t.token).await.is_ok());
    assert_eq!(h.tokens.cached(), 1);
    assert!(h.tokens.verify(&t.token).await.is_ok());
    assert_eq!(h.tokens.argon2_runs(), 1, "the second use was a cache hit");
    h.revoke(&t.info).await;
    assert_eq!(h.tokens.cached(), 0, "evicted before revoke returned");
    assert!(invalid(&h.tokens.verify(&t.token).await));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_007_t07_inflight_verify_cannot_recache() {
    // contract: AUTH-007
    let h = h().await;
    let t = h.issue(&h.ci).await;
    let (reached, release) = (Arc::new(Semaphore::new(0)), Arc::new(Semaphore::new(0)));
    *h.tokens.hooks.pause.lock().unwrap() = Some((reached.clone(), release.clone()));
    let (tokens, token) = (h.tokens.clone(), t.token.as_str().to_owned());
    let inflight = tokio::spawn(async move { tokens.verify(&token).await });
    reached.acquire().await.unwrap().forget();
    h.revoke(&t.info).await;
    release.add_permits(1);
    // It looked the token up before the revocation, so it may still succeed once.
    assert!(inflight.await.unwrap().is_ok());
    assert_eq!(h.tokens.cached(), 0, "the in-flight one did not re-cache");
    assert!(invalid(&h.tokens.verify(&t.token).await));
}

#[tokio::test]
async fn auth_007_failures_indistinguishable() {
    // contract: AUTH-007
    let h = h().await;
    let revoked = h.issue(&h.ci).await;
    h.revoke(&revoked.info).await;
    let ci2 = h.service_account("ci2").await;
    let disabled = h.issue(&ci2).await;
    h.disable(ci2.id).await;
    let expired = h.try_issue(&h.ci, Some(TTL_MIN)).await.unwrap();
    let wrong = wrong_secret(&h.issue(&h.ci).await.token);
    h.clock.advance(TTL_MIN + Duration::from_secs(1));
    let malformed = format!("{}-", &revoked.token[..70]);
    let unknown = format::mint().unwrap().token.as_str().to_owned();
    let causes = [
        malformed,
        unknown,
        wrong,
        revoked.token.as_str().to_owned(),
        expired.token.as_str().to_owned(),
        disabled.token.as_str().to_owned(),
    ];
    let (router, mut seen) = (h.router(100), vec![]);
    for c in &causes {
        let header = format!("Bearer {c}");
        let e = router.authenticate(&bearer(&header, 1)).await.unwrap_err();
        seen.push((e, e.reason(), e.to_string()));
    }
    for s in &seen {
        assert_eq!(*s, seen[0], "same variant, wire reason and message");
    }
    assert_eq!(seen[0].1, (AuthnStatus::Unauthenticated, "token_invalid"));
}

#[tokio::test]
async fn auth_002_pepper_missing_with_tokens_disables() {
    // contract: AUTH-002
    let h = h().await;
    let t = h.issue(&h.ci).await;
    let (dir, org) = (tmp_dir("pepper2"), OrgId::default());
    let missing = dir.join("token.pepper");
    let load = async |path: &std::path::Path| {
        Pepper::load_or_create(path, h.store.as_ref(), &org)
            .await
            .unwrap()
    };
    let state = load(&missing).await;
    assert!(
        matches!(state, PepperState::Disabled),
        "missing, tokens exist"
    );
    assert!(!missing.exists(), "not created while tokens exist");
    let off = LocalTokens::new(h.store.clone(), h.clock.clone(), state);
    assert_eq!(off.verify(&t.token).await, Err(AuthnError::Unavailable));
    let (description, created_by) = (String::new(), fort_core::ActorRef::system());
    let req = IssueRequest {
        principal: &h.ci,
        ttl: None,
        description,
        created_by,
    };
    let refused = off.issue(req, &issued_rec).await.unwrap_err();
    assert_eq!(refused, IssueError::Unavailable);
    for (bytes, mode, why) in [(31, 0o600, "wrong size"), (32, 0o640, "group-readable")] {
        std::fs::write(&missing, vec![1u8; bytes]).unwrap();
        std::fs::set_permissions(&missing, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(
            matches!(load(&missing).await, PepperState::Disabled),
            "{why}"
        );
    }
    // A fresh install (no tokens) creates the pepper, 0600 and 32 bytes.
    let empty = fort_testkit::FakeStore::new();
    let fresh = dir.join("fresh.pepper");
    let made = Pepper::load_or_create(&fresh, &empty, &org).await.unwrap();
    assert!(matches!(made, PepperState::Ready(_)));
    let m = std::fs::metadata(&fresh).unwrap();
    assert_eq!((m.permissions().mode() & 0o777, m.len()), (0o600, 32));
    assert!(
        !format!("{made:?}").contains("key: ["),
        "Debug hides the key"
    );
}

#[tokio::test]
async fn spa_664_a_service_account_token_moves_no_sign_in() {
    // contract: APR-001
    // Slack's sign-in bound is `last_seen_at`; only a verified IdP token moves it (SPA-664).
    use fort_store::repos::IdentityRepo as _;
    let h = h().await;
    let t = h.issue(&h.ci).await;
    assert!(h.tokens.verify(&t.token).await.is_ok());
    let row = h.store.get_principal(&h.ci.id).await.unwrap().unwrap();
    assert_eq!(row.last_seen_at, None);
}
