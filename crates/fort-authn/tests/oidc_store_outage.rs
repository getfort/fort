//! design/05 §4 "state.db unavailable": a token the store resolved within 300 s keeps working
//! while the store is down; every other case still refuses (SPA-290).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::time::Duration;

use fort_authn::AuthnError;
use fort_core::actor::ActorRef;
use fort_core::identity::{Caller, CallerPrincipal, PrincipalId};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::ledger_payload::{EntryBody, IdentityChanged, PrincipalRef};
use fort_core::time::TimestampMs;
use fort_store::error::StoreError;
use fort_store::repos::IdentityRepo;
use serde_json::json;
use support::{START_MS, h as plain};

/// A harness whose daemon wires `forget_principal` into `DisablePrincipal`, so it turns the
/// outage cache on, as fortd does (SPA-322).
async fn h() -> support::H {
    plain().await.with_outage_cache()
}

fn id_of(c: &Caller) -> PrincipalId {
    match c.principal {
        CallerPrincipal::Principal { id, .. } => id,
        CallerPrincipal::BreakGlass => panic!("not a principal"),
    }
}

async fn disable(h: &support::H, id: PrincipalId) {
    let draft = LedgerDraft::new(
        StreamId::new("system").unwrap(),
        TimestampMs::from_millis(START_MS),
        Actor::System {},
        None,
        EntryBody::IdentityChanged(IdentityChanged::PrincipalDisabled(PrincipalRef {
            by: ActorRef::system(),
            principal_id: id,
        })),
    )
    .unwrap();
    let at = TimestampMs::from_millis(START_MS);
    h.store.set_disabled(&id, true, at, draft).await.unwrap();
}

#[tokio::test]
async fn oidc_outage_recent_caller_works_for_300_s() {
    let h = h().await;
    let token = h.idp.mint(&h.claims("alice")).unwrap();
    let id = id_of(&h.call(&token).await.unwrap());
    for e in [StoreError::Busy, StoreError::Io, StoreError::Full] {
        h.store.fail_next(e);
        assert_eq!(id_of(&h.call(&token).await.unwrap()), id);
    }
    h.advance(Duration::from_secs(299));
    h.store.fail_next(StoreError::Busy);
    assert!(h.call(&token).await.is_ok(), "299 s after the store lookup");
    h.advance(Duration::from_secs(1));
    h.store.fail_next(StoreError::Busy);
    assert_eq!(h.call(&token).await, Err(AuthnError::Unavailable), "300 s");
    // Once the store answers again, the token works and is remembered afresh.
    assert!(h.call(&token).await.is_ok());
    h.store.fail_next(StoreError::Busy);
    assert!(h.call(&token).await.is_ok());
}

#[tokio::test]
async fn oidc_outage_unknown_token_and_first_login_refused() {
    let h = h().await;
    h.call(&h.idp.mint(&h.claims("alice")).unwrap())
        .await
        .unwrap();
    // Another token of the same person was never resolved by the store: refused.
    h.advance(Duration::from_secs(1));
    h.store.fail_next(StoreError::Busy);
    let other = h.idp.mint(&h.claims("alice")).unwrap();
    assert_eq!(h.call(&other).await, Err(AuthnError::Unavailable));
    // So is a first login.
    h.store.fail_next(StoreError::Busy);
    assert_eq!(
        h.login(&h.claims("bob")).await,
        Err(AuthnError::Unavailable)
    );
}

#[tokio::test]
async fn oidc_outage_other_store_errors_refused() {
    let h = h().await;
    let token = h.idp.mint(&h.claims("alice")).unwrap();
    h.call(&token).await.unwrap();
    for e in [
        StoreError::Corrupt,
        StoreError::SchemaTooNew {
            found: 9,
            supported: 1,
        },
        StoreError::NotImplemented,
        StoreError::Conflict,
        StoreError::NotFound,
        StoreError::Constraint("x"),
    ] {
        h.store.fail_next(e);
        assert_eq!(h.call(&token).await, Err(AuthnError::Unavailable));
    }
}

#[tokio::test]
async fn oidc_outage_token_checks_still_apply() {
    let h = h().await;
    // A token that expires in 100 s: the cache never outlives it, even within the 60 s skew.
    let short = h.claims_with("alice", json!({ "exp": h.now_s() + 100 }));
    let token = h.idp.mint(&short).unwrap();
    h.call(&token).await.unwrap();
    h.advance(Duration::from_secs(110));
    assert!(
        h.call(&token).await.is_ok(),
        "within skew while the store is up"
    );
    h.store.fail_next(StoreError::Busy);
    assert_eq!(h.call(&token).await, Err(AuthnError::Unavailable));
    // A forged token for a cached person is refused before the cache is consulted.
    let fresh = h.idp.mint(&h.claims("alice")).unwrap();
    h.call(&fresh).await.unwrap();
    let forged = h.idp.sign_with_unpublished(&h.claims("alice")).unwrap();
    h.store.fail_next(StoreError::Busy);
    assert_eq!(h.call(&forged).await, Err(AuthnError::Invalid));
}

#[tokio::test]
async fn auth_012_outage_never_serves_a_disabled_principal() {
    // contract: AUTH-012
    let h = h().await;
    let a = h.idp.mint(&h.claims("alice")).unwrap();
    let id = id_of(&h.call(&a).await.unwrap());
    h.advance(Duration::from_secs(1));
    let b = h.idp.mint(&h.claims("alice")).unwrap();
    assert_ne!(a, b);
    h.call(&b).await.unwrap();
    disable(&h, id).await;
    assert_eq!(h.call(&a).await, Err(AuthnError::Disabled));
    // Seen disabled through one token: every cached token of that person is dropped.
    for t in [&a, &b] {
        h.store.fail_next(StoreError::Busy);
        assert_eq!(h.call(t).await, Err(AuthnError::Unavailable));
    }
}

#[tokio::test]
async fn auth_012_forget_principal_drops_cache_before_outage() {
    // contract: AUTH-012 (the daemon's DisablePrincipal calls forget_principal)
    let h = h().await;
    let token = h.idp.mint(&h.claims("alice")).unwrap();
    let id = id_of(&h.call(&token).await.unwrap());
    h.auth.forget_principal(id);
    h.store.fail_next(StoreError::Io);
    assert_eq!(h.call(&token).await, Err(AuthnError::Unavailable));
    // Another person's cached token is unaffected.
    let bob = h.idp.mint(&h.claims("bob")).unwrap();
    h.call(&bob).await.unwrap();
    h.auth.forget_principal(id);
    h.store.fail_next(StoreError::Io);
    assert!(h.call(&bob).await.is_ok());
}

#[tokio::test]
async fn auth_012_outage_cache_off_by_default() {
    // contract: AUTH-012 (the library default has no fallback, so an embedder that does not
    // wire forget_principal into DisablePrincipal cannot serve a disabled principal; fortd
    // does wire it and turns the cache on, SPA-322)
    let h = plain().await;
    let token = h.idp.mint(&h.claims("alice")).unwrap();
    let id = id_of(&h.call(&token).await.unwrap());
    disable(&h, id).await;
    for e in [StoreError::Busy, StoreError::Io, StoreError::Full] {
        h.store.fail_next(e);
        assert_eq!(h.call(&token).await, Err(AuthnError::Unavailable));
    }
}

#[tokio::test]
async fn auth_012_disable_then_outage_with_forget() {
    // contract: AUTH-012 (the wired sequence: disable, forget, outage, with no request between)
    let h = h().await;
    let token = h.idp.mint(&h.claims("alice")).unwrap();
    let id = id_of(&h.call(&token).await.unwrap());
    disable(&h, id).await;
    h.auth.forget_principal(id);
    h.store.fail_next(StoreError::Busy);
    assert_eq!(h.call(&token).await, Err(AuthnError::Unavailable));
}
