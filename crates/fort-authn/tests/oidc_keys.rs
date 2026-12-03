//! design/05 §7.1 vectors for keys, principals and the ledger (AUTH-006, AUTH-012, RBAC-006).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use fort_authn::{AuthnError, OidcAuthenticator};
use fort_core::actor::ActorRef;
use fort_core::identity::{CallerPrincipal, IssuerUrl, PrincipalId};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::ledger_payload::{EntryBody, IdentityChanged as Ic, PrincipalCreated};
use fort_core::ledger_payload::{PrincipalKindName, PrincipalRef, PrincipalVia};
use fort_core::time::TimestampMs;
use fort_store::repos::{IdentityRepo, LedgerOutboxRepo};
use fort_store::types::{NewUser, OrgId, Principal};
use fort_testkit::{FakeStore, TestClock};
use support::{START_MS, h};

fn id_of(c: &fort_core::identity::Caller) -> PrincipalId {
    match c.principal {
        CallerPrincipal::Principal { id, .. } => id,
        CallerPrincipal::BreakGlass => panic!("not a principal"),
    }
}

fn rec(change: Ic) -> LedgerDraft {
    let (stream, at) = (
        StreamId::new("system").unwrap(),
        TimestampMs::from_millis(START_MS),
    );
    LedgerDraft::new(
        stream,
        at,
        Actor::System {},
        None,
        EntryBody::IdentityChanged(change),
    )
    .unwrap()
}

async fn stored(h: &support::H, sub: &str) -> Principal {
    let iss = IssuerUrl::new(h.idp.issuer()).unwrap();
    let found = h
        .store
        .find_user_by_oidc(&OrgId::default(), &iss, sub)
        .await;
    found.unwrap().unwrap()
}

#[tokio::test]
async fn auth_006_a05_unknown_kid_one_refetch_then_accept() {
    // contract: AUTH-006
    let h = h().await;
    assert_eq!(h.idp.jwks_fetches(), 1);
    h.idp.rotate().unwrap();
    assert!(h.login(&h.claims("alice")).await.is_ok());
    assert_eq!(h.idp.jwks_fetches(), 2, "exactly one refetch");
    assert!(h.login(&h.claims("alice")).await.is_ok());
    assert_eq!(h.idp.jwks_fetches(), 2, "the new key is cached");
}

#[tokio::test]
async fn auth_006_a06_unknown_kid_stale_jwks_no_second_refetch() {
    // contract: AUTH-006
    let h = h().await;
    let token = h.idp.sign_with_unpublished(&h.claims("alice")).unwrap();
    assert_eq!(h.call(&token).await, Err(AuthnError::Invalid));
    assert_eq!(h.idp.jwks_fetches(), 2);
    h.advance(Duration::from_secs(29));
    assert_eq!(h.call(&token).await, Err(AuthnError::Invalid));
    assert_eq!(h.idp.jwks_fetches(), 2, "no second refetch within 30 s");
    h.advance(Duration::from_secs(1));
    assert_eq!(h.call(&token).await, Err(AuthnError::Invalid));
    assert_eq!(h.idp.jwks_fetches(), 3);
}

#[tokio::test]
async fn auth_006_a12_offline_until_max_stale() {
    // contract: AUTH-006
    let h = h().await;
    h.idp.set_offline(true);
    h.advance(Duration::from_hours(23));
    assert_eq!(h.auth.refresh_all().await, 0);
    assert!(
        h.login(&h.claims("alice")).await.is_ok(),
        "last good keys still used"
    );
    h.advance(Duration::from_hours(1));
    assert!(
        h.login(&h.claims("alice")).await.is_ok(),
        "exactly 24 h is still within"
    );
    h.advance(Duration::from_secs(1));
    let got = h.login(&h.claims("alice")).await;
    assert_eq!(got, Err(AuthnError::Unavailable));
    assert_eq!(got.unwrap_err().reason().1, "authn_unavailable");
    h.idp.set_offline(false);
    assert_eq!(h.auth.refresh_all().await, 1);
    assert!(
        h.login(&h.claims("alice")).await.is_ok(),
        "a successful fetch restores it"
    );
}

#[tokio::test]
async fn auth_006_removed_key_stops_after_refresh_and_none_before_first_fetch() {
    // contract: AUTH-006
    let h = h().await;
    let old = h.idp.mint(&h.claims("alice")).unwrap();
    assert!(h.call(&old).await.is_ok());
    h.idp.rotate().unwrap();
    assert!(h.call(&old).await.is_ok(), "until the next refresh");
    assert_eq!(h.auth.refresh_all().await, 1);
    assert_eq!(h.call(&old).await, Err(AuthnError::Invalid));

    let cold = OidcAuthenticator::new(
        support::settings(&h.idp.issuer(), |_| {}),
        Arc::new(FakeStore::new()),
        Arc::new(TestClock::new(TimestampMs::from_millis(START_MS))),
        OrgId::default(),
    )
    .unwrap();
    let token = h.idp.mint(&h.claims("alice")).unwrap();
    let got = support::bearer(&cold, &token).await;
    assert_eq!(got, Err(AuthnError::Unavailable), "keys never fetched");
}

#[tokio::test]
async fn auth_012_a13_disabled_principal_refused() {
    // contract: AUTH-012
    let h = h().await;
    let id = id_of(&h.login(&h.claims("alice")).await.unwrap());
    let off = rec(Ic::PrincipalDisabled(PrincipalRef {
        by: ActorRef::system(),
        principal_id: id,
    }));
    let at = TimestampMs::from_millis(START_MS);
    h.store.set_disabled(&id, true, at, off).await.unwrap();
    let got = h.login(&h.claims("alice")).await;
    assert_eq!(got, Err(AuthnError::Disabled));
    assert_eq!(got.unwrap_err().reason().1, "token_invalid", "no oracle");
}

#[tokio::test]
async fn rbac_006_a15_jit_once_ledgered_once() {
    // contract: RBAC-006
    let h = h().await;
    let before = h.outbox_len().await;
    let first = id_of(&h.login(&h.claims("alice")).await.unwrap());
    assert_eq!(id_of(&h.login(&h.claims("alice")).await.unwrap()), first);
    let items = h.store.pending(1000).await.unwrap();
    assert_eq!(items.len(), before + 1);
    let EntryBody::IdentityChanged(Ic::PrincipalCreated(p)) = items[before].draft.body() else {
        panic!("expected principal_created");
    };
    assert_eq!((p.principal_id, p.via), (first, PrincipalVia::Jit));
    assert_eq!(p.display, "alice@example.com");
    assert_eq!(stored(&h, "alice").await.groups.len(), 1, "groups recorded");
}

#[tokio::test]
async fn auth_001_placeholder_claimed_at_first_login_and_store_outage_fails_closed() {
    // contract: AUTH-001
    let h = h().await;
    let iss = IssuerUrl::new(h.idp.issuer()).unwrap();
    let (id, display) = (
        PrincipalId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        "Carol (admin)",
    );
    let created = rec(Ic::PrincipalCreated(PrincipalCreated {
        by: ActorRef::system(),
        principal_id: id,
        kind: PrincipalKindName::Human,
        oidc_issuer: Some(iss.clone()),
        oidc_subject: Some("carol".into()),
        name: None,
        display: display.into(),
        via: PrincipalVia::Placeholder,
    }));
    let user = NewUser {
        id,
        org_id: OrgId::default(),
        iss,
        sub: "carol".into(),
        display: display.into(),
        placeholder: true,
        created_by: ActorRef::system(),
        now: TimestampMs::from_millis(START_MS),
    };
    h.store.create_user(&user, created).await.unwrap();
    let before = h.outbox_len().await;
    let first = h.claims_with("carol", serde_json::json!({"email": "Carol Smith"}));
    assert_eq!(
        id_of(&h.login(&first).await.unwrap()),
        id,
        "placeholder used"
    );
    assert_eq!(h.outbox_len().await, before, "no second principal_created");
    // SPA-288: the first sign-in takes the IdP's display, once (design/05 §3.1 step 7).
    let p = stored(&h, "carol").await;
    assert_eq!((p.display.as_str(), p.placeholder), ("Carol Smith", false));
    let later = h.claims_with("carol", serde_json::json!({"email": "Mallory"}));
    h.login(&later).await.unwrap();
    assert_eq!(
        stored(&h, "carol").await.display,
        "Carol Smith",
        "only the first login"
    );

    h.store.fail_next(fort_store::error::StoreError::Io);
    assert_eq!(
        h.login(&h.claims("dave")).await,
        Err(AuthnError::Unavailable)
    );
    let local = h.call("arc_pat_abcdefghij_secret").await;
    assert_eq!(local, Err(AuthnError::Invalid), "local tokens are M07b's");
}

#[tokio::test]
async fn auth_006_discovery_and_jwks_are_checked() {
    // contract: AUTH-006
    let h = h().await;
    let token = h.idp.mint(&h.claims("alice")).unwrap();
    let iss = h.idp.issuer();
    for doc in [
        serde_json::json!({ "issuer": format!("{iss}/"), "jwks_uri": format!("{iss}/jwks") }),
        serde_json::json!({ "issuer": iss, "jwks_uri": "http://idp.example/jwks" }),
        serde_json::json!({ "issuer": iss, "jwks_uri": format!("{iss}/moved") }),
    ] {
        h.idp.set_discovery(Some(doc));
        assert_eq!(h.auth.refresh_all().await, 0);
    }
    h.idp.set_discovery(None);
    h.idp.set_jwks_padding(64 * 1024);
    assert_eq!(h.auth.refresh_all().await, 0, "over 64 KiB");
    h.advance(Duration::from_hours(25));
    assert_eq!(h.call(&token).await, Err(AuthnError::Unavailable));
    h.idp.set_jwks_padding(0);
    assert_eq!(h.auth.refresh_all().await, 1);
    assert!(h.login(&h.claims("alice")).await.is_ok());
}

#[tokio::test]
async fn auth_006_concurrent_unknown_kids_one_refetch() {
    // contract: AUTH-006
    let h = h().await;
    let t = h.idp.sign_with_unpublished(&h.claims("alice")).unwrap();
    let all = tokio::join!(h.call(&t), h.call(&t), h.call(&t));
    assert_eq!(
        all,
        (
            Err(AuthnError::Invalid),
            Err(AuthnError::Invalid),
            Err(AuthnError::Invalid)
        )
    );
    assert_eq!(h.idp.jwks_fetches(), 2, "one refetch for all three");
}

#[tokio::test]
async fn auth_006_stale_limit_holds_without_a_failed_refresh() {
    // contract: AUTH-006
    let h = support::h_with(|s| s.jwks_max_stale = Duration::from_mins(1)).await;
    assert!(h.login(&h.claims("alice")).await.is_ok());
    h.advance(Duration::from_secs(61));
    assert_eq!(
        h.login(&h.claims("alice")).await,
        Err(AuthnError::Unavailable)
    );
}
