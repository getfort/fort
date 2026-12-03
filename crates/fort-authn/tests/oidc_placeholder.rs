//! A placeholder user's first OIDC sign-in (design/05 §3.1 step 7, SPA-288): the display the
//! IdP gives, sanitised like a just-in-time user's, and a store failure fails closed.
#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use fort_authn::AuthnError;
use fort_core::actor::ActorRef;
use fort_core::identity::{IssuerUrl, PrincipalId};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::ledger_payload::{
    EntryBody, IdentityChanged, PrincipalCreated, PrincipalKindName, PrincipalVia,
};
use fort_core::time::TimestampMs;
use fort_store::error::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::{NewUser, OrgId, Principal};
use serde_json::json;
use support::{START_MS, h};

/// Creates the placeholder `sub` with display "Pending (admin)".
async fn placeholder(h: &support::H, sub: &str) -> PrincipalId {
    let iss = IssuerUrl::new(h.idp.issuer()).unwrap();
    let id = PrincipalId::from_ulid(ulid::Ulid::generate());
    let at = TimestampMs::from_millis(START_MS);
    let created = IdentityChanged::PrincipalCreated(PrincipalCreated {
        by: ActorRef::system(),
        principal_id: id,
        kind: PrincipalKindName::Human,
        oidc_issuer: Some(iss.clone()),
        oidc_subject: Some(sub.into()),
        name: None,
        display: "Pending (admin)".into(),
        via: PrincipalVia::Placeholder,
    });
    let stream = StreamId::new("system").unwrap();
    let rec = LedgerDraft::new(
        stream,
        at,
        Actor::System {},
        None,
        EntryBody::IdentityChanged(created),
    )
    .unwrap();
    let user = NewUser {
        id,
        org_id: OrgId::default(),
        iss,
        sub: sub.into(),
        display: "Pending (admin)".into(),
        placeholder: true,
        created_by: ActorRef::system(),
        now: at,
    };
    h.store.create_user(&user, rec).await.unwrap();
    id
}

async fn stored(h: &support::H, id: &PrincipalId) -> Principal {
    h.store.get_principal(id).await.unwrap().unwrap()
}

#[tokio::test]
async fn placeholder_claim_sanitised() {
    let h = h().await;
    let id = placeholder(&h, "erin").await;
    let raw = format!("Erin\u{202E}{}", "x".repeat(200));
    h.login(&h.claims_with("erin", json!({ "email": raw })))
        .await
        .unwrap();
    let p = stored(&h, &id).await;
    assert!(
        !p.display.contains('\u{202E}'),
        "the bidi override is dropped"
    );
    assert_eq!(p.display.chars().count(), 128, "cut to 128 characters");
    assert!(p.display.starts_with("Erinxxx"));
    assert!(!p.placeholder);
}

#[tokio::test]
async fn placeholder_claim_store_failure_fails_closed() {
    let h = h().await;
    let id = placeholder(&h, "frank").await;
    let claims = h.claims_with("frank", json!({ "email": "Frank Ocean" }));
    // The lookup (a read) succeeds; the claim, the next write, fails.
    h.store.fail_next_write(StoreError::Io);
    assert_eq!(h.login(&claims).await, Err(AuthnError::Unavailable));
    let p = stored(&h, &id).await;
    assert_eq!(
        (p.display.as_str(), p.placeholder),
        ("Pending (admin)", true),
        "unchanged"
    );
    // A retry signs in and claims it.
    h.login(&claims).await.unwrap();
    let p = stored(&h, &id).await;
    assert_eq!((p.display.as_str(), p.placeholder), ("Frank Ocean", false));
}
