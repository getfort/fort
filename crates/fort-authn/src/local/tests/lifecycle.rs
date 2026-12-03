//! Temporary password → setup → permanent, and revocation (AUTH-012, AUTH-015, AUTH-016).

use std::sync::Arc;
use std::time::Duration;

use fort_core::local_auth::{LocalAuthError, LocalSessionAuthority};
use fort_store::repos::LocalAccountRepo;
use fort_store::types::{LocalAccountState, OrgId};
use fort_testkit::FakeStore;

use super::park::Parking;
use super::*;

#[tokio::test]
async fn auth_015_hash_and_temporary_lifecycle() {
    // contract: AUTH-015
    let h = harness();
    let (id, name) = h.person(1).await;
    let stored = h
        .store
        .get_local(&OrgId::default(), &id)
        .await
        .unwrap()
        .unwrap();
    let phc = stored.password_phc.unwrap();
    assert!(
        phc.0.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "today's parameters at least"
    );
    assert_eq!(stored.pepper_id, load_local_pepper(&h.pepper).unwrap().id());
    let other = crate::tokens::phc_hash(&load_local_pepper(&h.pepper).unwrap(), TEMP).unwrap();
    assert_ne!(phc, other, "a fresh salt every hash");

    // The temporary password grants setup only, and only once.
    let LoginOutcome::Setup(setup) = h.auth.login(name.as_str(), &pw(TEMP), ip(1)).await.unwrap()
    else {
        panic!("setup only");
    };
    assert_eq!(setup.expires_at, h.now().saturating_add(SETUP_TTL));
    for _ in 0..2 {
        let again = h.auth.login(name.as_str(), &pw(TEMP), ip(2)).await;
        assert_eq!(
            again.unwrap_err(),
            LocalAuthError::Invalid,
            "exchanged once"
        );
    }
    let epoch = stored.credential_epoch;

    // Setup commits the permanent password, advances the epoch, and only then a session.
    let login = h
        .auth
        .setup(&setup.handle, &pw(GOOD), &pw(GOOD), ip(1))
        .await
        .unwrap();
    assert!(login.status.credential_epoch.get() > epoch.get());
    let after = h
        .store
        .get_local(&OrgId::default(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.state, LocalAccountState::Active);
    assert_eq!(h.auth.status(&login.handle).await.unwrap().principal, id);
    let reused = h
        .auth
        .setup(&setup.handle, &pw(NEXT), &pw(NEXT), ip(1))
        .await;
    assert_eq!(
        reused.unwrap_err(),
        SetupError::Invalid,
        "the ticket is consumed"
    );
    assert!(matches!(
        h.auth.login(name.as_str(), &pw(GOOD), ip(3)).await.unwrap(),
        LoginOutcome::Session(_)
    ));

    // An unused temporary password expires (24 h); a ticket at min(10 min, that expiry).
    let (_, late) = h.person(2).await;
    h.clock.advance(Duration::from_hours(24));
    let expired = h.auth.login(late.as_str(), &pw(TEMP), ip(4)).await;
    assert_eq!(expired.unwrap_err(), LocalAuthError::Invalid);
    let (_, slow) = h.person(3).await;
    let LoginOutcome::Setup(t) = h.auth.login(slow.as_str(), &pw(TEMP), ip(5)).await.unwrap()
    else {
        panic!("setup only");
    };
    h.clock.advance(SETUP_TTL);
    let stale = h.auth.setup(&t.handle, &pw(GOOD), &pw(GOOD), ip(5)).await;
    assert_eq!(stale.unwrap_err(), SetupError::Invalid);
}

#[tokio::test]
async fn auth_016_revoke_before_return() {
    // contract: AUTH-016
    let h = harness();
    let (_, name) = h.active(1).await;
    let a = h.session(&name, 1).await;
    let b = h.session(&name, 2).await;
    h.auth
        .change_password(&a.handle, &pw(GOOD), &pw(NEXT), &pw(NEXT), ip(1))
        .await
        .unwrap();
    for s in [&a, &b] {
        assert!(s.ended.is_cancelled(), "ended before the change returned");
        assert!(
            LocalSessionVerifier::verify(&*h.auth, &s.handle)
                .await
                .is_err()
        );
    }
    // A pending setup ticket of that person is dropped too.
    let (id, fresh) = h.person(2).await;
    let LoginOutcome::Setup(t) = h
        .auth
        .login(fresh.as_str(), &pw(TEMP), ip(3))
        .await
        .unwrap()
    else {
        panic!("setup only");
    };
    h.auth.revoke_principal(&id);
    assert_eq!(h.auth.registry.held(), (0, 0), "no session or ticket left");
    let refused = h.auth.setup(&t.handle, &pw(GOOD), &pw(GOOD), ip(3)).await;
    assert_eq!(refused.unwrap_err(), SetupError::Invalid);
}

/// A verification that read epoch E before a change commits never mints E afterwards: the
/// locked last step finds its record gone.
#[tokio::test]
async fn auth_016_paused_verify_never_mints_the_old_epoch() {
    // contract: AUTH-016
    let fake = Arc::new(FakeStore::new());
    let parking = Arc::new(Parking::new(fake.clone()));
    let h = harness_over(fake, Some(parking.clone()));
    let (_, name) = h.active(1).await;
    let s = h.session(&name, 1).await;
    let changer = h.session(&name, 2).await;
    let (reached, release) = parking.park_next();
    let auth = h.auth.clone();
    let handle = fort_core::local_auth::LocalSessionHandle::from_bytes(*s.handle.as_bytes());
    let paused = tokio::spawn(async move { LocalSessionVerifier::verify(&*auth, &handle).await });
    reached.acquire().await.unwrap().forget();
    h.auth
        .change_password(&changer.handle, &pw(GOOD), &pw(NEXT), &pw(NEXT), ip(2))
        .await
        .unwrap();
    release.add_permits(1);
    assert!(paused.await.unwrap().is_err(), "never mints the old epoch");
}

#[tokio::test]
async fn auth_012_local_disabled_before_verify() {
    // contract: AUTH-012
    let h = harness();
    let (id, name) = h.active(1).await;
    let live = h.session(&name, 1).await;
    h.disable(id, true).await;
    let runs = h.workers.runs();
    let out = h.auth.login(name.as_str(), &pw(GOOD), ip(2)).await;
    assert_eq!(
        out.unwrap_err(),
        LocalAuthError::Invalid,
        "right password, disabled"
    );
    assert_eq!(
        h.workers.runs(),
        runs + 1,
        "one (dummy) hash, as for any miss"
    );
    assert!(
        LocalSessionVerifier::verify(&*h.auth, &live.handle)
            .await
            .is_err()
    );
    assert!(live.ended.is_cancelled(), "a refused session ends");
    // Disabled before setup: no exchange happens.
    let (id2, temp) = h.person(2).await;
    h.disable(id2, true).await;
    let out = h.auth.login(temp.as_str(), &pw(TEMP), ip(3)).await;
    assert_eq!(out.unwrap_err(), LocalAuthError::Invalid);
    let a = h
        .store
        .get_local(&OrgId::default(), &id2)
        .await
        .unwrap()
        .unwrap();
    assert!(a.temporary_exchanged_at.is_none(), "not exchanged");
}

/// A change whose request is dropped after the store committed still ends every older session
/// (the commit and the purge run in their own task).
#[tokio::test]
async fn auth_016_dropped_change_still_revokes() {
    // contract: AUTH-016
    let fake = Arc::new(FakeStore::new());
    let parking = Arc::new(Parking::new(fake.clone()));
    let h = harness_over(fake, Some(parking.clone()));
    let (_, name) = h.active(1).await;
    let other = h.session(&name, 1).await;
    let changer = h.session(&name, 2).await;
    let (reached, release) = parking.park_next_write();
    let auth = h.auth.clone();
    let handle = fort_core::local_auth::LocalSessionHandle::from_bytes(*changer.handle.as_bytes());
    let request = tokio::spawn(async move {
        auth.change_password(&handle, &pw(GOOD), &pw(NEXT), &pw(NEXT), ip(2))
            .await
    });
    reached.acquire().await.unwrap().forget();
    request.abort();
    release.add_permits(1);
    for _ in 0..100 {
        if other.ended.is_cancelled() {
            break;
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        other.ended.is_cancelled(),
        "the purge ran although the request was dropped"
    );
}

/// A deadline that passes while a request is hashing is checked again before the write: an
/// expired temporary password is never exchanged, an expired setup ticket never activates, and
/// an expired session never changes the password.
#[tokio::test]
async fn auth_015_deadlines_rechecked_after_hashing() {
    // contract: AUTH-015
    let fake = Arc::new(FakeStore::new());
    let parking = Arc::new(Parking::new(fake.clone()));
    let h = harness_over(fake, Some(parking.clone()));

    // Login: the temporary password expires while sign-in is under way.
    let (id, name) = h.person(1).await;
    let (reached, release) = parking.park_next();
    let auth = h.auth.clone();
    let user = name.as_str().to_owned();
    let run = tokio::spawn(async move { auth.login(&user, &pw(TEMP), ip(1)).await });
    reached.acquire().await.unwrap().forget();
    h.clock.advance(Duration::from_hours(24));
    release.add_permits(1);
    assert_eq!(run.await.unwrap().unwrap_err(), LocalAuthError::Invalid);
    let a = h
        .store
        .get_local(&OrgId::default(), &id)
        .await
        .unwrap()
        .unwrap();
    assert!(a.temporary_exchanged_at.is_none(), "never exchanged");

    // Setup: the ticket expires while setup is under way.
    let (id, name) = h.person(2).await;
    let LoginOutcome::Setup(t) = h.auth.login(name.as_str(), &pw(TEMP), ip(2)).await.unwrap()
    else {
        panic!("setup only");
    };
    let (reached, release) = parking.park_next();
    let auth = h.auth.clone();
    let ticket = SetupHandle::from_bytes(*t.handle.as_bytes());
    let run = tokio::spawn(async move { auth.setup(&ticket, &pw(GOOD), &pw(GOOD), ip(2)).await });
    reached.acquire().await.unwrap().forget();
    h.clock.advance(SETUP_TTL);
    release.add_permits(1);
    assert_eq!(run.await.unwrap().unwrap_err(), SetupError::Invalid);
    let a = h
        .store
        .get_local(&OrgId::default(), &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a.state, LocalAccountState::SetupRequired, "never activated");

    // Change: the session runs out while the change is under way.
    let (_, name) = h.active(3).await;
    h.clock.advance(Duration::from_mins(2));
    let s = h.session(&name, 3).await;
    let (reached, release) = parking.park_next();
    let auth = h.auth.clone();
    let handle = fort_core::local_auth::LocalSessionHandle::from_bytes(*s.handle.as_bytes());
    let run = tokio::spawn(async move {
        auth.change_password(&handle, &pw(GOOD), &pw(NEXT), &pw(NEXT), ip(3))
            .await
    });
    reached.acquire().await.unwrap().forget();
    h.clock.advance(Duration::from_hours(13));
    release.add_permits(1);
    assert_eq!(run.await.unwrap().unwrap_err(), SetupError::Invalid);
    h.clock.advance(Duration::from_mins(2));
    assert!(
        h.auth.login(name.as_str(), &pw(GOOD), ip(4)).await.is_ok(),
        "old password still set"
    );
}

#[tokio::test]
async fn spa_664_a_local_session_moves_no_sign_in() {
    // contract: APR-001
    // Slack's sign-in bound is `last_seen_at`; only a verified IdP token moves it (SPA-664).
    use crate::local::verified_caller::LocalSessionVerifier as _;
    use fort_store::repos::IdentityRepo as _;
    let h = harness();
    let (id, name) = h.active(664).await;
    let login = h.session(&name, 1).await;
    assert!(h.auth.verify(&login.handle).await.is_ok());
    let row = h.store.get_principal(&id).await.unwrap().unwrap();
    assert_eq!(row.last_seen_at, None);
}
