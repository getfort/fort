//! Uniform failures, attempt budgets and the bounded hash pool (AUTH-018).

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use fort_core::local_auth::LocalAuthError;
use fort_store::types::OrgId;

use super::super::budget::{Budgets, MAX_KEYS, Source};
use super::*;

#[tokio::test]
async fn auth_018_uniform_failures() {
    // contract: AUTH-018
    let h = harness();
    let (_, active) = h.active(1).await;
    let (_, waiting) = h.person(2).await;
    let (exchanged_id, exchanged) = h.person(3).await;
    let LoginOutcome::Setup(_) = h
        .auth
        .login(exchanged.as_str(), &pw(TEMP), ip(9))
        .await
        .unwrap()
    else {
        panic!("setup only");
    };
    let (disabled_id, disabled) = h.active(4).await;
    h.disable(disabled_id, true).await;
    let (_, expired) = h.person(5).await;
    let cases: Vec<(String, &str)> = vec![
        ("nobody-here".into(), GOOD),
        ("NOT a username!".into(), GOOD),
        (active.as_str().into(), NEXT),
        (waiting.as_str().into(), "wrong-temporary-password"),
        (exchanged.as_str().into(), TEMP),
        (disabled.as_str().into(), GOOD),
    ];
    for (n, (user, pass)) in cases.iter().enumerate() {
        let runs = h.workers.runs();
        let out = h.auth.login(user, &pw(pass), ip(20 + n as u8)).await;
        assert_eq!(out.unwrap_err(), LocalAuthError::Invalid, "{user}");
        assert_eq!(h.workers.runs(), runs + 1, "{user}: exactly one argon2 run");
    }
    h.clock.advance(Duration::from_hours(24));
    let out = h.auth.login(expired.as_str(), &pw(TEMP), ip(40)).await;
    assert_eq!(
        out.unwrap_err(),
        LocalAuthError::Invalid,
        "expired temporary"
    );
    let _ = exchanged_id;
}

#[tokio::test]
async fn auth_018_bounded_hash_workers() {
    // contract: AUTH-018
    // A short wait stands in for the 2 s default, so the test needs no paused clock.
    let workers = HashWorkers::new(4, Duration::from_millis(50));
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(workers.permit().await.unwrap());
    }
    let fifth = workers.permit().await.unwrap_err();
    assert_eq!(
        fifth,
        crate::tokens::WorkerError::Busy,
        "refused after the wait"
    );
    drop(held);
    assert!(workers.permit().await.is_ok());

    // Budgets refuse before any hash.
    let h = harness();
    let (_, name) = h.active(1).await;
    h.clock.advance(Duration::from_mins(2));
    let runs = h.workers.runs();
    for _ in 0..5 {
        let _ = h.auth.login(name.as_str(), &pw(NEXT), ip(50)).await;
    }
    let refused = h.auth.login(name.as_str(), &pw(GOOD), ip(51)).await;
    assert_eq!(refused.unwrap_err(), LocalAuthError::RateLimited);
    assert_eq!(
        h.workers.runs(),
        runs + 5,
        "the refused attempt ran no hash"
    );

    // Bounded maps; a flood cannot evict a closed budget; v4-mapped and /64 keys.
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(T0)));
    let b = Budgets::new(clock, 30, 5, Duration::from_mins(1));
    for _ in 0..6 {
        let _ = b.charge(ip(1), "alice");
    }
    assert!(!b.charge(ip(2), "alice"), "alice is cooling");
    for n in 0..(MAX_KEYS as u32 * 2) {
        let src = IpAddr::V6(Ipv6Addr::new(
            0x2001,
            0xdb8,
            (n >> 16) as u16,
            n as u16,
            0,
            0,
            0,
            1,
        ));
        let _ = b.charge(src, &format!("junk-{n}"));
    }
    let (sources, accounts) = b.held();
    assert!(sources <= MAX_KEYS && accounts <= MAX_KEYS);
    assert!(
        !b.charge(ip(3), "alice"),
        "the flood did not evict alice's cooldown"
    );
    let mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
    assert_eq!(Source::of(mapped), Source::of("10.0.0.1".parse().unwrap()));
    assert_ne!(
        Source::of(mapped),
        Source::of("::ffff:10.0.0.2".parse().unwrap())
    );
    let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
    let c: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
    assert_eq!(Source::of(a), Source::of(c), "one /64");
}

#[tokio::test]
async fn auth_018_setup_attempts_budgeted() {
    // contract: AUTH-018
    let h = harness();
    let (_, name) = h.person(1).await;
    let LoginOutcome::Setup(t) = h.auth.login(name.as_str(), &pw(TEMP), ip(1)).await.unwrap()
    else {
        panic!("setup only");
    };
    // The login used one of five; four more `Reused` attempts, each one hash and charged.
    for n in 0..4 {
        let runs = h.workers.runs();
        let out = h
            .auth
            .setup(&t.handle, &pw(TEMP), &pw(TEMP), ip(10 + n))
            .await;
        assert_eq!(out.unwrap_err(), SetupError::Rejected(PasswordRule::Reused));
        assert_eq!(h.workers.runs(), runs + 1);
    }
    let runs = h.workers.runs();
    let out = h.auth.setup(&t.handle, &pw(TEMP), &pw(TEMP), ip(99)).await;
    assert_eq!(
        out.unwrap_err(),
        SetupError::RateLimited,
        "rotating sources still hits the account"
    );
    assert_eq!(h.workers.runs(), runs, "no hash once refused");

    // A candidate failing a rule that needs no hash runs none.
    let h = harness();
    let (_, name) = h.person(2).await;
    let LoginOutcome::Setup(t) = h.auth.login(name.as_str(), &pw(TEMP), ip(1)).await.unwrap()
    else {
        panic!("setup only");
    };
    let runs = h.workers.runs();
    let out = h
        .auth
        .setup(&t.handle, &pw("short"), &pw("short"), ip(2))
        .await;
    assert_eq!(out.unwrap_err(), SetupError::Rejected(PasswordRule::Length));
    assert_eq!(h.workers.runs(), runs);
    let _ = OrgId::default();
}

/// A full registry refuses a new session as busy and never ends a live one: the console alone
/// chooses victims (concurrent sign-ins can't evict anyone).
#[tokio::test]
async fn auth_018_full_registry_refuses_never_evicts() {
    // contract: AUTH-018
    let h = harness();
    let (_, name) = h.active(1).await;
    let mut live = Vec::new();
    for n in 0..5 {
        h.clock.advance(Duration::from_mins(2));
        live.push(h.session(&name, 10 + n).await);
    }
    h.clock.advance(Duration::from_mins(2));
    let refused = h.auth.login(name.as_str(), &pw(GOOD), ip(30)).await;
    assert_eq!(
        refused.unwrap_err(),
        LocalAuthError::Busy,
        "full: refused, not evicted"
    );
    for s in &live {
        assert!(!s.ended.is_cancelled());
        assert!(
            LocalSessionVerifier::verify(&*h.auth, &s.handle)
                .await
                .is_ok()
        );
    }
    // Once the console releases one, a new sign-in fits.
    h.auth.release(&live[0].handle);
    h.clock.advance(Duration::from_mins(2));
    assert!(h.auth.login(name.as_str(), &pw(GOOD), ip(31)).await.is_ok());
}
