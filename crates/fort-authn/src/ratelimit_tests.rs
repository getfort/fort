//! T-10: argon2 is bounded and a peer with too many failures is locked out.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::*;
use crate::tokens::tests::{bearer, h, wrong_secret};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_007_t10_argon2_bounded_and_peer_locked() {
    // contract: AUTH-007
    let h = h().await;
    let issued = h.issue(&h.ci).await;
    let header = Arc::new(format!("Bearer {}", wrong_secret(&issued.token)));
    let router = Arc::new(h.router(30));
    let mut burst = tokio::task::JoinSet::new();
    for _ in 0..50 {
        let (router, header) = (router.clone(), header.clone());
        burst.spawn(async move { router.authenticate(&bearer(&header, 1)).await });
    }
    let mut failures = 0;
    while let Some(r) = burst.join_next().await {
        match r.unwrap() {
            Err(AuthnError::Invalid) => failures += 1,
            Err(AuthnError::Busy | AuthnError::RateLimited) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    let max = h.tokens.hooks.max_in_flight.load(Ordering::SeqCst);
    assert!(
        (1..=4).contains(&max),
        "at most 4 argon2 at once, saw {max}"
    );
    // Waiting for a permit is not a failure; keep failing until the 30th.
    while failures < 30 {
        match router.authenticate(&bearer(&header, 1)).await {
            Err(AuthnError::Invalid) => failures += 1,
            Err(AuthnError::Busy) => {}
            other => panic!("unexpected before the 30th failure: {other:?}"),
        }
    }
    let (runs, b1, b2) = (
        h.tokens.argon2_runs(),
        bearer(&header, 1),
        bearer(&header, 2),
    );
    for _ in 0..3 {
        assert_eq!(router.authenticate(&b1).await, Err(AuthnError::RateLimited));
    }
    assert_eq!(
        h.tokens.argon2_runs(),
        runs,
        "a locked peer never reaches argon2"
    );
    assert_eq!(
        router.authenticate(&b2).await,
        Err(AuthnError::Invalid),
        "another peer is unaffected"
    );
    h.clock.advance(Duration::from_secs(61));
    let good = format!("Bearer {}", issued.token.as_str());
    let unlocked = router.authenticate(&bearer(&good, 1)).await;
    assert!(unlocked.is_ok(), "unlocked after 60 s");
}

/// An OIDC authenticator whose verified token never meets `required_groups`.
struct NoGroups;

#[async_trait::async_trait]
impl Authenticator for NoGroups {
    async fn authenticate(&self, _: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        Err(AuthnError::GroupRequired)
    }
}

#[tokio::test]
async fn auth_007_group_and_missing_failures_count() {
    // contract: AUTH-007 (design/05 §2.8 step 6: every failed authentication counts)
    let limiter = FailureLimiter::new(3, h().await.clock.clone());
    let router = Authenticators::new(Some(Arc::new(NoGroups)), None, None, limiter);
    for (peer, header, err) in [
        (1, "Bearer e30.e30.c2ln", AuthnError::GroupRequired),
        (2, "", AuthnError::Missing),
    ] {
        for want in [err, err, err, AuthnError::RateLimited] {
            assert_eq!(router.authenticate(&bearer(header, peer)).await, Err(want));
        }
    }
}

fn ip(n: u32) -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + n))
}

#[test]
fn auth_007_t10_lockout_survives_table_full() {
    // contract: AUTH-007
    // T-10 (SPA-344): a full table drops an unlocked peer, never a locked one while one remains.
    let clock = Arc::new(fort_testkit::TestClock::new(
        fort_core::time::TimestampMs::from_millis(0),
    ));
    let limiter = FailureLimiter::new(5, clock.clone());
    let target = ip(0);
    for _ in 0..5 {
        limiter.failed(target);
    }
    assert!(limiter.locked(target));
    clock.advance(Duration::from_millis(1));
    let cap = u32::try_from(MAX_PEERS).unwrap();
    for n in 1..cap {
        limiter.failed(ip(n));
        clock.advance(Duration::from_millis(1));
    }
    assert_eq!(limiter.peers().len(), MAX_PEERS);
    // The target's window started first, but it is locked: an unlocked peer goes instead.
    limiter.failed(ip(cap));
    assert!(limiter.locked(target), "the lockout survives a full table");
    assert!(
        !limiter.peers().contains_key(&ip(1)),
        "the oldest unlocked peer went"
    );
    // Every peer locked: the one whose lock ends first goes.
    let all = Arc::new(fort_testkit::TestClock::new(
        fort_core::time::TimestampMs::from_millis(0),
    ));
    let limiter = FailureLimiter::new(1, all.clone());
    for n in 0..cap {
        limiter.failed(ip(n));
        all.advance(Duration::from_millis(1));
    }
    limiter.failed(ip(cap));
    let peers = limiter.peers();
    assert!(!peers.contains_key(&ip(0)), "the earliest-ending lock went");
    assert!(peers.contains_key(&ip(1)) && peers.contains_key(&ip(cap)));
}
