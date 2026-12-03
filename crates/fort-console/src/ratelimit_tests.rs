#![allow(clippy::unwrap_used, reason = "tests")]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use fort_core::clock::{Clock, SystemClock};
use fort_testkit::TestClock;

use super::*;

fn limiter(limit: u32) -> (LoginLimiter, Arc<TestClock>) {
    let clock = Arc::new(TestClock::new(SystemClock.now()));
    (LoginLimiter::new(limit, clock.clone()), clock)
}

fn v4(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, n))
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
}

// SPA-414
#[test]
fn the_request_over_the_limit_is_refused_with_a_retry_time() {
    let (l, clock) = limiter(60);
    for _ in 0..60 {
        assert_eq!(l.admit(v4(1)), Ok(()));
    }
    clock.advance(Duration::from_secs(20));
    let retry = l.admit(v4(1)).unwrap_err();
    assert!((1..=60).contains(&retry), "{retry}");
    assert_eq!(retry, 41, "40 s of the window are left, rounded up");
    // A refused request is not counted, and stays refused until the window ends.
    assert_eq!(l.admit(v4(1)).unwrap_err(), 41);
}

// SPA-414
#[test]
fn the_window_resets_after_a_minute() {
    let (l, clock) = limiter(5);
    for _ in 0..5 {
        l.admit(v4(1)).unwrap();
    }
    assert!(l.admit(v4(1)).is_err());
    clock.advance(Duration::from_secs(59));
    assert!(l.admit(v4(1)).is_err(), "59 s in: still the same window");
    clock.advance(Duration::from_secs(1));
    for _ in 0..5 {
        l.admit(v4(1)).unwrap();
    }
    assert!(l.admit(v4(1)).is_err());
}

// SPA-414
#[test]
fn peers_are_independent() {
    let (l, _clock) = limiter(5);
    for _ in 0..5 {
        l.admit(v4(1)).unwrap();
    }
    assert!(l.admit(v4(1)).is_err());
    assert_eq!(l.admit(v4(2)), Ok(()));
}

// SPA-414
#[test]
fn ipv6_peers_share_their_slash_64() {
    let (l, _clock) = limiter(5);
    for i in 0..5 {
        l.admit(v6(&format!("2001:db8:1:2::{i:x}"))).unwrap();
    }
    assert!(l.admit(v6("2001:db8:1:2:ffff:ffff:ffff:ffff")).is_err());
    assert!(l.admit(v6("2001:db8:1:3::1")).is_ok(), "another /64");
    assert_eq!(l.tracked(), 2);
}

// SPA-414
#[test]
fn an_ipv4_mapped_address_is_its_ipv4_form() {
    let (l, _clock) = limiter(5);
    for _ in 0..5 {
        l.admit(v4(7)).unwrap();
    }
    assert!(l.admit(v6("::ffff:10.0.0.7")).is_err());
}

// SPA-414
#[test]
fn the_peer_table_is_bounded() {
    let (l, clock) = limiter(60);
    for i in 0..=MAX_PEERS {
        let n = u32::try_from(i).unwrap();
        l.admit(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)))
            .unwrap();
        // Distinct window starts, so "the oldest" is well defined.
        clock.advance(Duration::from_millis(1));
    }
    assert_eq!(l.tracked(), MAX_PEERS);
    // The first peer was dropped to make room: it starts a fresh window.
    for _ in 0..60 {
        l.admit(IpAddr::V4(Ipv4Addr::from(0x0a00_0000))).unwrap();
    }
}

// SPA-414
#[test]
fn a_zero_limit_counts_as_one() {
    let (l, _clock) = limiter(0);
    assert_eq!(l.admit(v4(1)), Ok(()));
    assert!(l.admit(v4(1)).is_err());
}
