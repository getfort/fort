#![allow(clippy::unwrap_used, reason = "tests")]

use std::sync::Arc;
use std::time::Duration;

use fort_core::time::TimestampMs;
use fort_testkit::TestClock;
use tonic::codegen::http::{HeaderMap, HeaderValue};

use super::*;

fn pending(clock: &TestClock) -> Pending {
    Pending {
        nonce: Zeroizing::new("n".into()),
        verifier: Zeroizing::new("v".into()),
        return_path: "/".into(),
        created: clock.monotonic(),
    }
}

#[test]
fn return_paths_stay_on_this_origin() {
    // contract: CON-007
    let ok = ["/", "/approvals", "/agents/x?tab=ledger"];
    for p in ok {
        assert_eq!(return_path(Some(&p.to_owned())), p);
    }
    let bad = [
        "//evil.example",
        "/\\evil.example",
        "https://evil.example",
        "approvals",
        "/a\nb",
    ];
    for p in bad {
        assert_eq!(return_path(Some(&p.to_owned())), "/", "{p:?}");
    }
    assert_eq!(return_path(Some(&format!("/{}", "a".repeat(2048)))), "/");
    assert_eq!(return_path(None), "/");
}

#[test]
fn webkit_is_safari_and_ios_only() {
    let ua = |s: &str| {
        let mut h = HeaderMap::new();
        h.insert("user-agent", HeaderValue::from_str(s).unwrap());
        h
    };
    assert!(webkit(&ua(
        "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
    )));
    assert!(webkit(&ua(
        "Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/131.0 Mobile/15E148 Safari/605.1.15"
    )));
    assert!(!webkit(&ua(
        "Mozilla/5.0 (X11) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36"
    )));
    assert!(!webkit(&ua(
        "Mozilla/5.0 (X11; rv:131.0) Gecko/20100101 Firefox/131.0"
    )));
    assert!(!webkit(&HeaderMap::new()));
}

#[test]
fn pending_logins_are_single_use_bounded_and_expire() {
    // contract: CON-007
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(0)));
    let book = PendingLogins::new(10, clock.clone());
    book.put("s1", pending(&clock));
    assert!(book.take("s1").is_some());
    assert!(book.take("s1").is_none(), "single use");
    book.put("s2", pending(&clock));
    clock.advance(PENDING_TTL + Duration::from_secs(1));
    assert!(book.take("s2").is_none(), "older than 10 minutes");
    for i in 0..15 {
        book.put(&format!("k{i}"), pending(&clock));
    }
    assert_eq!(book.len(), 10, "the oldest are evicted");
    assert!(book.take("k0").is_none());
    assert!(book.take("k14").is_some());
}
