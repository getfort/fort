//! The JWKS cross-check without a server: the comparison rule, the JWKS parser, construction and
//! the signals (design/02 §2.4; SPA-339). The end-to-end outcomes are in `tests/middleware/jwks.rs`.

use std::time::Duration;

use fort_core::TimestampMs;
use fort_testkit::supervisor::{TempDir, TestPki, TokenMinter};
use serde_json::json;

use super::super::jwks_fetch::{Failure, dial_target, parse_jwks};
use super::super::keys::{Key, KeySet, Keys, Listed, load};
use super::*;

const T0: TimestampMs = TimestampMs::from_millis(1_793_404_800_000);
const OVERLAP: Duration = Duration::from_hours(1);

fn at(secs: i64) -> TimestampMs {
    TimestampMs::from_millis(T0.as_millis() + secs * 1000)
}

fn key(dir: &TempDir, kid: &str) -> Key {
    let (pem, kid_path) = TokenMinter::new(kid)
        .unwrap()
        .write_files(dir.path())
        .unwrap();
    load(&pem, &kid_path).unwrap()
}

#[allow(clippy::unnecessary_wraps, reason = "the entry type `covers` takes")]
fn listed(k: &Key) -> Listed {
    Some((k.kid.clone(), k.x))
}

/// Keys `k1` then (after a reload at `T0`) `k2`: `k2` is current and `k1` previous for an hour.
fn rotated() -> (KeySet, Key, Key) {
    let dir = TempDir::new().unwrap();
    let (k1, k2) = (key(&dir, "k1"), key(&dir, "k2"));
    let keys = Keys::new(k1.clone());
    keys.reload(k2.clone(), T0, OVERLAP);
    (KeySet::clone(&keys.get()), k1, k2)
}

// contract: ENF-014 (a JWKS agrees with the key files only when it lists exactly them)
#[test]
fn jwks_matching_set_is_match() {
    let (set, _, k2) = rotated();
    assert!(set.covers(&[listed(&k2)], at(0)));
}

#[test]
fn jwks_different_x_is_mismatch() {
    let (set, _, k2) = rotated();
    let other = Some((k2.kid.clone(), [7; 32]));
    assert!(!set.covers(&[other], at(0)));
}

#[test]
fn jwks_different_kid_is_mismatch() {
    let (set, _, k2) = rotated();
    let other = Some(("another".to_owned(), k2.x));
    assert!(!set.covers(&[other], at(0)));
}

#[test]
fn jwks_extra_unknown_key_is_mismatch() {
    let (set, _, k2) = rotated();
    let stranger = Some(("stranger".to_owned(), [9; 32]));
    assert!(!set.covers(&[listed(&k2), stranger], at(0)));
}

#[test]
fn jwks_empty_set_is_mismatch() {
    let (set, _, _) = rotated();
    assert!(!set.covers(&[], at(0)));
}

#[test]
fn jwks_previous_only_is_mismatch() {
    let (set, k1, _) = rotated();
    assert!(
        !set.covers(&[listed(&k1)], at(0)),
        "the current key is missing"
    );
}

#[test]
fn jwks_current_and_previous_within_overlap_is_match() {
    let (set, k1, k2) = rotated();
    assert!(set.covers(&[listed(&k2), listed(&k1)], at(3599)));
}

#[test]
fn jwks_current_and_previous_at_overlap_expiry_is_mismatch() {
    let (set, k1, k2) = rotated();
    assert!(!set.covers(&[listed(&k2), listed(&k1)], at(3600)));
}

#[test]
fn jwks_current_and_previous_after_overlap_expiry_is_mismatch() {
    let (set, k1, k2) = rotated();
    assert!(!set.covers(&[listed(&k2), listed(&k1)], at(3601)));
}

// contract: ENF-014 (a malformed entry equals no key, so it is never taken for the current one)
#[test]
fn jwks_current_plus_malformed_entry_is_mismatch() {
    let (set, _, k2) = rotated();
    let x = base64url(&k2.x);
    let no_kid = json!({"keys": [{"kid": k2.kid, "x": x}, {"x": x}]});
    let short_x =
        json!({"keys": [{"kid": k2.kid, "x": x}, {"kid": "k3", "x": base64url(&[1; 31])}]});
    for body in [no_kid, short_x] {
        let parsed = parse_jwks(body.to_string().as_bytes()).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parsed.iter().any(Option::is_none), "{body}");
        assert!(!set.covers(&parsed, at(0)), "{body}");
    }
    let good = json!({"keys": [{"kid": k2.kid, "x": x}]});
    let parsed = parse_jwks(good.to_string().as_bytes()).unwrap();
    assert!(set.covers(&parsed, at(0)), "the same key alone matches");
}

fn base64url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

// contract: ENF-014 (an answer that is not a JWKS compares nothing)
#[test]
fn jwks_json_without_keys_is_unavailable() {
    for body in ["{}", r#"{"keys": 1}"#, r#"{"keys": {"kid": "k"}}"#, "[]"] {
        assert_eq!(parse_jwks(body.as_bytes()), Err(Failure::Format), "{body}");
    }
}

#[test]
fn jwks_non_json_is_unavailable() {
    assert_eq!(parse_jwks(b"<html>not json</html>"), Err(Failure::Format));
}

const URL: &str = "https://127.0.0.1:17670/.well-known/jwks.json";

// contract: ENF-014 (an IPv6 gateway address is dialled, not mistaken for a host name)
#[test]
fn jwks_dial_target_strips_ipv6_brackets() {
    let target = |u: &str| dial_target(&u.parse().unwrap());
    let path = "/.well-known/jwks.json";
    assert_eq!(
        target(&format!("https://127.0.0.1:17670{path}")),
        Some(("127.0.0.1".into(), 17670))
    );
    assert_eq!(
        target(&format!("https://[::1]:17670{path}")),
        Some(("::1".into(), 17670))
    );
    assert_eq!(
        target(&format!("https://[fe80::1]{path}")),
        Some(("fe80::1".into(), 443))
    );
    assert_eq!(
        target(&format!("https://gateway.test{path}")),
        Some(("gateway.test".into(), 443))
    );
    assert_eq!(target(&format!("http://[::1]:17670{path}")), None);
}

// contract: ENF-014 (a check that cannot be built stops fortd from starting, never a silent no-op)
#[test]
fn jwks_check_missing_ca_file_fails_construction() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("no-such-ca.pem");
    let err = JwksCheck::new(URL, &missing, "gateway.test", Duration::from_secs(1)).unwrap_err();
    assert!(matches!(err, JwksError::Ca { .. }), "{err}");
}

#[test]
fn jwks_check_malformed_ca_file_fails_construction() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ca.pem");
    let not_certs = [
        "this is not PEM at all",
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        "",
    ];
    for text in not_certs {
        std::fs::write(&path, text).unwrap();
        let built = JwksCheck::new(URL, &path, "gateway.test", Duration::from_secs(1));
        assert!(matches!(built, Err(JwksError::Ca { .. })), "{text:?}");
    }
}

#[test]
fn jwks_check_non_https_url_fails_construction() {
    let dir = TempDir::new().unwrap();
    let pki = TestPki::new(dir.path()).unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &pki.ca_pem).unwrap();
    for url in [
        "http://127.0.0.1:17670/.well-known/jwks.json",
        "/.well-known/jwks.json",
        "https:///nohost",
        "not a url",
    ] {
        let built = JwksCheck::new(url, &ca, "gateway.test", Duration::from_secs(1));
        assert!(matches!(built, Err(JwksError::Url)), "{url}");
    }
    assert!(JwksCheck::new(URL, &ca, "gateway.test", Duration::from_secs(1)).is_ok());
}

// contract: ENF-014 (the deadline is the configured one)
#[test]
fn jwks_check_timeout_ms_reaches_the_check() {
    let dir = TempDir::new().unwrap();
    let pki = TestPki::new(dir.path()).unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &pki.ca_pem).unwrap();
    let jwt: GateJwt = serde_json::from_value(json!({"jwks_check_timeout_ms": 3000})).unwrap();
    let check = JwksCheck::from_config(&jwt, URL, &ca, "gateway.test").unwrap();
    assert_eq!(check.timeout(), Duration::from_secs(3));
    let default = JwksCheck::from_config(&GateJwt::default(), URL, &ca, "gateway.test").unwrap();
    assert_eq!(default.timeout(), Duration::from_secs(10));
}

// contract: ENF-014 (a mismatch is signalled; an unavailable check is not a mismatch)
#[test]
fn jwks_signals_mismatch_sets_degraded_and_counts() {
    let s = JwksSignals::default();
    assert!(!s.degraded());
    s.record(JwksOutcome::Mismatch, T0);
    assert!(s.degraded());
    assert_eq!((s.mismatch_total(), s.check_failed_total()), (1, 0));
    s.record(JwksOutcome::Mismatch, T0);
    assert_eq!((s.mismatch_total(), s.check_failed_total()), (2, 0));
}

#[test]
fn jwks_signals_unavailable_keeps_existing_degraded() {
    let s = JwksSignals::default();
    s.record(JwksOutcome::Mismatch, T0);
    s.record(JwksOutcome::Unavailable, T0);
    assert!(s.degraded(), "an unavailable check leaves degraded at 1");
    assert_eq!((s.mismatch_total(), s.check_failed_total()), (1, 1));
}

#[test]
fn jwks_signals_unavailable_does_not_set_degraded() {
    let s = JwksSignals::default();
    s.record(JwksOutcome::Unavailable, T0);
    assert!(!s.degraded());
    assert_eq!((s.mismatch_total(), s.check_failed_total()), (0, 1));
}

#[test]
fn jwks_signals_match_clears_degraded() {
    let s = JwksSignals::default();
    s.record(JwksOutcome::Mismatch, T0);
    s.record(JwksOutcome::Match, T0);
    assert!(!s.degraded());
    assert_eq!((s.mismatch_total(), s.check_failed_total()), (1, 0));
}

// contract: ENF-014 (0 means never compared: a `degraded` of 0 is not "verified")
#[test]
fn jwks_last_compared_is_zero_before_any_check() {
    let s = JwksSignals::default();
    assert_eq!((s.last_compared_secs(), s.degraded()), (0, false));
}

#[test]
fn jwks_last_compared_is_set_by_match_and_mismatch_not_by_unavailable() {
    let s = JwksSignals::default();
    s.record(JwksOutcome::Unavailable, at(10));
    assert_eq!(
        s.last_compared_secs(),
        0,
        "an unreachable gateway compared nothing"
    );
    s.record(JwksOutcome::Match, at(20));
    assert_eq!(s.last_compared_secs(), T0.as_millis() / 1000 + 20);
    s.record(JwksOutcome::Unavailable, at(30));
    assert_eq!(
        s.last_compared_secs(),
        T0.as_millis() / 1000 + 20,
        "and does not move it"
    );
    s.record(JwksOutcome::Mismatch, at(40));
    assert_eq!(s.last_compared_secs(), T0.as_millis() / 1000 + 40);
}

// contract: ENF-014 (the JWKS address is derived in one place)
#[test]
fn jwks_for_gateway_derives_the_well_known_url() {
    let dir = TempDir::new().unwrap();
    let pki = TestPki::new(dir.path()).unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &pki.ca_pem).unwrap();
    let url = |endpoint: &str| {
        JwksCheck::for_gateway(&GateJwt::default(), endpoint, &ca, "gateway.test")
            .unwrap()
            .url()
    };
    assert_eq!(url("https://h:1"), "https://h:1/.well-known/jwks.json");
    assert_eq!(url("https://h:1/"), "https://h:1/.well-known/jwks.json");
    assert_eq!(
        url("https://[::1]:7"),
        "https://[::1]:7/.well-known/jwks.json"
    );
    let check = JwksCheck::for_gateway(&GateJwt::default(), "https://[::1]:7", &ca, "gateway.test")
        .unwrap();
    assert_eq!(check.dial_target(), ("::1".to_owned(), 7));
}
