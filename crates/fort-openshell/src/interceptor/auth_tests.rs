use fort_testkit::supervisor::{Claims, TempDir, TokenMinter};
use serde_json::json;
use tonic::metadata::MetadataValue;

use super::*;
use crate::middleware::keys;

const NOW: TimestampMs = TimestampMs::from_millis(1_793_404_800_000);
const AUD: &str = "urn:openshell:extension:interceptor:fort";

fn verifier(minter: &TokenMinter, dir: &TempDir) -> Verifier {
    let (pem, kid) = minter.write_files(dir.path()).unwrap();
    Verifier {
        key: shared(keys::load(&pem, &kid).unwrap()),
        issuer: "openshell-gateway:fort".into(),
        audience: AUD.into(),
        leeway: Duration::from_secs(30),
        max_lifetime: Duration::from_hours(1),
        required: true,
        cache: Mutex::new(VecDeque::new()),
    }
}

fn meta(token: &str) -> MetadataMap {
    let mut m = MetadataMap::new();
    let v: MetadataValue<_> = format!("Bearer {token}").parse().unwrap();
    m.insert("authorization", v);
    m
}

fn token(minter: &TokenMinter, at: TimestampMs, jti: u32) -> String {
    let mut c = Claims::gateway(at);
    c.set("aud", json!(AUD)).set("jti", json!(jti));
    minter.sign(&c.header(minter), &c.body).unwrap()
}

#[test]
fn cache_holds_64_and_rechecks_expiry() {
    let dir = TempDir::new().unwrap();
    let minter = TokenMinter::new("k1").unwrap();
    let v = verifier(&minter, &dir);
    let first = token(&minter, NOW, 0);
    v.verify(&meta(&first), NOW).unwrap();
    for n in 1..=CACHE {
        v.verify(&meta(&token(&minter, NOW, u32::try_from(n).unwrap())), NOW)
            .unwrap();
    }
    assert_eq!(v.cached_len(), CACHE);
    // The first token was evicted; it is verified afresh and cached again.
    v.verify(&meta(&first), NOW).unwrap();
    assert_eq!(v.cached_len(), CACHE);
    // A cached token past `exp + leeway` is refused without re-verifying.
    let late = TimestampMs::from_millis(NOW.as_millis() + 931_000);
    assert_eq!(v.verify(&meta(&first), late), Err(AuthFailure("exp")));
}

#[test]
fn optional_jwt_admits_no_header_but_checks_one_present() {
    let dir = TempDir::new().unwrap();
    let minter = TokenMinter::new("k1").unwrap();
    let mut v = verifier(&minter, &dir);
    v.required = false;
    assert_eq!(v.verify(&MetadataMap::new(), NOW), Ok(()));
    assert_eq!(v.verify(&meta("x.y.z"), NOW), Err(AuthFailure("malformed")));
    let status = AuthFailure("kid").status("validate");
    assert_eq!(status.code(), tonic::Code::Unauthenticated);
    assert_eq!(status.message(), "fort: extension_jwt_invalid (kid)");
}

#[test]
fn reload_swaps_the_key_and_keeps_the_last_good_one() {
    // SIGHUP (gate 3 round 2 on #206): a rotated key replaces the one in force for both
    // instances; a replacement that does not load is refused and the last good key stays.
    let (old, new) = (
        TokenMinter::new("k1").unwrap(),
        TokenMinter::new("k2").unwrap(),
    );
    let (dir_old, dir_new) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let v = verifier(&old, &dir_old);
    let (pem, kid) = new.write_files(dir_new.path()).unwrap();
    assert!(v.verify(&meta(&token(&old, NOW, 1)), NOW).is_ok());
    super::reload(&v.key, &pem, &kid).unwrap();
    assert!(
        v.verify(&meta(&token(&new, NOW, 2)), NOW).is_ok(),
        "the new key verifies"
    );
    assert!(
        v.verify(&meta(&token(&old, NOW, 3)), NOW).is_err(),
        "the old key no longer does"
    );
    // A token verified (and cached) under the old key is checked again after the reload.
    let cached = token(&old, NOW, 5);
    let w = verifier(&old, &TempDir::new().unwrap());
    assert!(w.verify(&meta(&cached), NOW).is_ok());
    super::reload(&w.key, &pem, &kid).unwrap();
    assert!(
        w.verify(&meta(&cached), NOW).is_err(),
        "a cached old-key token still verified"
    );
    std::fs::write(&pem, b"not a key").unwrap();
    assert!(super::reload(&v.key, &pem, &kid).is_err());
    assert!(
        v.verify(&meta(&token(&new, NOW, 4)), NOW).is_ok(),
        "the last good key stays"
    );
}
