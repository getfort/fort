use fort_core::time::TimestampMs;
use fort_testkit::TestClock;
use serde_json::{Value, json};

use super::*;
use crate::config::test_issuer;

fn keys() -> IssuerKeys {
    keys_with(Duration::from_hours(24))
}

fn keys_with(max_stale: Duration) -> IssuerKeys {
    let mut s = test_issuer("http://127.0.0.1:9");
    s.jwks_max_stale = max_stale;
    let clock = Arc::new(TestClock::new(TimestampMs::EPOCH));
    IssuerKeys::new(IdpClient::new(&s).unwrap(), Arc::new(s), clock)
}

fn set(keys: impl IntoIterator<Item = Value>) -> JwkSet {
    serde_json::from_value(json!({ "keys": keys.into_iter().collect::<Vec<_>>() })).unwrap()
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "used as `.map(rsa)` over integers"
)]
fn rsa(kid: impl ToString) -> Value {
    json!({"kty": "RSA", "kid": kid.to_string(), "n": "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRRw", "e": "AQAB"})
}

#[test]
fn jwks_parse_keeps_signing_keys_and_caps_the_count() {
    let mut enc = rsa("enc");
    enc["use"] = json!("enc");
    let mut pinned = rsa("pinned");
    pinned["alg"] = json!("RS256");
    let oct = json!({"kty": "oct", "kid": "h", "k": "c2VjcmV0"});
    let mut encrypt_only = rsa("ops");
    encrypt_only["key_ops"] = json!(["encrypt"]);
    let mut verify = rsa("verify");
    verify["key_ops"] = json!(["verify"]);
    let parsed = parse(&set([rsa("a"), enc, oct, pinned, encrypt_only, verify])).unwrap();
    assert_eq!(
        parsed.len(),
        3,
        "use=enc, oct and key_ops without verify are dropped"
    );
    assert_eq!(parsed[2].kid.as_deref(), Some("verify"));
    assert!(parsed[0].fits(Algorithm::PS256) && !parsed[0].fits(Algorithm::ES256));
    assert!(parsed[1].fits(Algorithm::RS256) && !parsed[1].fits(Algorithm::RS512));
    assert!(parse(&set((0..=50).map(rsa))).is_none());
    assert_eq!(parse(&set((0..50).map(rsa))).unwrap().len(), 50);
}

#[test]
fn jwks_ec_keys_without_alg_match_by_curve() {
    // The coordinates only have to decode: `parse` builds keys, it verifies nothing.
    let ec = |kid: &str, crv: &str, len: usize| {
        let coord = "Bw".repeat(len * 4 / 3 / 2 + 1);
        json!({"kty": "EC", "kid": kid, "crv": crv, "x": coord, "y": coord})
    };
    let st = State {
        keys: parse(&set([ec("p256", "P-256", 32), ec("p384", "P-384", 48)])).unwrap(),
        ..State::default()
    };
    let k = keys();
    *k.state() = st;
    assert!(
        k.find(None, Algorithm::ES256).is_some(),
        "one key fits ES256"
    );
    assert!(k.find(None, Algorithm::ES384).is_some());
    assert!(k.find(Some("p384"), Algorithm::ES256).is_none());
    assert!(parse(&set([ec("p521", "P-521", 66)])).unwrap().is_empty());
}

#[test]
fn jwks_refresh_schedule_and_never_fetched() {
    let k = keys();
    assert_eq!(k.usable(), Err(AuthnError::Unavailable));
    assert_eq!(k.next_delay(), Duration::from_mins(15));
    for (age, want) in [(10, 300), (200_000, 900)] {
        k.state().max_age = Some(Duration::from_secs(age));
        assert_eq!(k.next_delay().as_secs(), want);
    }
    let backoff: Vec<u64> = [1, 2, 3, 6, 7, u32::MAX]
        .map(|n| {
            k.state().failures = n;
            k.next_delay().as_secs()
        })
        .to_vec();
    assert_eq!(backoff, [5, 10, 20, 160, 300, 300]);
    // A stale limit shorter than the refresh interval schedules refreshes inside it.
    // 1 min, minus two 5 s fetch timeouts, halved.
    assert_eq!(keys_with(Duration::from_mins(1)).next_delay().as_secs(), 25);
}
