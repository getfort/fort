use super::credstore_tests::fresh_dir;
use super::*;

const CA1: &[u8] = b"first CA certificate DER";
const CA2: &[u8] = b"replacement CA certificate DER";

#[test]
fn auth_003_ca_pin_tofu_and_reset() {
    // contract: AUTH-003
    let dir = fresh_dir();
    let trust = TrustStore::new(CredentialStore::new(&dir));
    // The MCP server never pins: with nothing pinned it refuses and writes nothing.
    assert!(matches!(
        trust.verify_only("prod", CA1),
        Err(ClientError::NotPinned { .. })
    ));
    assert!(!dir.exists());
    first_use_pins(&trust);
    changed_ca_refused(&trust);
    reset_trust_repins(&trust);
    ca_fingerprint_must_match(&trust);
}

/// First login: trust on first use, saved only by `commit`.
fn first_use_pins(trust: &TrustStore) {
    let fp1 = Fingerprint::of_der(CA1);
    let first = trust.decide("prod", CA1, None, false).unwrap();
    assert_eq!(first, TrustDecision::Pin(fp1));
    assert_eq!(trust.pinned("prod").unwrap(), None);
    trust.commit("prod", first).unwrap();
    assert_eq!(trust.pinned("prod").unwrap(), Some(fp1));
    assert_eq!(
        trust.decide("prod", CA1, None, false).unwrap(),
        TrustDecision::Trusted
    );
    trust.verify_only("prod", CA1).unwrap();
}

/// A changed CA is refused without `--reset-trust`, on both paths, and the pin stays.
fn changed_ca_refused(trust: &TrustStore) {
    let e = trust.decide("prod", CA2, None, false).unwrap_err();
    assert!(matches!(&e, ClientError::TrustMismatch { .. }), "{e}");
    assert!(e.to_string().contains("--reset-trust"), "{e}");
    assert!(matches!(
        trust.verify_only("prod", CA2),
        Err(ClientError::TrustMismatch { .. })
    ));
    assert_eq!(
        trust.pinned("prod").unwrap(),
        Some(Fingerprint::of_der(CA1))
    );
}

/// `--reset-trust` re-pins.
fn reset_trust_repins(trust: &TrustStore) {
    let (fp1, fp2) = (Fingerprint::of_der(CA1), Fingerprint::of_der(CA2));
    let reset = trust.decide("prod", CA2, None, true).unwrap();
    assert_eq!(reset, TrustDecision::Replace { old: fp1, new: fp2 });
    trust.commit("prod", reset).unwrap();
    assert_eq!(
        trust.decide("prod", CA2, None, false).unwrap(),
        TrustDecision::Trusted
    );
    assert!(trust.verify_only("prod", CA1).is_err());
}

/// `--ca-fingerprint` must match the server, whatever is pinned; contexts pin independently.
fn ca_fingerprint_must_match(trust: &TrustStore) {
    let other = Fingerprint::of_der(b"someone else").to_string();
    assert!(matches!(
        trust.decide("new", CA1, Some(&other), false),
        Err(ClientError::TrustMismatch { .. })
    ));
    assert!(matches!(
        trust.decide("prod", CA2, Some(&other), true),
        Err(ClientError::TrustMismatch { .. })
    ));
    let fp1 = Fingerprint::of_der(CA1);
    let upper = fp1.to_string().to_uppercase();
    assert_eq!(
        trust.decide("new", CA1, Some(&upper), false).unwrap(),
        TrustDecision::Pin(fp1)
    );
    assert_eq!(trust.pinned("new").unwrap(), None);
    assert_eq!(
        trust.pinned("prod").unwrap(),
        Some(Fingerprint::of_der(CA2))
    );
}

#[test]
fn client_fingerprint_parse() {
    let fp = Fingerprint::of_der(CA1);
    let hex = fp.to_string();
    assert_eq!(hex.len(), 64);
    assert_eq!(hex, hex.to_lowercase());
    assert_eq!(Fingerprint::parse(&hex).unwrap(), fp);
    let colons: String = hex
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap().to_uppercase())
        .collect::<Vec<_>>()
        .join(":");
    assert_eq!(Fingerprint::parse(&colons).unwrap(), fp);
    for bad in [
        "",
        "abc",
        &hex[..62],
        &format!("{}zz", &hex[..62]),
        &format!("{hex}00"),
    ] {
        assert!(
            matches!(Fingerprint::parse(bad), Err(ClientError::BadFingerprint)),
            "{bad}"
        );
    }
    assert!(matches!(
        TrustStore::new(CredentialStore::new(fresh_dir()))
            .commit("Bad Name", TrustDecision::Pin(fp)),
        Err(ClientError::InvalidContext(_))
    ));
}

#[test]
fn auth_003_concurrent_first_pins_do_not_overwrite() {
    // contract: AUTH-003 (two first logins decided before either saved)
    let trust = TrustStore::new(CredentialStore::new(fresh_dir()));
    let a = trust.decide("prod", CA1, None, false).unwrap();
    let b = trust.decide("prod", CA2, None, false).unwrap();
    trust.commit("prod", a).unwrap();
    assert!(matches!(
        trust.commit("prod", b),
        Err(ClientError::TrustMismatch { .. })
    ));
    assert_eq!(
        trust.pinned("prod").unwrap(),
        Some(Fingerprint::of_der(CA1))
    );
    // The same pin twice is fine; a reset decided against an older pin is refused too.
    trust.commit("prod", a).unwrap();
    let stale_reset = TrustDecision::Replace {
        old: Fingerprint::of_der(b"older"),
        new: Fingerprint::of_der(CA2),
    };
    assert!(trust.commit("prod", stale_reset).is_err());
    assert_eq!(
        trust.pinned("prod").unwrap(),
        Some(Fingerprint::of_der(CA1))
    );
}
