use super::*;

#[test]
fn mac_errors_have_text() {
    for e in [MacError::Malformed, MacError::BadMac, MacError::Expired] {
        assert!(!e.to_string().is_empty());
    }
}

#[test]
fn errors_never_name_secrets() {
    let e = SlackError::Secret {
        what: "slack.bot_token_path",
    };
    assert_eq!(e.to_string(), "cannot read slack.bot_token_path");
    for e in [
        SlackError::Disabled,
        SlackError::Unavailable,
        SlackError::Key { why: "mode 0600" },
    ] {
        assert!(!e.to_string().is_empty());
    }
    let claims = SlackActionClaims {
        version: 1,
        approval_id: "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap(),
        action: SlackAction::Approve,
        scope: fort_core::approval::GrantScope::Once,
        grant_hash_prefix: "16c815b1209ea100".into(),
        expires_at_ms: 1,
        nonce: "abcdefghijklmnop".into(),
    };
    assert_eq!(claims.clone(), claims);
    assert_ne!(SlackAction::Deny, SlackAction::Stop);
}

#[test]
fn fuzz_oracle_tells_signed_from_forged() {
    // The fuzz oracle: a value that verifies is exactly the value `mint` makes from its
    // claims; a legitimately signed value passes, and only a second spelling of one would not.
    let key = ActionKey::from_bytes([0x20; 32]);
    let claims = SlackActionClaims {
        version: 1,
        approval_id: "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap(),
        action: SlackAction::Approve,
        scope: fort_core::approval::GrantScope::Once,
        grant_hash_prefix: "16c815b1209ea100".into(),
        expires_at_ms: 4_102_444_800_000,
        nonce: "abcdefghijklmnop".into(),
    };
    let minted = mac::mint(&key, &claims).unwrap();
    assert!(mac::verify_value(&minted, &key, 0).is_ok());
    assert!(
        oracle_holds(&minted, &key),
        "a signed value must not abort the fuzzer"
    );
    assert!(matches_mint(&minted, &key, &claims));

    let swap = |s: &str, at: usize| {
        let mut b = s.as_bytes().to_vec();
        b[at] = if b[at] == b'A' { b'B' } else { b'A' };
        String::from_utf8(b).unwrap()
    };
    let tag_end = minted.len() - 1;
    let segment_start = minted.find('.').unwrap() + 1;
    for forged in [
        swap(&minted, tag_end),
        swap(&minted, segment_start),
        format!("{minted}."),
        format!("{minted}x"),
        "v1.e30.AAAA".to_owned(),
        "\u{0}\u{7f}garbage".to_owned(),
    ] {
        assert!(mac::verify_value(&forged, &key, 0).is_err(), "{forged}");
        assert!(
            oracle_holds(&forged, &key),
            "a refused value holds: {forged}"
        );
        // Had verification accepted it, the comparison would flag it.
        assert!(!matches_mint(&forged, &key, &claims), "{forged}");
    }
}
