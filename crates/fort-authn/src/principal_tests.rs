use super::*;

#[test]
fn wire_reasons_give_no_oracle() {
    // AUTH-007: unknown issuer and disabled principal look exactly like a bad token.
    let invalid = AuthnError::Invalid.reason();
    assert_eq!(invalid, (AuthnStatus::Unauthenticated, "token_invalid"));
    assert_eq!(AuthnError::UnknownIssuer.reason(), invalid);
    assert_eq!(AuthnError::Disabled.reason(), invalid);
    let all = [
        (AuthnError::Missing, "credentials_missing"),
        (AuthnError::Malformed, "credentials_malformed"),
        (AuthnError::Expired, "token_expired"),
        (AuthnError::GroupRequired, "required_group_missing"),
        (AuthnError::RateLimited, "auth_rate_limited"),
        (AuthnError::Unavailable, "authn_unavailable"),
        (AuthnError::Busy, "authn_busy"),
    ];
    for (e, code) in all {
        assert_eq!(e.reason().1, code);
        assert!(!e.to_string().is_empty());
    }
    assert_eq!(
        AuthnError::GroupRequired.reason().0,
        AuthnStatus::PermissionDenied
    );
    assert_eq!(
        AuthnError::RateLimited.reason().0,
        AuthnStatus::ResourceExhausted
    );
    assert_eq!(AuthnError::Busy.reason().0, AuthnStatus::Unavailable);
}

#[test]
fn debug_never_shows_the_bearer() {
    let creds = RequestCredentials::Bearer {
        header: "Bearer arc_pat_secretsecret",
        peer: "10.0.0.9:5000".parse().unwrap(),
    };
    let shown = format!("{creds:?}");
    assert!(!shown.contains("secret"), "{shown}");
    assert!(shown.contains("10.0.0.9"), "{shown}");
    let groups = [7, 8];
    let peer = RequestCredentials::UnixPeer {
        uid: 0,
        gid: 1,
        pid: 2,
        groups: &groups,
    };
    assert!(format!("{peer:?}").contains("groups: [7, 8]"));
}

#[test]
fn bearer_parsing() {
    let jws = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln";
    assert_eq!(parse_bearer(""), Err(AuthnError::Missing));
    assert_eq!(
        parse_bearer(&format!("Bearer {jws}")),
        Ok(BearerToken::Jws(jws))
    );
    assert_eq!(
        parse_bearer(&format!("bEaReR {jws}")),
        Ok(BearerToken::Jws(jws))
    );
    assert_eq!(
        parse_bearer("Bearer arc_pat_abcdefgh23_secret"),
        Ok(BearerToken::LocalToken("arc_pat_abcdefgh23_secret"))
    );
    assert!(matches!(
        parse_bearer("Bearer a.b."),
        Ok(BearerToken::Jws(_))
    ));
    let long = format!("Bearer {}", "a".repeat(MAX_BEARER_LEN + 1));
    for bad in [
        "Bearer",
        "Bearer ",
        &format!("Basic {jws}"),
        &format!("Bearer  {jws}"),
        &format!("Bearer {jws}, Bearer {jws}"),
        &format!("Bearer {jws}.x"),
        "Bearer a.b",
        "Bearer .b.c",
        "Bearer a+b.c.d",
        &long,
    ] {
        assert_eq!(parse_bearer(bad), Err(AuthnError::Malformed), "{bad:.40}");
    }
    assert!(!format!("{:?}", BearerToken::Jws(jws)).contains("eyJ"));
}
