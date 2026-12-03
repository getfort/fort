//! The credential file's private `Body` keeps a token in `Zeroizing` too (SPA-344, AUTH-009).

use super::*;

/// Compiles only for a wiped buffer: a plain `String` here fails the build, so the test fails.
fn wiped(_: &Zeroizing<String>) {}

#[test]
fn credential_body_token_is_zeroizing() {
    let cred = Credential::Token {
        token: Zeroizing::new("arc_pat_example".to_owned()),
    };
    let encoded = encode_bound(&cred, None).unwrap();
    let f: CredFile = serde_json::from_str(&encoded).unwrap();
    let Body::Token { token } = &f.body else {
        panic!("a token body");
    };
    wiped(token);
    assert_eq!(token.as_str(), "arc_pat_example");
    let built = Body::Token {
        token: Zeroizing::new("x".to_owned()),
    };
    let Body::Token { token } = &built else {
        panic!("a token body");
    };
    wiped(token);
    let (back, _) = parse_bound(Path::new("<test>"), encoded.as_bytes()).unwrap();
    assert_eq!(back, cred);
}

/// Compiles only for an optional wiped buffer.
#[expect(clippy::ref_option, reason = "checks the field's exact type")]
fn wiped_opt(_: &Option<Zeroizing<String>>) {}

/// Files written by the encoder before SPA-454, with every field set and with the optional
/// tokens `null`: today's encoder must give exactly these bytes.
const FULL: &str = r#"{"version":1,"ca_fingerprint":"6959097001d10501ac7d54c0bdb8db61420f658f2922cc26e46d536119a31126","kind":"oidc","issuer":"https://login.example.com","issuer_name":"corp","bearer":"id_token","id_token":"eyJ.id.token","access_token":"access-1","refresh_token":"refresh-1","expires_at_ms":1800000000000,"principal_id":"01JB8Z5Q3W4X6Y7Z8A9BCDEFGH"}"#;
const NULL: &str = r#"{"version":1,"ca_fingerprint":"6959097001d10501ac7d54c0bdb8db61420f658f2922cc26e46d536119a31126","kind":"oidc","issuer":"https://login.example.com","issuer_name":"corp","bearer":"id_token","id_token":"eyJ.id.token","access_token":null,"refresh_token":null,"expires_at_ms":1800000000000,"principal_id":"01JB8Z5Q3W4X6Y7Z8A9BCDEFGH"}"#;

#[test]
fn oidc_credential_tokens_are_zeroizing() {
    let (cred, _) = parse_bound(Path::new("<test>"), FULL.as_bytes()).unwrap();
    let Credential::Oidc {
        id_token,
        access_token,
        refresh_token,
        ..
    } = &cred
    else {
        panic!("an OIDC credential");
    };
    wiped(id_token);
    wiped_opt(access_token);
    wiped_opt(refresh_token);
    let f: CredFile = serde_json::from_str(FULL).unwrap();
    let Body::Oidc {
        id_token,
        access_token,
        refresh_token,
        ..
    } = &f.body
    else {
        panic!("an OIDC body");
    };
    wiped(id_token);
    wiped_opt(access_token);
    wiped_opt(refresh_token);
}

#[test]
fn oidc_credential_file_round_trips_byte_for_byte() {
    for fixture in [FULL, NULL] {
        let (cred, ca) = parse_bound(Path::new("<test>"), fixture.as_bytes()).unwrap();
        assert!(ca.is_some());
        assert_eq!(encode_bound(&cred, ca).unwrap().as_str(), fixture);
    }
    // The optional tokens missing altogether still read as absent, as before.
    let missing = NULL.replace(r#""access_token":null,"refresh_token":null,"#, "");
    let (cred, _) = parse_bound(Path::new("<test>"), missing.as_bytes()).unwrap();
    let Credential::Oidc {
        access_token,
        refresh_token,
        ..
    } = cred
    else {
        panic!("an OIDC credential");
    };
    assert!(access_token.is_none() && refresh_token.is_none());
}
