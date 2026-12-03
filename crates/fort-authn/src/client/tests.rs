use super::*;

#[test]
fn debug_never_shows_tokens() {
    let oidc = Credential::Oidc {
        issuer: "https://login.example.com".into(),
        issuer_name: "corp".into(),
        bearer: "id_token".into(),
        id_token: zeroize::Zeroizing::new("eyJ-secret-id".into()),
        access_token: Some(zeroize::Zeroizing::new("secret-access".into())),
        refresh_token: Some(zeroize::Zeroizing::new("secret-refresh".into())),
        expires_at: TimestampMs::from_millis(5),
        principal_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap(),
    };
    let token = Credential::Token {
        token: zeroize::Zeroizing::new("arc_pat_secret".to_owned()),
    };
    for c in [&oidc, &token] {
        let shown = format!("{c:?}");
        assert!(!shown.contains("secret"), "{shown}");
    }
    assert_eq!(CREDENTIAL_VERSION, 1);
    assert_eq!(oidc.bearer_token(), Some("eyJ-secret-id"));
    assert_eq!(token.bearer_token(), Some("arc_pat_secret"));
}

#[test]
fn client_error_messages_have_hints() {
    let e = ClientError::Permissions {
        path: "/x".into(),
        fix: "is accessible to other users; run `chmod 600` on it",
    };
    assert!(e.to_string().contains("AUTH-008"));
    assert!(e.to_string().contains("chmod 600"));
    for e in [
        ClientError::NotLoggedIn {
            context: "prod".into(),
        },
        ClientError::ReloginRequired {
            context: "prod".into(),
        },
        ClientError::NotPinned {
            context: "prod".into(),
        },
    ] {
        assert!(e.to_string().contains("fort login"), "{e}");
    }
}
