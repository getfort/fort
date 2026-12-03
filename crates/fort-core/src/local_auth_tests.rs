use super::*;
use crate::identity::PrincipalKind;

#[test]
fn auth_014_local_kind_distinct() {
    // contract: AUTH-014
    assert!(PrincipalKind::LocalUser.is_human());
    assert!(PrincipalKind::User.is_human());
    assert!(!PrincipalKind::ServiceAccount.is_human());
    assert_ne!(PrincipalKind::LocalUser, PrincipalKind::User);
    assert_eq!(
        serde_json::to_string(&PrincipalKind::LocalUser).unwrap(),
        "\"local_user\""
    );
    for name in ["admin", "local-admin", "a1"] {
        assert!(name.parse::<LocalUsername>().is_ok());
    }
    for name in ["A1", "a", "a b", "a_1", "éé"] {
        assert!(name.parse::<LocalUsername>().is_err());
    }
}

#[test]
fn auth_016_epoch_bounds_and_overflow() {
    // contract: AUTH-016
    assert!(CredentialEpoch::new(0).is_err());
    assert!(CredentialEpoch::new(-1).is_err());
    assert!(CredentialEpoch::new(i64::MAX).unwrap().next().is_err());
    assert_eq!(CredentialEpoch::new(1).unwrap().next().unwrap().get(), 2);
    assert!(serde_json::from_str::<CredentialEpoch>("0").is_err());
}

#[test]
fn local_secret_wrappers_redact() {
    // contract: SEC-002
    let p = LocalPassword::new("do-not-print-me".to_owned()).unwrap();
    assert!(!format!("{p:?}").contains("do-not-print-me"));
    assert!(LocalPassword::new("x".repeat(1025)).is_err());
    let h = LocalSessionHandle::from_bytes([42; 32]);
    assert_eq!(h.as_bytes(), &[42; 32]);
    assert_eq!(format!("{h:?}"), "LocalSessionHandle([redacted])");
}

#[test]
fn local_person_parse() {
    // contract: APR-003 (SPA-636: one exact form per person, so the unique index compares people)
    for ok in [
        "alice@example.com",
        "a.b+ops@corp.example.co.jp",
        "x_1%@a-b.io",
    ] {
        assert!(ok.parse::<LocalPerson>().is_ok(), "{ok}");
    }
    for bad in [
        "Alice@example.com",
        "alice",
        "@example.com",
        "alice@example",
        "alice@@example.com",
        "alice@-x.com",
        "a b@example.com",
        "alicé@example.com",
        "alice@example..com",
    ] {
        assert!(bad.parse::<LocalPerson>().is_err(), "{bad}");
    }
    let typed = LocalPerson::parse_typed("Alice@Example.COM").unwrap();
    assert_eq!(typed.as_str(), "alice@example.com");
    let domain = format!("{}.", "b".repeat(61)).repeat(3);
    let fits = format!("{}@{domain}com", "a".repeat(64));
    assert_eq!(fits.len(), 254);
    assert!(fits.parse::<LocalPerson>().is_ok());
    assert!(format!("{fits}x").parse::<LocalPerson>().is_err());
    assert_ne!(
        typed.digest(),
        "bob@example.com".parse::<LocalPerson>().unwrap().digest()
    );
    assert_eq!(
        typed.digest(),
        LocalPerson::parse_typed("alice@example.com")
            .unwrap()
            .digest()
    );
}
