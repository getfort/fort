//! Token shape: T-01 (shown once) and T-03 (malformed).

use fort_store::repos::IdentityRepo;
use fort_store::types::{OrgId, Page};

use super::*;
use crate::principal::{Authenticator, AuthnError, AuthnStatus};

/// `^arc_pat_[a-z2-7]{10}_[a-z2-7]{52}$`, written out independently of `format::split`.
fn shape_ok(t: &str) -> bool {
    let b32 = |s: &str| {
        s.bytes()
            .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
    };
    t.len() == 71
        && t.starts_with("arc_pat_")
        && b32(&t[8..18])
        && &t[18..19] == "_"
        && b32(&t[19..])
}

#[tokio::test]
async fn auth_002_t01_token_shape_shown_once() {
    // contract: AUTH-002
    let h = h().await;
    let issued = h.issue(&h.ci).await;
    let token = issued.token.as_str().to_owned();
    assert_eq!(token.len(), TOKEN_LEN);
    assert!(shape_ok(&token), "regex shape");
    assert_eq!(&token[8..18], issued.info.prefix.as_str());
    let secret = &token[19..];
    let shown = format!("{issued:?}");
    assert!(!shown.contains(secret) && shown.contains("[redacted]"));
    let (org, page) = (OrgId::default(), Page::default());
    let listed = h.store.list_tokens(&org, Some(&h.ci.id), page).await;
    let listed = format!("{:?}", listed.unwrap().items);
    assert!(!listed.contains(secret), "ListTokens never shows it");
    // Minting is RFC 4648 base32, lower case, no padding.
    assert_eq!(format::base32(b"foobar"), "mzxw6ytboi");
    let (a, b) = (format::mint().unwrap(), format::mint().unwrap());
    assert!(shape_ok(&a.token) && *a.token != *b.token);
}

#[tokio::test]
async fn auth_007_t03_malformed() {
    // contract: AUTH-007
    let h = h().await;
    let good = h.issue(&h.ci).await.token.as_str().to_owned();
    let mut extra_sep = good[..19].to_owned();
    extra_sep.push('_');
    extra_sep.push_str(&good[20..]);
    let cases = [
        good[..70].to_owned(),
        format!("{good}a"),
        format!("{}1", &good[..70]),
        format!("{}A", &good[..70]),
        extra_sep,
        format!("{}-", &good[..70]),
        "arc_pat_short".to_owned(),
    ];
    // A limit of exactly the number of cases: each one must count as a failure.
    let limit = u32::try_from(cases.len()).unwrap();
    let router = h.router(limit);
    for c in &cases {
        assert!(!shape_ok(c), "{c} is malformed");
        let header = format!("Bearer {c}");
        let direct = h.tokens.verify(c).await;
        let as_bearer = h.tokens.authenticate(&bearer(&header, 1)).await;
        let via_router = router.authenticate(&bearer(&header, 1)).await;
        for r in [direct, as_bearer, via_router] {
            assert_eq!(r, Err(AuthnError::Invalid), "{c}");
        }
    }
    let wire = AuthnError::Invalid.reason();
    assert_eq!(wire, (AuthnStatus::Unauthenticated, "token_invalid"));
    assert_eq!(h.tokens.argon2_runs(), 0, "never runs argon2");
    let header = format!("Bearer {good}");
    let locked = router.authenticate(&bearer(&header, 1)).await;
    assert_eq!(locked, Err(AuthnError::RateLimited), "each case counted");
}
