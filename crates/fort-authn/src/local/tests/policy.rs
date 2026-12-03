//! The permanent-password rules and the vendored blocklist (AUTH-018).

use fort_core::local_auth::LocalUsername;
use sha2::{Digest, Sha256};

use super::super::{blocklist, policy};
use super::*;

fn check(new: &str, username: &str) -> Result<(), PasswordRule> {
    policy::check(
        &pw(new),
        &pw(new),
        &LocalUsername::new(username.to_owned()).unwrap(),
    )
}

#[tokio::test]
async fn auth_018_password_policy_and_blocklist() {
    // contract: AUTH-018
    assert_eq!(check(&"a".repeat(14), "alice"), Err(PasswordRule::Length));
    assert_eq!(
        check(&"é".repeat(15).replace('é', "ü"), "alice"),
        Ok(()),
        "15 code points, 30 bytes"
    );
    assert_eq!(check(&"kq7Vw".repeat(3), "alice"), Ok(()), "15 code points");
    assert_eq!(
        check(&format!("{}kq7", "kq7Vw".repeat(25)), "alice"),
        Ok(()),
        "128"
    );
    assert_eq!(
        check(&format!("{}kq7V", "kq7Vw".repeat(25)), "alice"),
        Err(PasswordRule::Length)
    );
    assert_eq!(
        check(&"😀".repeat(128), "alice"),
        Ok(()),
        "512 bytes is within 1,024"
    );
    assert_eq!(
        check(&format!("{}\0tail", "a".repeat(20)), "alice"),
        Err(PasswordRule::Control)
    );
    assert_eq!(
        check(&format!("{}\ttail", "a".repeat(20)), "alice"),
        Err(PasswordRule::Control)
    );
    let mismatch = policy::check(
        &pw(GOOD),
        &pw(NEXT),
        &LocalUsername::new("alice".to_owned()).unwrap(),
    );
    assert_eq!(mismatch, Err(PasswordRule::Mismatch));
    assert_eq!(
        check("long-user-name-here", "long-user-name-here"),
        Err(PasswordRule::Username)
    );
    assert_eq!(
        check("LONG-USER-NAME-HERE", "long-user-name-here"),
        Err(PasswordRule::Username)
    );
    assert_eq!(
        check("  spaces are fine here  ", "alice"),
        Ok(()),
        "spaces allowed, not trimmed"
    );

    // A listed entry, in another case and in full-width (NFKC) form.
    let listed = blocklist::SOURCE
        .lines()
        .find(|l| l.is_ascii() && l.chars().any(char::is_alphabetic))
        .unwrap();
    assert_eq!(check(listed, "alice"), Err(PasswordRule::Blocklisted));
    assert_eq!(
        check(&listed.to_uppercase(), "alice"),
        Err(PasswordRule::Blocklisted)
    );
    let wide: String = listed
        .chars()
        .map(|c| match c {
            '!'..='~' => char::from_u32(c as u32 - 0x21 + 0xFF01).unwrap(),
            other => other,
        })
        .collect();
    assert_eq!(
        check(&wide, "alice"),
        Err(PasswordRule::Blocklisted),
        "full-width form"
    );

    // The asset is the vendored file, unchanged.
    let sums_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../third_party/seclists/SHA256SUMS"
    );
    let sums = std::fs::read_to_string(sums_path).unwrap();
    let want = sums.lines().find(|l| l.ends_with("common-15.txt")).unwrap();
    let got: String = Sha256::digest(blocklist::SOURCE.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(want.starts_with(&got), "{want} vs {got}");
    assert!(blocklist::len() > 10_000);

    // The stored verifier is of the password as typed, never its folded form.
    let h = harness();
    let (_, name) = h.person(1).await;
    let LoginOutcome::Setup(t) = h.auth.login(name.as_str(), &pw(TEMP), ip(1)).await.unwrap()
    else {
        panic!("setup only");
    };
    let typed = "Ｑuiet orchard Ladder 7 lantern";
    h.auth
        .setup(&t.handle, &pw(typed), &pw(typed), ip(1))
        .await
        .unwrap();
    let folded = blocklist::fold(typed);
    assert!(
        h.auth
            .login(name.as_str(), &pw(&folded), ip(2))
            .await
            .is_err()
    );
    assert!(h.auth.login(name.as_str(), &pw(typed), ip(3)).await.is_ok());

    // A wrong current password is `Invalid` before any rule (no password oracle).
    h.clock.advance(std::time::Duration::from_mins(2));
    let LoginOutcome::Session(s) = h
        .auth
        .login(name.as_str(), &pw(typed), ip(5))
        .await
        .unwrap()
    else {
        panic!("session");
    };
    let out = h
        .auth
        .change_password(
            &s.handle,
            &pw("not the current one at all"),
            &pw(name.as_str()),
            &pw(name.as_str()),
            ip(5),
        )
        .await;
    assert_eq!(out.unwrap_err(), SetupError::Invalid);
    let reuse = h
        .auth
        .change_password(&s.handle, &pw(typed), &pw(typed), &pw(typed), ip(6))
        .await;
    assert_eq!(
        reuse.unwrap_err(),
        SetupError::Rejected(PasswordRule::Reused)
    );
}
