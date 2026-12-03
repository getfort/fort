//! Slack identity links with two-sided proof (design/05 §2.10, SL-01).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests: a failed setup should panic"
)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use fort_core::identity::{SlackTeamId, SlackUserId};
use fort_core::ledger_payload::EntryBody;
use fort_core::ledger_payload::IdentityChanged;

use super::*;
use crate::stepup::tests::{H, h_with, login, principal_id};

async fn s() -> (H, SlackLinks) {
    let h = h_with(serde_json::json!({}), serde_json::json!({})).await;
    let links = SlackLinks::new(h.store.clone(), h.clock.clone());
    (h, links)
}

fn t1() -> SlackTeamId {
    "T01".parse().unwrap()
}

fn u(n: u8) -> SlackUserId {
    format!("U0{n}").parse().unwrap()
}

/// `n` wrong codes from Slack user `U0<user>`.
async fn wrong(links: &SlackLinks, n: usize, user: u8) {
    for _ in 0..n {
        let _ = links.complete("AAAAAAAA", &t1(), &u(user)).await;
    }
}

#[tokio::test]
async fn auth_011_link_both_sides() {
    // contract: AUTH-011
    let (h, links) = s().await;
    let before = h.outbox().await.len();
    let code = links.begin(&h.alice_caller).await.unwrap();
    assert_eq!(
        links
            .complete(&code.code.to_lowercase(), &t1(), &u(1))
            .await,
        Ok(h.alice.principal),
        "typed in lower case"
    );
    assert_eq!(
        links.resolve(&t1(), &u(1)).await.unwrap(),
        Some(h.alice.principal)
    );
    let out = h.outbox().await;
    assert_eq!(
        out.len(),
        before + 1,
        "one record, in the link's transaction"
    );
    let EntryBody::IdentityChanged(IdentityChanged::SlackLinked(l)) = out[before].body() else {
        panic!("slack_linked expected");
    };
    assert_eq!(
        (l.principal_id, &l.slack_team_id, &l.slack_user_id),
        (h.alice.principal, &t1(), &u(1))
    );
    assert_eq!(
        links.complete(&code.code, &t1(), &u(2)).await,
        Err(LinkError::CodeInvalid),
        "single use"
    );
}

#[tokio::test]
async fn auth_011_slack_user_taken() {
    // contract: AUTH-011
    let (h, links) = s().await;
    let a = links.begin(&h.alice_caller).await.unwrap();
    links.complete(&a.code, &t1(), &u(1)).await.unwrap();
    let bob = login(&h.authn, &h.idp, h.clock.as_ref(), "bob").await;
    let b = links.begin(&bob).await.unwrap();
    assert_eq!(
        links.complete(&b.code, &t1(), &u(1)).await,
        Err(LinkError::AlreadyLinked)
    );
    assert_eq!(
        links.resolve(&t1(), &u(1)).await.unwrap(),
        Some(h.alice.principal)
    );
}

#[tokio::test]
async fn auth_011_five_wrong_codes_burn() {
    // contract: AUTH-011
    let (h, links) = s().await;
    let code = links.begin(&h.alice_caller).await.unwrap();
    for _ in 0..5 {
        assert_eq!(
            links.complete("AAAAAAAA", &t1(), &u(1)).await,
            Err(LinkError::CodeInvalid)
        );
    }
    assert_eq!(
        links.complete(&code.code, &t1(), &u(1)).await,
        Err(LinkError::CodeInvalid),
        "locked out, and the code is burned"
    );
    assert_eq!(
        links.complete(&code.code, &t1(), &u(2)).await,
        Err(LinkError::CodeInvalid),
        "burned for every Slack account"
    );
    // Another account's failures don't count against a fresh code; four are not five.
    let bob = login(&h.authn, &h.idp, h.clock.as_ref(), "bob").await;
    let b = links.begin(&bob).await.unwrap();
    wrong(&links, 4, 3).await;
    assert_eq!(
        links.complete(&b.code, &t1(), &u(3)).await,
        Ok(principal_id(&bob))
    );
}

#[tokio::test]
async fn auth_011_lockout_lasts_ten_minutes_from_the_fifth_failure() {
    // contract: AUTH-011
    let (h, links) = s().await;
    wrong(&links, 4, 1).await;
    h.test_clock.advance(Duration::from_mins(9));
    wrong(&links, 1, 1).await;
    h.test_clock.advance(Duration::from_mins(9));
    let code = links.begin(&h.alice_caller).await.unwrap();
    assert_eq!(
        links.complete(&code.code, &t1(), &u(1)).await,
        Err(LinkError::CodeInvalid),
        "still locked 9 minutes after the fifth failure"
    );
    h.test_clock.advance(Duration::from_mins(1));
    let code = links.begin(&h.alice_caller).await.unwrap();
    assert_eq!(
        links.complete(&code.code, &t1(), &u(1)).await,
        Ok(h.alice.principal)
    );
}

#[tokio::test]
async fn auth_011_failure_window_resets() {
    // contract: AUTH-011
    let (h, links) = s().await;
    wrong(&links, 4, 1).await;
    h.test_clock.advance(Duration::from_mins(11));
    wrong(&links, 4, 1).await;
    let code = links.begin(&h.alice_caller).await.unwrap();
    assert_eq!(
        links.complete(&code.code, &t1(), &u(1)).await,
        Ok(h.alice.principal),
        "eight wrong codes, but never five within 10 minutes"
    );
}

#[tokio::test]
async fn auth_011_failure_window_slides() {
    // contract: AUTH-011
    let (h, links) = s().await;
    wrong(&links, 1, 1).await;
    h.test_clock.advance(Duration::from_mins(9));
    wrong(&links, 3, 1).await;
    h.test_clock.advance(Duration::from_mins(2));
    // The first failure has left the window; the other three and two more make five.
    wrong(&links, 2, 1).await;
    let code = links.begin(&h.alice_caller).await.unwrap();
    assert_eq!(
        links.complete(&code.code, &t1(), &u(1)).await,
        Err(LinkError::CodeInvalid),
        "five wrong codes within 10 minutes, across a fixed window's edge"
    );
}

#[tokio::test]
async fn auth_011_code_expires() {
    // contract: AUTH-011
    let (h, links) = s().await;
    let code = links.begin(&h.alice_caller).await.unwrap();
    assert_eq!(
        code.expires_at,
        h.now().saturating_add(Duration::from_mins(10))
    );
    h.test_clock
        .advance(Duration::from_mins(10) + Duration::from_secs(1));
    assert_eq!(
        links.complete(&code.code, &t1(), &u(1)).await,
        Err(LinkError::CodeInvalid)
    );
}

#[tokio::test]
async fn auth_011_only_oidc_users() {
    // contract: AUTH-011
    let (h, links) = s().await;
    let fx = fort_testkit::fixtures::rbac_matrix().unwrap();
    h.store.seed(&fx).unwrap();
    for name in ["ci", "bg"] {
        let caller = &fx.get(name).unwrap().caller;
        assert_eq!(
            links.begin(caller).await,
            Err(LinkError::NotOidcUser),
            "{name}"
        );
    }
    let dave = &fx.get("dave").unwrap().caller;
    assert_eq!(links.begin(dave).await, Err(LinkError::PrincipalDisabled));
}

#[tokio::test]
async fn auth_011_code_is_callers() {
    // contract: AUTH-011
    let (h, links) = s().await;
    let bob = login(&h.authn, &h.idp, h.clock.as_ref(), "bob").await;
    let b = links.begin(&bob).await.unwrap();
    // Whoever sends bob's code from Slack links bob, never the person who sent it.
    assert_eq!(
        links.complete(&b.code, &t1(), &u(2)).await,
        Ok(principal_id(&bob))
    );
    // A newer code replaces the caller's earlier one.
    let first = links.begin(&h.alice_caller).await.unwrap();
    let second = links.begin(&h.alice_caller).await.unwrap();
    assert_eq!(
        links.complete(&first.code, &t1(), &u(1)).await,
        Err(LinkError::CodeInvalid)
    );
    assert_eq!(
        links.complete(&second.code, &t1(), &u(1)).await,
        Ok(h.alice.principal)
    );
}

#[tokio::test]
async fn auth_011_disabled_between_begin_and_complete() {
    // contract: AUTH-011
    // contract: AUTH-012
    let (h, links) = s().await;
    let code = links.begin(&h.alice_caller).await.unwrap();
    h.disable(h.alice.principal).await;
    assert_eq!(
        links.complete(&code.code, &t1(), &u(1)).await,
        Err(LinkError::PrincipalDisabled)
    );
}

#[tokio::test]
async fn auth_011_code_alphabet() {
    // contract: AUTH-011
    let (h, links) = s().await;
    let links = Arc::new(links);
    let mut seen = BTreeSet::new();
    for _ in 0..100 {
        let c = links.begin(&h.alice_caller).await.unwrap();
        assert_eq!(c.code.len(), 8);
        assert!(
            c.code
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)),
            "{}",
            c.code
        );
        assert!(!format!("{c:?}").contains(&c.code), "Debug hides the code");
        seen.insert(c.code);
    }
    assert_eq!(seen.len(), 100);
}
