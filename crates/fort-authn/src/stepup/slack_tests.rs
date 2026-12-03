//! The Slack verifier (design/05 §3.5, S-11).

#![allow(clippy::unwrap_used, reason = "tests: a failed setup should panic")]

use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::{Decision, GrantScope};
use fort_core::mcp::GrantHash;
use fort_core::stepup::{StepUpBinding, StepUpError, StepUpEvidence};

use super::super::{SlackInteraction, SlackVerifier};
use super::{H, h_with};
use crate::slack_link::{SlackLinker, SlackLinks};

struct S {
    h: H,
    links: Arc<SlackLinks>,
    verifier: SlackVerifier,
}

/// alice signs in (groups observed now) and links Slack user `U1` in team `T1`.
async fn s() -> S {
    let h = h_with(serde_json::json!({}), serde_json::json!({})).await;
    let links = Arc::new(SlackLinks::new(h.store.clone(), h.clock.clone()));
    let code = links.begin(&h.alice_caller).await.unwrap();
    links
        .complete(&code.code, &"T01".parse().unwrap(), &"U01".parse().unwrap())
        .await
        .unwrap();
    let verifier = SlackVerifier::new(
        links.clone(),
        h.store.clone(),
        h.clock.clone(),
        Duration::from_hours(7 * 24),
    );
    S { h, links, verifier }
}

fn press(user: &str) -> SlackInteraction {
    SlackInteraction {
        team: "T01".parse().unwrap(),
        user: user.parse().unwrap(),
        action_ts: "1800000000.000100".into(),
        message_ts: "1799999000.000200".into(),
        approval_id: "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap(),
        grant_hash: GrantHash::from_bytes([2; 32]),
        decision: Decision::Approve,
        grant_scope: GrantScope::Run,
    }
}

#[tokio::test]
async fn apr_001_slack_proof_binding() {
    // contract: APR-001
    // contract: AUTH-010
    let s = s().await;
    let i = press("U01");
    let p = s.verifier.verify_slack(&i).await.unwrap();
    let want = StepUpBinding {
        approval_id: i.approval_id,
        grant_hash: i.grant_hash,
        decision: i.decision,
        grant_scope: i.grant_scope,
        principal: s.h.alice.principal,
    };
    assert_eq!(
        (p.principal, p.binding_digest),
        (s.h.alice.principal, want.digest())
    );
    assert_eq!((p.challenge, p.auth_time), (None, None));
    assert!(p.is_consistent());
    assert_eq!(
        p.step_up_ref(),
        "slack:1800000000.000100:U01:1799999000.000200"
    );
    assert_eq!(p.verified_at, s.h.now());
    assert_eq!(
        p.groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
        ["sre"]
    );
}

#[tokio::test]
async fn slack_proof_carries_action_and_message_ts() {
    let s = s().await;
    let i = press("U01");
    let p = s.verifier.verify_slack(&i).await.unwrap();
    assert_eq!(
        p.evidence,
        StepUpEvidence::Slack {
            team: i.team.clone(),
            user: i.user.clone(),
            action_ts: i.action_ts.clone(),
            message_ts: i.message_ts.clone(),
        }
    );
}

#[tokio::test]
async fn auth_010_s11_slack_unlinked() {
    // contract: AUTH-010
    let s = s().await;
    assert_eq!(
        s.verifier.verify_slack(&press("U09")).await.err(),
        Some(StepUpError::SlackUserNotLinked)
    );
    assert!(
        s.links
            .resolve(&"T01".parse().unwrap(), &"U09".parse().unwrap())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn auth_010_s11_slack_groups_stale() {
    // contract: AUTH-010
    let s = s().await;
    s.h.test_clock.advance(Duration::from_hours(7 * 24));
    assert!(
        s.verifier.verify_slack(&press("U01")).await.is_ok(),
        "7 d is the limit"
    );
    s.h.test_clock.advance(Duration::from_hours(24));
    assert_eq!(
        s.verifier.verify_slack(&press("U01")).await.err(),
        Some(StepUpError::SlackGroupsStale)
    );
}

#[tokio::test]
async fn auth_010_s11_slack_groups_from_the_future_are_stale() {
    // contract: AUTH-010
    let s = s().await;
    let seen = s.h.now();
    s.h.test_clock
        .set_wall(seen.saturating_sub(Duration::from_mins(1)));
    assert!(
        s.verifier.verify_slack(&press("U01")).await.is_ok(),
        "a 60 s clock step back is tolerated"
    );
    s.h.test_clock
        .set_wall(seen.saturating_sub(Duration::from_secs(61)));
    assert_eq!(
        s.verifier.verify_slack(&press("U01")).await.err(),
        Some(StepUpError::SlackGroupsStale)
    );
}

#[tokio::test]
async fn auth_012_slack_disabled_principal() {
    // contract: AUTH-012
    let s = s().await;
    s.h.disable(s.h.alice.principal).await;
    assert_eq!(
        s.verifier.verify_slack(&press("U01")).await.err(),
        Some(StepUpError::PrincipalDisabled)
    );
}

/// `sub` signs in with a verified ID token; with `groups: false` it has no groups claim at all,
/// as Google's has none (SPA-664).
async fn sign_in(h: &H, sub: &str, groups: bool) -> fort_core::identity::Caller {
    let mut claims = h.idp.valid_claims(sub, h.now().as_millis() / 1000);
    if !groups {
        claims.as_object_mut().unwrap().remove("groups");
    }
    present(h, &h.idp.mint(&claims).unwrap()).await.unwrap()
}

async fn present(h: &H, token: &str) -> Result<fort_core::identity::Caller, crate::AuthnError> {
    use crate::principal::Authenticator as _;
    let header = format!("Bearer {token}");
    h.authn
        .authenticate(&crate::principal::RequestCredentials::Bearer {
            header: &header,
            peer: "10.0.0.7:4000".parse().unwrap(),
        })
        .await
}

/// Links `caller` to Slack user `user` in team `T01`.
async fn link(s: &S, caller: &fort_core::identity::Caller, user: &str) {
    let code = s.links.begin(caller).await.unwrap();
    s.links
        .complete(&code.code, &"T01".parse().unwrap(), &user.parse().unwrap())
        .await
        .unwrap();
}

async fn row(s: &S, id: fort_core::identity::PrincipalId) -> fort_store::types::Principal {
    use fort_store::repos::IdentityRepo as _;
    s.h.store.get_principal(&id).await.unwrap().unwrap()
}

/// Moves both clocks on by `d`; the key cache is refreshed so later sign-ins verify.
async fn later(s: &S, d: Duration) {
    s.h.test_clock.advance(d);
    assert_eq!(s.h.authn.refresh_all().await, 1);
}

#[tokio::test]
async fn spa_664_no_groups_claim_signed_in_gives_a_proof_with_no_groups() {
    // contract: APR-001
    // contract: AUTH-010
    // A Google-style person: no groups claim, so no groups were ever observed.
    let s = s().await;
    let gwen = sign_in(&s.h, "gwen", false).await;
    link(&s, &gwen, "U02").await;
    let id = super::principal_id(&gwen);
    assert_eq!(row(&s, id).await.groups_observed_at, None, "never observed");
    let p = s.verifier.verify_slack(&press("U02")).await.unwrap();
    assert_eq!(p.principal, id);
    assert!(
        p.groups.is_empty(),
        "only bindings made to gwen by name count"
    );
    let u = s
        .verifier
        .linked_user(&"T01".parse().unwrap(), &"U02".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(
        (u.id, u.groups.is_empty()),
        (id, true),
        "the Stop button's check"
    );
}

#[tokio::test]
async fn spa_664_no_groups_claim_signed_in_too_long_ago_is_refused() {
    // contract: APR-001
    // contract: AUTH-010
    let s = s().await;
    let gwen = sign_in(&s.h, "gwen", false).await;
    link(&s, &gwen, "U02").await;
    later(&s, Duration::from_hours(7 * 24)).await;
    assert!(
        s.verifier.verify_slack(&press("U02")).await.is_ok(),
        "7 d is the limit"
    );
    later(&s, Duration::from_secs(1)).await;
    let stale = Some(StepUpError::SlackGroupsStale);
    assert_eq!(s.verifier.verify_slack(&press("U02")).await.err(), stale);
    let (team, user) = ("T01".parse().unwrap(), "U02".parse().unwrap());
    assert_eq!(s.verifier.linked_user(&team, &user).await.err(), stale);
    // A new verified sign-in brings Slack back.
    sign_in(&s.h, "gwen", false).await;
    assert!(s.verifier.verify_slack(&press("U02")).await.is_ok());
    // A sign-in recorded more than the clock step ahead counts for nothing.
    let seen = s.h.now();
    s.h.test_clock
        .set_wall(seen.saturating_sub(Duration::from_secs(61)));
    assert_eq!(s.verifier.verify_slack(&press("U02")).await.err(), stale);
    s.h.test_clock
        .set_wall(seen.saturating_sub(Duration::from_mins(1)));
    assert!(s.verifier.verify_slack(&press("U02")).await.is_ok());
}

#[tokio::test]
async fn spa_664_groups_older_than_the_window_give_no_authority() {
    // contract: APR-001
    // contract: AUTH-010
    // alice's groups (`sre`) were observed at her first sign-in; 8 d later she signs in with a
    // token that has no groups claim, which leaves the stored groups as they were.
    let s = s().await;
    later(&s, Duration::from_hours(8 * 24)).await;
    sign_in(&s.h, "alice", false).await;
    let stored = row(&s, s.h.alice.principal).await;
    assert!(!stored.groups.is_empty(), "the old groups are still stored");
    let p = s.verifier.verify_slack(&press("U01")).await.unwrap();
    assert!(p.groups.is_empty(), "stale groups never reach the proof");
    // Control: a sign-in with the claim (after the 5 min touch throttle) makes them fresh
    // again, and they count.
    later(&s, Duration::from_mins(5)).await;
    sign_in(&s.h, "alice", true).await;
    let p = s.verifier.verify_slack(&press("U01")).await.unwrap();
    assert_eq!(p.groups, row(&s, s.h.alice.principal).await.groups);
    assert!(!p.groups.is_empty());
}

#[tokio::test]
async fn spa_664_only_a_verified_idp_token_moves_the_sign_in() {
    // contract: APR-001
    // contract: AUTH-010
    // A token is verified now (signature, `iss`, `aud`, `exp`, the lifetime cap) or it moves
    // nothing; a Slack press moves nothing either. Every case leaves `last_seen_at` where the
    // last verified token put it.
    let s = s().await;
    let gwen = sign_in(&s.h, "gwen", false).await;
    link(&s, &gwen, "U02").await;
    let id = super::principal_id(&gwen);
    let first = row(&s, id).await.last_seen_at;
    later(&s, Duration::from_hours(1)).await;
    let now_s = s.h.now().as_millis() / 1000;
    let claims = || s.h.idp.valid_claims("gwen", now_s);
    let mut expired = s.h.idp.valid_claims("gwen", now_s - 7200);
    expired["exp"] = (now_s - 3600).into();
    let mut other_aud = claims();
    other_aud["aud"] = "someone-else".into();
    let mut other_iss = claims();
    other_iss["iss"] = "https://idp.other.example".into();
    let mut too_long = claims();
    too_long["exp"] = (now_s + 25 * 3600).into();
    // A signature byte changed: one character in the middle of the third part.
    let good = s.h.idp.mint(&claims()).unwrap();
    let mut forged = good.into_bytes();
    let at = forged.len() - 40;
    forged[at] = if forged[at] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).unwrap();
    let cases = [
        ("expired", s.h.idp.mint(&expired).unwrap()),
        ("another audience", s.h.idp.mint(&other_aud).unwrap()),
        ("another issuer", s.h.idp.mint(&other_iss).unwrap()),
        ("over the lifetime cap", s.h.idp.mint(&too_long).unwrap()),
        ("forged signature", forged),
        ("a local token", "arc_pat_abcdefgh23_secret".to_owned()),
    ];
    for (case, token) in cases {
        assert!(present(&s.h, &token).await.is_err(), "{case} was accepted");
        assert_eq!(row(&s, id).await.last_seen_at, first, "{case} moved it");
    }
    let (team, user) = ("T01".parse().unwrap(), "U02".parse().unwrap());
    s.verifier.linked_user(&team, &user).await.unwrap();
    s.verifier.verify_slack(&press("U02")).await.unwrap();
    assert_eq!(
        row(&s, id).await.last_seen_at,
        first,
        "a Slack press moved it"
    );
    sign_in(&s.h, "gwen", false).await;
    let now = Some(s.h.now());
    assert_eq!(row(&s, id).await.last_seen_at, now, "a verified one does");
}

/// Production sources under `crates/` and `bins/`: no tests, test kits or benches.
fn production_sources() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    walk(&root.join("crates"), &mut files);
    walk(&root.join("bins"), &mut files);
    let skip = [
        "/tests/",
        "/benches/",
        "fort-testkit/",
        "/conformance/",
        "_tests.rs",
        "_tests/",
        "/tests.rs",
        "/test_",
    ];
    files
        .into_iter()
        .filter_map(|p| {
            let rel = p
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            (!skip.iter().any(|k| rel.contains(k)))
                .then(|| (rel, std::fs::read_to_string(&p).unwrap()))
        })
        .collect()
}

#[test]
fn spa_664_only_the_oidc_sign_in_writes_last_seen_at() {
    // contract: APR-001
    // Slack's sign-in bound rests on `last_seen_at`: only `touch_user` writes it, and only the
    // OIDC resolve path (after `validate::verify`) calls that. A local session, a service
    // account's token or a Slack press has no way to move it.
    let code = |src: &str, needle: &str| {
        src.lines()
            .any(|l| !l.trim_start().starts_with("//") && l.contains(needle))
    };
    let mut callers = Vec::new();
    let mut writers = Vec::new();
    for (rel, src) in production_sources() {
        if code(&src, "touch_user(") {
            callers.push(rel.clone());
        }
        if code(&src, "last_seen_at =") {
            writers.push(rel);
        }
    }
    callers.sort();
    assert_eq!(
        callers,
        [
            "crates/fort-authn/src/oidc/resolve.rs",
            "crates/fort-store/src/repos/identity.rs",
            "crates/fort-store/src/sqlite/principals.rs",
        ],
        "touch_user's callers and definitions"
    );
    assert_eq!(
        writers,
        ["crates/fort-store/src/sqlite/principal_groups.rs"]
    );
    let resolve = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/oidc/mod.rs"));
    let resolve = resolve.unwrap();
    let verify = resolve.find("validate::verify(").unwrap();
    let call = resolve.find("resolve_or_recent(token").unwrap();
    assert!(
        verify < call,
        "the token is verified before the principal is touched"
    );
}
