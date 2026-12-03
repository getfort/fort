//! design/03 §7.2 S1–S11 end to end: `BeginDecision` through the real `OidcDeviceFlow` against
//! the fake IdP (loopback HTTP), fortd's poller, the book and the store; each case reads the
//! challenge's end and the approval's state back through the API.
//!
//! Fort's clock follows tokio's paused clock. A metronome task keeps a timer at most 5 ms
//! ahead, so while a loopback request is in flight paused time moves in 5 ms steps instead of
//! jumping to the next far timer (the poller's expiry, the 1-hour HTTP timeout).

use std::sync::Arc;
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::approval::ChallengeId;
use fort_core::identity::Permission;
use fort_core::{Clock as _, OrgId, SystemClock};
use fort_proto::v1::{ApprovalState, ChallengeState as Shown};
use fort_testkit::idp::{FakeIdp, TokenFault};
use fort_testkit::repos::FakeStore;
use serde_json::{Value, json};

use super::fakes::PausedClock;
use super::support::{Setup, Who, World, auth};

/// A world over the real device flow at a fresh fake IdP, with the issuer entry and
/// `[step_up.oidc]` patched; user 1 may read and decide alpha's approvals.
async fn world(issuer: &Value, step_up: Value) -> (World, Arc<FakeIdp>) {
    tokio::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let idp = Arc::new(FakeIdp::start().await.unwrap());
    let store = Arc::new(FakeStore::new());
    let clock = Arc::new(PausedClock::new(SystemClock.now()));
    let mut oidc = json!({ "http_timeout": "3600s" });
    for (k, v) in step_up.as_object().unwrap() {
        oidc[k] = v.clone();
    }
    let config = DaemonConfig {
        auth: auth(&idp.issuer(), issuer),
        step_up: serde_json::from_value(json!({ "oidc": oidc })).unwrap(),
        approvals: fort_config::approvals::ApprovalsConfig {
            begin_rate_per_principal_per_min: 100,
            ..fort_config::approvals::ApprovalsConfig::default()
        },
        ..DaemonConfig::default()
    };
    let settings = fort_authn::OidcSettings::from_config(&config.auth).unwrap();
    let authn = fort_authn::OidcAuthenticator::new(
        settings,
        store.clone(),
        clock.clone(),
        OrgId::default(),
    )
    .unwrap();
    assert_eq!(authn.refresh_all().await, 1);
    let flow = fort_authn::OidcDeviceFlow::new(&authn, &config.auth, &config.step_up).unwrap();
    let setup = Setup {
        config,
        store,
        clock,
        oidc: Some(Arc::new(flow)),
        issuer: idp.issuer(),
    };
    let w = World::build(setup).await;
    w.grant(1, Permission::ApprovalsDecide, 0);
    w.grant(1, Permission::ApprovalsRead, 0);
    (w, idp)
}

/// The end of one step-up: the challenge's API state and failure, and the approval's state.
type End = (Shown, String, ApprovalState);

/// User 1 begins approving a new alpha approval; `idp` plays the human's part with the user
/// code; then the challenge is long-polled until it ends.
async fn case(w: &World, ttl: Option<Duration>, idp: impl FnOnce(&str)) -> End {
    let a = w.open_with(0, None, ttl).await;
    let r = w.begin(Who::User(1), a).await.unwrap();
    idp(&r.user_code);
    let id: ChallengeId = r.challenge_id.parse().unwrap();
    for _ in 0..100 {
        let got = w.challenge(Who::User(1), id, Some(Duration::from_secs(25)));
        let got = got.await.unwrap();
        if got.state() != Shown::Waiting {
            let shown = w.get(1, a, false);
            return (got.state(), got.failure, shown.await.state());
        }
    }
    panic!("challenge {id} never ended");
}

fn completed() -> End {
    (Shown::Completed, String::new(), ApprovalState::Approved)
}

fn failed(cause: &str) -> End {
    (Shown::Failed, cause.to_owned(), ApprovalState::Pending)
}

/// The human signs in as `sub` and approves the device flow.
fn signs_in(idp: &Arc<FakeIdp>, sub: &'static str) -> impl FnOnce(&str) + use<> {
    let idp = Arc::clone(idp);
    move |code: &str| assert!(idp.approve(code, sub), "user code {code}")
}

/// S1, S2d, S4–S6 and S8–S11 at an issuer with the defaults (`device_code` freshness, nonce
/// not required).
#[allow(clippy::cognitive_complexity, reason = "one assertion per §7.2 case")]
async fn default_issuer() {
    let (w, idp) = world(&json!({}), json!({})).await;
    let user = || signs_in(&idp, "user-1");
    assert_eq!(case(&w, None, user()).await, completed(), "S1");
    // S2d: no auth_time, or one from before the challenge started, still passes.
    idp.set_omit_auth_time(true);
    let no_auth_time = case(&w, None, user()).await;
    assert_eq!(no_auth_time, completed(), "S2d without auth_time");
    idp.set_omit_auth_time(false);
    w.clock.jump(Duration::from_mins(10));
    let old = case(&w, None, user()).await;
    assert_eq!(old, completed(), "S2d with an old auth_time");
    let s4 = case(&w, None, signs_in(&idp, "mallory")).await;
    assert_eq!(s4, failed("subject_mismatch"), "S4");
    token_faults(&w, &idp).await;
    idp.set_omit_nonce(true);
    assert_eq!(case(&w, None, user()).await, completed(), "S6");
    idp.set_omit_nonce(false);
    let deny = |code: &str| assert!(idp.deny(code));
    let s10 = case(&w, None, deny).await;
    assert_eq!(s10, failed("access_denied"), "S10");
    let short = Some(Duration::from_mins(1));
    assert_eq!(case(&w, short, |_| {}).await, failed("expired"), "S11");
    let swept = w.book.sweep(w.now()).await.unwrap();
    assert_eq!(swept.expired.len(), 1, "S11: the approval expired");
}

/// S5, S8 and S9: the IdP issues a bad ID token.
async fn token_faults(w: &World, idp: &Arc<FakeIdp>) {
    let faults = [
        (TokenFault::WrongNonce, "nonce_mismatch", "S5"),
        (TokenFault::WrongAudience, "invalid_token", "S8"),
        (TokenFault::AlgNone, "invalid_token", "S9 alg none"),
        (TokenFault::BadSignature, "invalid_token", "S9 bad sig"),
    ];
    for (fault, cause, name) in faults {
        idp.set_token_fault(Some(fault));
        let end = case(w, None, signs_in(idp, "user-1")).await;
        assert_eq!(end, failed(cause), "{name}");
    }
    idp.set_token_fault(None);
}

/// S2 and S3 at an issuer with `step_up_freshness = "auth_time"`, each on its own IdP.
async fn auth_time_issuer() {
    let strict = json!({ "step_up_freshness": "auth_time" });
    // S2: signed in before the challenge started (Fort's clock is 10 s ahead of the IdP's).
    let (w, idp) = world(&strict, json!({})).await;
    w.clock.jump(Duration::from_secs(10));
    let s2 = case(&w, None, signs_in(&idp, "user-1")).await;
    assert_eq!(s2, failed("stale_auth"), "S2");
    // S3: the sign-in is 125 s old when the token is checked.
    let (w, idp) = world(&strict, json!({})).await;
    let (clock, approve) = (w.clock.clone(), signs_in(&idp, "user-1"));
    let s3 = case(&w, None, |code: &str| {
        approve(code);
        clock.jump(Duration::from_secs(125));
    })
    .await;
    assert_eq!(s3, failed("stale_auth"), "S3");
}

// contract: APR-012 (an OIDC step-up is accepted only with a fresh, signed ID token of the
// challenger for this audience, echoing the nonce when one is present; design/03 §7.2)
#[tokio::test(start_paused = true)]
async fn apr_012_step_up_vectors() {
    default_issuer().await;
    auth_time_issuer().await;
    // S7: no nonce while one is required.
    let (w, idp) = world(&json!({}), json!({ "require_nonce": true })).await;
    idp.set_omit_nonce(true);
    let s7 = case(&w, None, signs_in(&idp, "user-1")).await;
    assert_eq!(s7, failed("nonce_missing"), "S7");
}
