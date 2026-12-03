//! `BeginApplyStepUp` naming a local approver (O1, M08h5): the caller table, the order of the
//! checks, what the answers reveal, the cap and the rate, and break-glass as a challenger.

use fort_core::ActorRef;
use fort_core::approval::StepUpMethod;
use fort_core::identity::{AuthVia, Caller, CallerPrincipal};
use fort_proto::v1::ApplyStepUpPurpose::{Apply, Preapprove};
use fort_store::repos::IdentityRepo as _;
use tonic::Code;

use super::super::apply_stepup_local::challenger_actor;
use super::super::apply_stepup_tests::{Sw, Who, widened};
use super::super::apply_tests::grant_all;
use super::local_world;
use crate::services::apply_stepup_tests::enforce::principal_of;

/// What a refusal says to the caller: its code, its fixed message and its reason.
fn said(st: &tonic::Status) -> (Code, String, String) {
    (st.code(), st.message().to_owned(), Sw::reason(st))
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_begin_caller_table_with_approver() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let unsupported = |st: &tonic::Status| (st.code(), Sw::reason(st));

    // An OIDC human confirms their own apply: naming an approver is unsupported.
    let st = s
        .begin_naming(Who::User(1), &widened(), &a.login, Preapprove)
        .await
        .unwrap_err();
    assert_eq!(
        unsupported(&st),
        (Code::FailedPrecondition, "approver_unsupported".to_owned())
    );
    // A local user cannot begin, with an approver or without.
    for approver in [a.login.as_str(), ""] {
        let st = s
            .begin_naming(Who::User(6), &widened(), approver, Preapprove)
            .await
            .unwrap_err();
        assert_eq!(
            Sw::reason(&st),
            "step_up_unavailable",
            "local user, {approver:?}"
        );
    }
    // A service account and break-glass with no approver have no device flow to start.
    for who in [Who::User(5), Who::BreakGlass] {
        let st = s
            .begin_naming(who, &widened(), "", Preapprove)
            .await
            .unwrap_err();
        assert_eq!(Sw::reason(&st), "step_up_unavailable", "{who:?}");
    }
    // With an approver, both begin: the row waits for the console, no device flow starts.
    for (who, challenger) in [
        (Who::User(5), ActorRef::principal(principal_of(5))),
        (Who::BreakGlass, ActorRef::break_glass(0)),
    ] {
        let r = s
            .begin_naming(who, &widened(), &a.login, Preapprove)
            .await
            .unwrap();
        assert_eq!(
            r.verification_uri_complete,
            format!("http://127.0.0.1:7451/auth/local/apply/{}", r.challenge_id)
        );
        assert!(
            r.user_code.is_empty() && r.verification_uri.is_empty() && r.poll_interval.is_none()
        );
        assert!(r.summary.is_some());
        let row = s.row(&r.challenge_id).await;
        assert_eq!(row.challenger, challenger);
        assert_eq!(row.principal_id, a.id);
        assert_eq!(row.method, StepUpMethod::LocalPassword);
        assert_eq!(row.local_credential_epoch, Some(a.epoch));
        assert_eq!(row.purpose, fort_core::stepup::ApplyPurpose::Preapprove);
        row.verify_binding().unwrap();
        row.verify_local().unwrap();
    }
    assert_eq!(
        s.idp.begins(),
        0,
        "no OIDC device flow for a local approver"
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_a_named_approver_needs_preapprove() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let st = s
        .begin_naming(Who::User(5), &widened(), &a.login, Apply)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::FailedPrecondition);
    assert_eq!(Sw::reason(&st), "approver_needs_preapprove");
    assert_eq!(s.waiting().await, 0);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_pre_approve_naming_a_non_local_approver_refuses() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    let gone = s.local_approver(8).await;
    grant_all(&s.w, 5);
    // A local account that never finished setup, and one that is disabled.
    s.store
        .set_disabled(
            &gone.id,
            true,
            fort_core::Clock::now(&*s.w.deps.clock),
            super::super::test_world::system_draft(fort_core::Clock::now(&*s.w.deps.clock)),
        )
        .await
        .unwrap();
    let mut answers = Vec::new();
    // An unknown login, an OIDC user's name, a service account's name, a disabled account.
    for login in [
        "nobody",
        "User 1",
        "user-5",
        gone.login.as_str(),
        "NOT VALID \u{0}",
    ] {
        let st = s
            .begin_naming(Who::User(5), &widened(), login, Preapprove)
            .await
            .unwrap_err();
        assert_eq!(st.code(), Code::FailedPrecondition, "{login:?}");
        answers.push(said(&st));
    }
    assert!(answers.windows(2).all(|w| w[0] == w[1]), "{answers:?}");
    assert_eq!(answers[0].2, "approver_invalid");
    assert_eq!(s.waiting().await, 0, "nothing was stored");
    // A valid one still works.
    s.begin_naming(Who::User(5), &widened(), &a.login, Preapprove)
        .await
        .unwrap();
}

// contract: APR-003 (SPA-636, coordinator decision on #441: a named pre-approver whose person is
// not recorded is refused exactly as an unknown login is, so the applier learns nothing about
// that login; the operator's log names the real reason by principal id, never the login)
#[tokio::test]
async fn apr_003_named_approver_without_person_refused_like_unknown() {
    let logs = Logs::default();
    let w = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || w.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let s = local_world().await;
    let ok = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let unattested = s.local_account_as(9, None).await;
    let mut answers = Vec::new();
    for login in ["nobody", unattested.as_str()] {
        let st = s
            .begin_naming(Who::User(5), &widened(), login, Preapprove)
            .await
            .unwrap_err();
        answers.push(said(&st));
    }
    assert_eq!(answers[0], answers[1], "the applier sees one refusal");
    assert_eq!(answers[0].2, "approver_invalid");
    assert_eq!(s.waiting().await, 0, "nothing was stored");
    let log = logs.text();
    let id = fort_core::PrincipalId::from_ulid(ulid::Ulid::from(9_u128)).to_string();
    assert!(
        log.contains("person_unrecorded") && log.contains(&id),
        "{log}"
    );
    assert!(
        !log.contains(&unattested),
        "the login is never logged: {log}"
    );
    s.begin_naming(Who::User(5), &widened(), &ok.login, Preapprove)
        .await
        .unwrap();
}

/// A log sink for one test.
#[derive(Clone, Default)]
struct Logs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Logs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// contract: AUTH-019, RBAC-005
#[tokio::test]
async fn auth_019_begin_does_not_reveal_local_logins_before_authority() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    let both = [a.login.as_str(), "nobody"];

    // An unauthorised caller (no permission to apply anything): the same answer for both.
    let mut said_by = Vec::new();
    for login in both {
        let st = s
            .begin_naming(Who::User(5), &widened(), login, Preapprove)
            .await
            .unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied);
        said_by.push(said(&st));
    }
    assert_eq!(said_by[0], said_by[1], "unauthorised");

    // A failed diff check: the bundle widens nothing.
    grant_all(&s.w, 5);
    let mut said_by = Vec::new();
    for login in both {
        let st = s
            .begin_naming(
                Who::User(5),
                &super::super::apply_tests::bundle(&["a"]),
                login,
                Preapprove,
            )
            .await
            .unwrap_err();
        assert_eq!(Sw::reason(&st), "no_widening");
        said_by.push(said(&st));
    }
    assert_eq!(said_by[0], said_by[1], "no widening");

    // An exhausted begin rate.
    let api = &s.approvals.inner;
    let limit = api.config.approvals.begin_rate_per_principal_per_min;
    let who = ActorRef::principal(principal_of(5));
    for _ in 0..limit {
        assert!(api.rate.admit(&who, api.clock.monotonic(), limit));
    }
    let mut said_by = Vec::new();
    for login in both {
        let st = s
            .begin_naming(Who::User(5), &widened(), login, Preapprove)
            .await
            .unwrap_err();
        assert_eq!(Sw::reason(&st), "begin_rate");
        said_by.push(said(&st));
    }
    assert_eq!(said_by[0], said_by[1], "rate");
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_cap_and_rate_count_the_challenger() {
    let s = local_world().await;
    let (a, b) = (s.local_approver(7).await, s.local_approver(8).await);
    grant_all(&s.w, 5);
    for _ in 0..3 {
        s.begun_for(Who::User(5), &a).await;
    }
    // A different approver cannot buy a fourth slot for the same challenger.
    let st = s
        .begin_naming(Who::User(5), &widened(), &b.login, Preapprove)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::ResourceExhausted);
    assert_eq!(Sw::reason(&st), "open_challenges");
    // Nor can one escape the rate: it is keyed by the challenger, whoever is named.
    let t = local_world().await;
    let (a, b) = (t.local_approver(7).await, t.local_approver(8).await);
    grant_all(&t.w, 5);
    let api = &t.approvals.inner;
    let limit = api.config.approvals.begin_rate_per_principal_per_min;
    let who = ActorRef::principal(principal_of(5));
    for _ in 0..limit {
        assert!(api.rate.admit(&who, api.clock.monotonic(), limit));
    }
    for login in [&a.login, &b.login] {
        let st = t
            .begin_naming(Who::User(5), &widened(), login, Preapprove)
            .await
            .unwrap_err();
        assert_eq!(Sw::reason(&st), "begin_rate", "{login}");
    }
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_rate_key_break_glass_and_shared_principal_quota() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let api = &s.approvals.inner;
    let limit = api.config.approvals.begin_rate_per_principal_per_min;
    let clock = api.clock.monotonic();
    // The quota of a principal is shared between `BeginDecision`, which admits by the same key
    // (`ActorRef::principal`), and the apply begin.
    let sa = ActorRef::principal(principal_of(5));
    for _ in 0..limit {
        assert!(api.rate.admit(&sa, clock, limit));
    }
    let st = s
        .begin_naming(Who::User(5), &widened(), &a.login, Preapprove)
        .await
        .unwrap_err();
    assert_eq!(Sw::reason(&st), "begin_rate");
    // Break-glass has its own key, per uid, so the service account's use does not limit it...
    s.begun_for(Who::BreakGlass, &a).await;
    // ...and its own use of the quota limits only itself.
    let root = ActorRef::break_glass(0);
    for _ in 0..limit {
        let _ = api.rate.admit(&root, clock, limit);
    }
    let st = s
        .begin_naming(Who::BreakGlass, &widened(), &a.login, Preapprove)
        .await
        .unwrap_err();
    assert_eq!(Sw::reason(&st), "begin_rate");
    assert!(
        !api.rate.admit(&sa, clock, limit),
        "still the service account's own count"
    );
    assert!(
        api.rate.admit(&ActorRef::break_glass(1), clock, limit),
        "another uid is free"
    );
}

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_local_approver_must_hold_the_per_diff_permissions_at_begin() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    // The approver lacks one permission of the diff: a service account cannot ask them.
    s.w.authz
        .grants
        .lock()
        .unwrap()
        .retain(|g| !(g.0 == 7 && g.1 == fort_core::identity::Permission::AgentsCreate));
    let st = s
        .begin_naming(Who::User(5), &widened(), &a.login, Preapprove)
        .await
        .unwrap_err();
    assert_eq!(Sw::reason(&st), "approver_invalid");
    assert_eq!(s.waiting().await, 0);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_break_glass_challenger_can_begin_read_and_cancel() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::BreakGlass, &a).await.to_string();
    // The challenger of either kind reads and cancels; no one else does, the approver included.
    assert_eq!(
        s.get(Who::BreakGlass, &id, None).await.unwrap().state(),
        fort_proto::v1::ChallengeState::Waiting
    );
    for who in [Who::User(5), Who::User(1), Who::User(6)] {
        let st = s.get(who, &id, None).await.unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied, "get {who:?}");
        let st = s.cancel(who, &id).await.unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied, "cancel {who:?}");
    }
    s.cancel(Who::BreakGlass, &id).await.unwrap();
    assert_eq!(
        s.row(&id).await.state,
        fort_core::approval::ChallengeState::Cancelled
    );
    // And a service account's challenge is not break-glass's.
    let mine = s.begun_for(Who::User(5), &a).await.to_string();
    let st = s.get(Who::BreakGlass, &mine, None).await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    s.get(Who::User(5), &mine, None).await.unwrap();
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_approver_cannot_begin_read_or_cancel() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::User(5), &a).await.to_string();
    // The approver (a local user) cannot begin; the local-user kind of caller 6 stands for them.
    let st = s
        .begin_naming(Who::User(6), &widened(), "", Preapprove)
        .await
        .unwrap_err();
    assert_eq!(Sw::reason(&st), "step_up_unavailable");
    for who in [Who::User(6), Who::User(1)] {
        assert!(s.get(who, &id, None).await.is_err(), "get {who:?}");
        assert!(s.cancel(who, &id).await.is_err(), "cancel {who:?}");
    }
    assert_eq!(
        s.row(&id).await.state,
        fort_core::approval::ChallengeState::Waiting
    );
}

// contract: AUTH-019
#[test]
fn auth_019_inconsistent_break_glass_caller_is_forbidden() {
    let of = |via: AuthVia| Caller {
        principal: CallerPrincipal::BreakGlass,
        via,
        groups: Vec::new(),
        credential_expires_at: None,
    };
    assert_eq!(
        challenger_actor(&of(AuthVia::BreakGlass { uid: 1001, pid: 7 })).unwrap(),
        ActorRef::break_glass(1001)
    );
    for via in [
        AuthVia::Oidc {
            issuer: "corp".parse().unwrap(),
        },
        AuthVia::LocalToken {
            token: fort_core::identity::TokenId::from_ulid(ulid::Ulid::from(1u128)),
        },
    ] {
        assert!(challenger_actor(&of(via)).is_err());
    }
    // A principal's challenger is the principal whatever the route.
    let user = crate::authz::test_support::caller(1);
    assert_eq!(
        challenger_actor(&user).unwrap(),
        ActorRef::principal(principal_of(1))
    );
}
