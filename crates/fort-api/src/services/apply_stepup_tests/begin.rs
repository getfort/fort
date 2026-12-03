//! `BeginApplyStepUp`: the caller gate, the order of the checks, the snapshot and the limits.

use fort_core::approval::ChallengeState;
use fort_core::identity::CallerPrincipal;
use fort_proto::v1::ApplyStepUpPurpose::{Apply, Preapprove};
use sha2::{Digest, Sha256};
use tonic::Code;

use super::{BEGIN, Sw, Who, based, begin_req, code_of, sw, widened};
use crate::services::apply_tests::{bundle, grant_all};

// contract: AUTH-019
#[tokio::test]
async fn auth_019_begin_caller_gate_with_empty_approver() {
    let s = based().await;
    // An OIDC user begins: a device flow, a waiting row bound to the server's diff.
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    assert!(!r.user_code.is_empty() && !r.challenge_id.is_empty());
    let summary = r.summary.unwrap();
    assert!(
        summary.widenings.iter().any(|w| w.d_code == "D101"),
        "{summary:?}"
    );
    assert_eq!(summary.base_bundle_hash, s.active().await);
    assert_eq!(s.idp.begins(), 1);
    let row = s.row(&r.challenge_id).await;
    assert_eq!(row.state, ChallengeState::Waiting);
    assert_eq!(row.verify_binding(), Ok(()));
    // A service account, a local user and break-glass cannot: no device flow, no row.
    for who in [Who::User(5), Who::User(6), Who::BreakGlass] {
        let st = s.begin(who, &widened(), Apply).await.unwrap_err();
        assert_eq!(st.code(), Code::FailedPrecondition, "{who:?}");
        assert_eq!(Sw::reason(&st), "step_up_unavailable", "{who:?}");
    }
    assert_eq!(s.idp.begins(), 1);
    assert_eq!(s.waiting().await, 1);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_an_oidc_user_cannot_name_an_approver() {
    // The caller table with an approver is `apply_local_tests::begin`'s; here, the OIDC human
    // who confirms their own apply is told that naming one is unsupported, and no device flow
    // starts.
    let s = based().await;
    let mut req = begin_req(&widened(), "", Apply);
    req.approver = "someone".to_owned();
    req.expected_active_bundle_hash = s.active().await;
    let st = s
        .call::<fort_proto::v1::BeginApplyStepUpResponse>(Who::User(1), BEGIN, &req)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::FailedPrecondition);
    assert_eq!(Sw::reason(&st), "approver_unsupported");
    assert_eq!(s.idp.begins(), 0);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_changed_diff_is_a_new_binding() {
    let s = based().await;
    let first = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let again = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let other = s
        .begin(Who::User(1), &bundle(&["a", "c"]), Apply)
        .await
        .unwrap();
    let (r1, r2, r3) = (
        s.row(&first.challenge_id).await,
        s.row(&again.challenge_id).await,
        s.row(&other.challenge_id).await,
    );
    // The same diff is the same snapshot and digest (but each challenge has its own binding);
    // another diff is another bundle, digest and binding.
    assert_eq!(r1.widening_digest, r2.widening_digest);
    assert_ne!(r1.binding_digest, r2.binding_digest);
    assert_ne!(r1.bundle_hash, r3.bundle_hash);
    assert_ne!(r1.widening_digest, r3.widening_digest);
    // A proof for the first diff does not complete the other.
    let wrong = crate::services::approval_tests::fakes::proof(
        &s.idp.last(),
        r1.binding_digest,
        fort_core::Clock::now(&fort_core::SystemClock),
    );
    let p = fort_core::stepup::StepUpProof {
        challenge: Some(r3.id),
        ..wrong
    };
    let done = fort_store::repos::ApplyStepUpRepo::complete(
        &*s.store,
        r3.id,
        &p,
        std::time::Duration::from_mins(5),
        fort_core::Clock::now(&fort_core::SystemClock),
    )
    .await;
    assert_eq!(
        done.err(),
        Some(fort_store::StoreError::Constraint("binding_mismatch"))
    );
    assert_eq!(
        s.row(&other.challenge_id).await.state,
        ChallengeState::Waiting
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_snapshot_comes_from_the_servers_diff_not_the_request() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let row = s.row(&r.challenge_id).await;
    // The stored snapshot is the server's: its widenings are the diff's, its digest its own.
    let v: serde_json::Value = serde_json::from_str(&row.summary_json).unwrap();
    let listed: Vec<&str> = v["widenings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["d_code"].as_str().unwrap())
        .collect();
    assert_eq!(
        listed,
        r.summary
            .unwrap()
            .widenings
            .iter()
            .map(|w| w.d_code.as_str())
            .collect::<Vec<_>>()
    );
    assert!(listed.contains(&"D101"));
    assert_eq!(
        row.widening_digest,
        <[u8; 32]>::from(Sha256::digest(row.summary_json.as_bytes()))
    );
    // The same bundle gives the same bytes: nothing in them comes from the request.
    let again = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    assert_eq!(
        s.row(&again.challenge_id).await.summary_json,
        row.summary_json
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_oversized_snapshot_refused_not_truncated() {
    let s = based().await;
    // Hundreds of added agents: more widenings than 64 KiB of snapshot can hold.
    let projects: Vec<String> = (0..9).map(|p| format!("proj{p}")).collect();
    let names: Vec<&str> = projects.iter().map(String::as_str).collect();
    let mut files = crate::services::test_world::projects(&names);
    for p in &names {
        for a in 0..90 {
            let agent = format!("agent-{a:03}-{}", "x".repeat(20));
            files = crate::services::test_world::with_agent(files, p, &agent, "");
        }
    }
    let st = s.begin(Who::User(1), &files, Apply).await.unwrap_err();
    assert_eq!(st.code(), Code::FailedPrecondition);
    assert_eq!(Sw::reason(&st), "summary_too_large");
    assert_eq!(s.idp.begins(), 0);
    assert_eq!(s.waiting().await, 0);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_begin_checks_follow_their_order() {
    let s = based().await;
    // No widening: the same bundle, and a narrowing.
    let st = s
        .begin(Who::User(1), &bundle(&["a"]), Apply)
        .await
        .unwrap_err();
    assert_eq!(
        (st.code(), Sw::reason(&st).as_str()),
        (Code::FailedPrecondition, "no_widening")
    );
    // A stale expected hash is ABORTED.
    let req = begin_req(&widened(), &format!("sha256:{}", "0".repeat(64)), Apply);
    let st = s
        .call::<fort_proto::v1::BeginApplyStepUpResponse>(Who::User(1), BEGIN, &req)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::Aborted);
    // An unspecified purpose is invalid.
    let mut bad = begin_req(&widened(), &s.active().await, Apply);
    bad.purpose = 0;
    let st = s
        .call::<fort_proto::v1::BeginApplyStepUpResponse>(Who::User(1), BEGIN, &bad)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::InvalidArgument);
    assert_eq!(s.idp.begins(), 0);
    // A pre-approval begins like an apply.
    assert_eq!(
        code_of(&s.begin(Who::User(1), &widened(), Preapprove).await),
        Code::Ok
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_open_challenge_cap_counts_the_challenger() {
    let s = based().await;
    for _ in 0..3 {
        s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    }
    let st = s.begin(Who::User(1), &widened(), Apply).await.unwrap_err();
    assert_eq!(st.code(), Code::ResourceExhausted);
    assert_eq!(Sw::reason(&st), "open_challenges");
    // Another challenger has its own slots.
    grant_all(&s.w, 2);
    s.begin(Who::User(2), &widened(), Apply).await.unwrap();
    assert_eq!(s.idp.begins(), 4);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_begin_rate_is_shared_with_begin_decision() {
    let s = based().await;
    let CallerPrincipal::Principal { id, .. } = crate::authz::test_support::caller(1).principal
    else {
        unreachable!()
    };
    let limit = s
        .approvals
        .inner
        .config
        .approvals
        .begin_rate_per_principal_per_min;
    // The record `BeginDecision` writes: fill the window through it.
    let clock = s.approvals.inner.clock.monotonic();
    for _ in 0..limit {
        assert!(
            s.approvals
                .inner
                .rate
                .admit(&fort_core::ActorRef::principal(id), clock, limit)
        );
    }
    let st = s.begin(Who::User(1), &widened(), Apply).await.unwrap_err();
    assert_eq!(st.code(), Code::ResourceExhausted);
    assert_eq!(Sw::reason(&st), "begin_rate");
    assert_eq!(s.idp.begins(), 0);
    // A caller at its cap is told about the cap, which is checked before the rate.
    let t = based().await;
    for _ in 0..3 {
        t.begin(Who::User(1), &widened(), Apply).await.unwrap();
    }
    let clock = t.approvals.inner.clock.monotonic();
    for _ in 0..limit {
        let _ = t
            .approvals
            .inner
            .rate
            .admit(&fort_core::ActorRef::principal(id), clock, limit);
    }
    let st = t.begin(Who::User(1), &widened(), Apply).await.unwrap_err();
    assert_eq!(Sw::reason(&st), "open_challenges");
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_apply_step_up_unavailable_without_the_approval_service() {
    // A world with no `ApprovalApi`: the three RPCs answer UNAVAILABLE and nothing begins.
    let w = crate::services::apply_tests::admin();
    let req = begin_req(&widened(), "", Apply);
    let resp = tower::ServiceExt::oneshot(
        crate::router(&w.deps),
        super::request(Who::User(1), BEGIN, &req),
    )
    .await
    .unwrap();
    let st =
        crate::services::test_world::messages::<fort_proto::v1::BeginApplyStepUpResponse>(resp)
            .await
            .unwrap_err();
    assert_eq!(st.code(), Code::Unavailable);
    let get = fort_proto::v1::GetApplyStepUpRequest::default();
    let resp = tower::ServiceExt::oneshot(
        crate::router(&w.deps),
        super::request(Who::User(1), super::GET, &get),
    )
    .await
    .unwrap();
    let st = crate::services::test_world::messages::<fort_proto::v1::GetApplyStepUpResponse>(resp)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::Unavailable);
}

#[allow(dead_code, reason = "sw is the world the other tests build on")]
async fn _unused() {
    let _ = sw().await;
}
