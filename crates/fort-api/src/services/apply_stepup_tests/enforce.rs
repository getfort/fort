//! Step 6b of `ApplyBundle` (O1, API-013): which caller needs which proof, and what a proof does.
//! Every proof here comes from the real `BeginApplyStepUp` and the fake IdP, never from a stand-in
//! row. `World::auto_proof` is not used: these tests send requests as they are.

use std::sync::Arc;

use fort_core::identity::{AuthVia, Caller, CallerPrincipal, PrincipalKind};
use fort_core::ledger::payload::{AuthorisedKind, EntryBody};
use fort_proto::v1 as pb;
use fort_proto::v1::ApplyStepUpPurpose::{Apply, Preapprove};
use fort_proto::v1::ErrorCode;
use fort_store::repos::LedgerOutboxRepo;
use tokio::task::JoinHandle;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::{Sw, Who, based, request, sw, widened};
use crate::error::ApiError;
use crate::router;
use crate::services::apply_proof::{Needs, ProofInput, StepUpRefusal, require};
use crate::services::apply_proof_tests::binding;
use crate::services::apply_tests::{APPLY, bundle, grant_all, key, parts, req};
use crate::services::test_faults::Method;
use crate::services::test_world::{Files, messages, projects, with_agent};

/// A completed challenge of `who` for `files` over the active bundle, through the real flow.
pub(super) async fn proved(
    s: &Sw,
    who: Who,
    files: &Files,
    purpose: pb::ApplyStepUpPurpose,
) -> String {
    let b = s.begin(who, files, purpose).await.unwrap();
    s.idp.approve(&s.idp.last());
    s.settled(who, &b.challenge_id).await;
    b.challenge_id
}

/// `ApplyBundle` of `files` as `who`, keyed `id`, naming `proof` ("" names none).
pub(crate) async fn apply_naming(
    s: &Sw,
    who: Who,
    files: &Files,
    proof: &str,
    id: &str,
) -> Result<pb::ApplyBundleResponse, Status> {
    s.call(who, APPLY, &named(files, &s.active().await, proof, id))
        .await
}

pub(crate) fn named(
    files: &Files,
    expected: &str,
    proof: &str,
    id: &str,
) -> pb::ApplyBundleRequest {
    let mut r = req(files, expected, id);
    r.step_up_challenge_id = proof.to_owned();
    r
}

/// One apply on its own task, as `who`, exactly as given (no test-world proof).
pub(super) fn spawn_raw(
    s: &Sw,
    who: Who,
    r: pb::ApplyBundleRequest,
) -> JoinHandle<Result<pb::ApplyBundleResponse, Status>> {
    let deps = s.w.deps.clone();
    tokio::spawn(async move {
        let resp = router(&deps)
            .oneshot(request(who, APPLY, &r))
            .await
            .unwrap();
        Ok(messages::<pb::ApplyBundleResponse>(resp).await?.remove(0))
    })
}

/// The `authorised_by` of the newest `bundle_applied` in the outbox.
pub(crate) async fn authorised(s: &Sw) -> Option<fort_core::ledger::payload::AuthorisedBy> {
    let rows = s.store.pending(10_000).await.unwrap();
    let last = rows
        .iter()
        .rev()
        .find(|i| i.draft.kind().as_str() == "bundle_applied")?;
    match last.draft.body() {
        EntryBody::BundleApplied(b) => b.authorised_by().cloned(),
        _ => None,
    }
}

/// The principal id of test caller `n`.
pub(crate) fn principal_of(n: u8) -> fort_core::PrincipalId {
    let CallerPrincipal::Principal { id, .. } = crate::authz::test_support::caller(n).principal
    else {
        unreachable!()
    };
    id
}

pub(crate) fn refused(st: &Status) -> (Code, ErrorCode, String) {
    parts(st)
}

// contract: API-013
#[tokio::test]
async fn api_013_widening_human_without_proof_is_step_up_required() {
    let s = based().await;
    let before = s.active().await;
    let st = apply_naming(&s, Who::User(1), &widened(), "", &key())
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::StepUpRequired,
            String::new()
        )
    );
    assert_eq!(s.active().await, before, "nothing was applied");
}

// contract: API-013, LED-009
#[tokio::test]
async fn api_013_human_with_proof_commits_and_consumes() {
    let s = based().await;
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let done = apply_naming(&s, Who::User(1), &widened(), &p, &key())
        .await
        .unwrap();
    assert_eq!(s.active().await, done.bundle_hash);
    // Spent by this apply, and `bundle_applied` says how it was authorised (LED-009).
    let row = s.row(&p).await;
    assert_eq!(
        row.consumed_by_apply.map(|a| a.to_string()),
        Some(done.apply_id)
    );
    let by = authorised(&s).await.expect("authorised_by");
    assert_eq!(by.kind, AuthorisedKind::StepUp);
    evidence_kept(&by);
    assert_eq!(by.principal, row.principal_id);
    let ev = row.evidence.unwrap();
    assert_eq!(
        (by.step_up_ref, by.auth_time),
        (ev.step_up_ref, ev.auth_time)
    );
}

// contract: API-013
#[tokio::test]
async fn api_013_proof_from_the_real_begin_commits_on_a_base() {
    // Begin and apply agree on the binding on a base, twice over: each widening has its own
    // proof from the real flow.
    let s = based().await;
    let mut files = widened();
    for extra in ["b", "c"] {
        files = with_agent(files, "sre", extra, "");
        let p = proved(&s, Who::User(1), &files, Apply).await;
        apply_naming(&s, Who::User(1), &files, &p, &key())
            .await
            .unwrap();
    }
}

// contract: API-013
#[tokio::test]
async fn api_013_first_apply_is_not_exempt() {
    let s = sw().await;
    grant_all(&s.w, 1);
    let first = bundle(&["a"]);
    let st = apply_naming(&s, Who::User(1), &first, "", &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st).1, ErrorCode::StepUpRequired);
    assert_eq!(s.active().await, "");
    // With the proof of the real begin on no base, the same apply commits.
    let p = proved(&s, Who::User(1), &first, Apply).await;
    assert!(s.row(&p).await.base_hash.is_none());
    apply_naming(&s, Who::User(1), &first, &p, &key())
        .await
        .unwrap();
    assert_ne!(s.active().await, "");
}

// contract: API-013
#[tokio::test]
async fn api_013_service_account_needs_preapproval() {
    let s = based().await;
    grant_all(&s.w, 5);
    let st = apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::StepUpRequired,
            "preapproval_required".to_owned()
        )
    );
    // A human pre-approves; the service account applies it, found by its values.
    let pre = proved(&s, Who::User(1), &widened(), Preapprove).await;
    let done = apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap();
    assert_eq!(
        s.row(&pre).await.consumed_by_apply.map(|a| a.to_string()),
        Some(done.apply_id)
    );
    let by = authorised(&s).await.unwrap();
    assert_eq!(by.kind, AuthorisedKind::Preapproval);
    evidence_kept(&by);
    assert_eq!(by.principal, s.row(&pre).await.principal_id);
}

/// The IdP's evidence, as the stored row holds it (not the daemon's clock or a made-up value).
pub(super) fn evidence_kept(by: &fort_core::ledger::payload::AuthorisedBy) {
    use fort_core::ledger_payload::StepUpRecordMethod;
    assert_eq!(by.method, StepUpRecordMethod::OidcDevice);
    assert!(
        by.idp_iss.as_deref().is_some_and(|i| !i.is_empty()),
        "{by:?}"
    );
    assert!(by.auth_time.is_some(), "{by:?}");
    assert!(!by.step_up_ref.is_empty(), "{by:?}");
}

// contract: API-013
#[tokio::test]
async fn api_013_break_glass_needs_preapproval() {
    // Break-glass has no grants in the fake authoriser, so step 6b is checked directly.
    let s = based().await;
    let services = s.w.deps.services_handle().unwrap().0;
    let r = req(&widened(), &s.active().await, "");
    let caller = Arc::new(Caller {
        principal: CallerPrincipal::BreakGlass,
        via: AuthVia::BreakGlass { uid: 0, pid: 1 },
        groups: Vec::new(),
        credential_expires_at: None,
    });
    let input = || async {
        let (snapshot, key) = binding(&services, &r).await.unwrap();
        ProofInput {
            caller: caller.clone(),
            snapshot: Ok(snapshot),
            requirements: Vec::new(),
            bundle: key.bundle_hash,
            base: key.base_hash,
            named: String::new(),
        }
    };
    let err = require(&services, input().await).await.err().unwrap();
    assert!(matches!(
        err,
        ApiError::StepUp(StepUpRefusal::Required(Needs::Preapproval))
    ));
    proved(&s, Who::User(1), &widened(), Preapprove).await;
    let ok = require(&services, input().await)
        .await
        .map_err(|_| ())
        .unwrap();
    assert_eq!(ok.authorised_by.kind, AuthorisedKind::Preapproval);
}

// contract: API-013
#[tokio::test]
async fn api_013_local_user_needs_a_proof_and_is_never_exempt() {
    let s = based().await;
    grant_all(&s.w, 6);
    let apply_proof = proved(&s, Who::User(1), &widened(), Apply).await;
    // Neither no proof, nor another human's real proof, lets a local account through.
    for named in ["", apply_proof.as_str()] {
        let st = apply_naming(&s, Who::User(6), &widened(), named, &key())
            .await
            .unwrap_err();
        assert_eq!(
            refused(&st),
            (
                Code::FailedPrecondition,
                ErrorCode::StepUpRequired,
                "local_account".to_owned()
            ),
            "{named:?}"
        );
        // It is not sent to a pre-approval that cannot serve it.
        assert!(!st.message().contains("pre-approve"), "{}", st.message());
    }
}

// contract: API-013
#[test]
fn api_013_step_6b_matches_every_caller_kind_without_a_wildcard() {
    // A compile-time guard: a new kind or caller does not compile until it is decided here, as
    // in `path_of`.
    fn kind(k: PrincipalKind) -> u8 {
        match k {
            PrincipalKind::User => 1,
            PrincipalKind::ServiceAccount => 2,
            PrincipalKind::LocalUser => 3,
        }
    }
    fn caller(c: CallerPrincipal) -> u8 {
        match c {
            CallerPrincipal::Principal { .. } => 1,
            CallerPrincipal::BreakGlass => 2,
        }
    }
    assert_eq!(kind(PrincipalKind::LocalUser), 3);
    assert_eq!(caller(CallerPrincipal::BreakGlass), 2);
    // And the source: `path_of` names every case and has no `_ =>` arm.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/services/apply_proof.rs");
    let src = std::fs::read_to_string(path).unwrap();
    let at = src.find("fn path_of").unwrap();
    let body = &src[at..at + src[at..].find("\n}\n").unwrap()];
    assert!(!body.contains("_ =>"), "{body}");
    for each in ["User", "ServiceAccount", "LocalUser", "BreakGlass"] {
        assert!(body.contains(each), "{each}");
    }
}

// contract: API-013
#[tokio::test]
async fn api_013_no_widening_and_dry_run_need_no_proof() {
    let s = based().await;
    // A dry run of a widening apply.
    let mut dry = named(&widened(), &s.active().await, "", &key());
    dry.dry_run = true;
    s.call::<pb::ApplyBundleResponse>(Who::User(1), APPLY, &dry)
        .await
        .unwrap();
    // An apply that widens nothing (a description).
    let same_agent = with_agent(projects(&["sre"]), "sre", "a", "description: moved\n");
    apply_naming(&s, Who::User(1), &same_agent, "", &key())
        .await
        .unwrap();
    // And the same bundle again, a no-change apply.
    let again = apply_naming(&s, Who::User(1), &same_agent, "", &key())
        .await
        .unwrap();
    assert!(again.noop);
}

// contract: API-013, API-006
#[tokio::test]
async fn api_013_stale_expected_hash_is_bundle_conflict_before_the_proof() {
    let s = based().await;
    let stale = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let r = named(&widened(), stale, "", &key());
    let st = s
        .call::<pb::ApplyBundleResponse>(Who::User(1), APPLY, &r)
        .await
        .unwrap_err();
    assert_eq!(refused(&st).1, ErrorCode::BundleConflict);
}

// contract: API-013, API-007
#[tokio::test]
async fn api_013_replay_consumes_nothing() {
    let s = based().await;
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let id = key();
    let first = apply_naming(&s, Who::User(1), &widened(), &p, &id)
        .await
        .unwrap();
    // A spare, valid proof for a later widening, and the retries of the finished request.
    let spare = proved(
        &s,
        Who::User(1),
        &with_agent(widened(), "sre", "c", ""),
        Apply,
    )
    .await;
    for named_id in ["", p.as_str(), spare.as_str()] {
        let again = apply_naming(&s, Who::User(1), &widened(), named_id, &id)
            .await
            .unwrap();
        assert_eq!(again.apply_id, first.apply_id, "{named_id:?}");
    }
    assert_eq!(
        s.row(&spare).await.consumed_at,
        None,
        "a replay spends nothing"
    );
    assert_eq!(
        s.row(&p).await.consumed_by_apply.map(|a| a.to_string()),
        Some(first.apply_id)
    );
}

// contract: API-013, API-007
#[tokio::test]
async fn api_007_retry_with_proof_uses_the_same_request_id() {
    let s = based().await;
    let id = key();
    // The first attempt, refused for want of a proof, stores nothing under the key.
    let st = apply_naming(&s, Who::User(1), &widened(), "", &id)
        .await
        .unwrap_err();
    assert_eq!(refused(&st).1, ErrorCode::StepUpRequired);
    assert!(crate::services::apply_tests::row(&s.w, &id).await.is_none());
    // The retry, with the proof and the same key, commits once and replays.
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let done = apply_naming(&s, Who::User(1), &widened(), &p, &id)
        .await
        .unwrap();
    let replay = apply_naming(&s, Who::User(1), &widened(), &p, &id)
        .await
        .unwrap();
    assert_eq!(done.apply_id, replay.apply_id);
}

// contract: API-013, API-007
#[tokio::test]
#[allow(
    clippy::many_single_char_names,
    reason = "a scripted scenario: two racing calls, a, b, and the proof"
)]
async fn api_013_concurrent_same_request_id_replays_instead_of_refusing() {
    // Call B passes its own CAS before call A commits, then waits for the apply mutex. A held
    // before its stage (so it holds the mutex), B blocked in `lock()`, A released: B must find
    // A's row under the lock and return A's stored result, not `challenge_consumed`.
    for caller in [Who::User(1), Who::User(5)] {
        let s = based().await;
        grant_all(&s.w, 5);
        let preapproval = matches!(caller, Who::User(5));
        let p = proved(
            &s,
            Who::User(1),
            &widened(),
            if preapproval { Preapprove } else { Apply },
        )
        .await;
        // A service account finds a pre-approval by its values; a human names the proof.
        let proof = if preapproval { "" } else { p.as_str() };
        let r = named(&widened(), &s.active().await, proof, &key());
        let services = s.w.deps.services_handle().unwrap().0;
        let base = Arc::strong_count(&services.apply);
        let pause = s.w.faults.pause_before(Method::StageApply);
        let a = spawn_raw(&s, caller, r.clone());
        pause.reached.notified().await;
        let b = spawn_raw(&s, caller, r.clone());
        // B is blocked in `lock()`: its pending `lock_owned` holds a clone of the mutex.
        super::super::apply_tests::eventually(|| Arc::strong_count(&services.apply) >= base + 2)
            .await;
        pause.release.notify_one();
        let (a, b) = (a.await.unwrap().unwrap(), b.await.unwrap().unwrap());
        assert_eq!(a.apply_id, b.apply_id, "{caller:?}");
        assert_eq!(
            s.row(&p).await.consumed_by_apply.map(|x| x.to_string()),
            Some(a.apply_id)
        );
    }
    // Another bundle under the same key is a mismatch, not a refusal for want of a proof.
    let s = based().await;
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let id = key();
    let ra = named(&widened(), &s.active().await, &p, &id);
    let other = with_agent(widened(), "sre", "z", "");
    let rb = named(&other, &s.active().await, "", &id);
    let pause = s.w.faults.pause_before(Method::StageApply);
    let services = s.w.deps.services_handle().unwrap().0;
    let base = Arc::strong_count(&services.apply);
    let a = spawn_raw(&s, Who::User(1), ra);
    pause.reached.notified().await;
    let b = spawn_raw(&s, Who::User(1), rb);
    super::super::apply_tests::eventually(|| Arc::strong_count(&services.apply) >= base + 2).await;
    pause.release.notify_one();
    a.await.unwrap().unwrap();
    let st = b.await.unwrap().unwrap_err();
    assert_eq!(refused(&st).1, ErrorCode::IdempotencyMismatch);
}
