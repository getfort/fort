//! The proof is spent by the stage, in its own transaction (API-006, API-013); a staged apply
//! keeps it through recovery, an aborted one does not give it back, and a widening row with no
//! recorded proof is aborted, never committed.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_core::policy_ir::PolicyIr;
use fort_core::runtime::{ApplyId, OpId};
use fort_core::{ActorRef, EngineId, TimestampMs};
use fort_proto::v1::ApplyStepUpPurpose::{Apply, Preapprove};
use fort_proto::v1::{ApplyBundleResponse, ErrorCode};
use fort_store::StoreError;
use fort_store::repos::{BundleRepo, IdentityRepo};
use fort_store::types::{ApplyState, StageApply};
use fort_testkit::clock::TestClock;
use fort_warden_policy::authz_ir::{AuthzIr, AuthzRequest, AuthzVerdict};
use fort_warden_policy::{
    EngineArtifacts, LoadedAuthz, LoadedPolicy, ModelCallContext, PolicyEngine, PolicyError,
    ReferenceEngine, ToolCallContext, Verdict,
};
use serde_json::json;
use tonic::Code;

use super::enforce::{apply_naming, authorised, evidence_kept, named, proved, refused, spawn_raw};
use super::{Who, based, sw_with, widened};
use crate::services::apply::recover_staged;
use crate::services::apply_replay::Envelope;
use crate::services::apply_tests::{apply, bundle, eventually, grant_all, key, row};
use crate::services::policy_tests::store;
use crate::services::test_faults::Method;
use crate::services::test_world::{projects, with_agent};

// contract: API-013
#[tokio::test]
#[allow(
    clippy::many_single_char_names,
    reason = "a scripted scenario: two racing calls, a, b, and the proof"
)]
async fn api_013_two_applies_cannot_spend_one_proof() {
    let s = based().await;
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let active = s.active().await;
    let r = |id: &str| named(&widened(), &active, &p, id);
    let services = s.w.deps.services_handle().unwrap().0;
    let base = std::sync::Arc::strong_count(&services.apply);
    let pause = s.w.faults.pause_before(Method::StageApply);
    let a = spawn_raw(&s, Who::User(1), r(&key()));
    pause.reached.notified().await;
    let b = spawn_raw(&s, Who::User(1), r(&key()));
    eventually(|| std::sync::Arc::strong_count(&services.apply) >= base + 2).await;
    pause.release.notify_one();
    let (a, b) = (a.await.unwrap(), b.await.unwrap());
    // Exactly one commits; the other is refused (the active bundle moved), never a second spend.
    assert_eq!(u8::from(a.is_ok()) + u8::from(b.is_ok()), 1, "{a:?} {b:?}");
    let loser = a.err().or(b.err()).unwrap();
    assert_eq!(refused(&loser).1, ErrorCode::BundleConflict);
    assert!(s.row(&p).await.consumed_by_apply.is_some());
}

// contract: API-006, API-013, LED-009
#[tokio::test]
async fn api_006_proof_consumed_in_the_stage_transaction() {
    let s = based().await;
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let id = key();
    // The commit is busy on every try: the apply stays staged, and its proof is spent.
    s.w.faults
        .fail_next(Method::CommitApply, 4, &StoreError::Busy);
    let st = apply_naming(&s, Who::User(1), &widened(), &p, &id)
        .await
        .unwrap_err();
    assert_eq!(refused(&st).1, ErrorCode::StoreBusy);
    let staged = row(&s.w, &id).await.unwrap();
    assert_eq!(staged.state, ApplyState::Staged);
    assert_eq!(s.row(&p).await.consumed_by_apply, Some(staged.id));
    // Recovery finishes it, keeps the proof spent, and records how it was authorised from the
    // stored envelope.
    let handle = s.w.deps.services_handle().unwrap();
    assert_eq!(recover_staged(&handle).await.unwrap(), 1);
    assert_eq!(row(&s.w, &id).await.unwrap().state, ApplyState::Committed);
    assert_eq!(s.row(&p).await.consumed_by_apply, Some(staged.id));
    let by = authorised(&s).await.expect("authorised_by after recovery");
    assert_eq!(by.principal, s.row(&p).await.principal_id);
    evidence_kept(&by);
}

// contract: API-013
#[tokio::test]
async fn api_013_a_replay_that_finishes_a_staged_apply_records_authorised_by() {
    let s = based().await;
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let id = key();
    s.w.faults
        .fail_next(Method::CommitApply, 4, &StoreError::Busy);
    apply_naming(&s, Who::User(1), &widened(), &p, &id)
        .await
        .unwrap_err();
    // The retry resumes the staged row (step 2) and finishes it from its envelope.
    let done = apply_naming(&s, Who::User(1), &widened(), "", &id)
        .await
        .unwrap();
    assert_eq!(s.active().await, done.bundle_hash);
    assert!(authorised(&s).await.is_some());
}

// contract: API-013
#[tokio::test]
async fn api_013_aborted_apply_does_not_return_the_proof() {
    let s = based().await;
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let id = key();
    // The commit fails for good: the apply is aborted after the stage spent the proof.
    s.w.faults
        .fail_next(Method::CommitApply, 1, &StoreError::Constraint("x"));
    apply_naming(&s, Who::User(1), &widened(), &p, &id)
        .await
        .unwrap_err();
    assert_eq!(row(&s.w, &id).await.unwrap().state, ApplyState::Aborted);
    assert!(s.row(&p).await.consumed_at.is_some());
    let st = apply_naming(&s, Who::User(1), &widened(), &p, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st).1, ErrorCode::StepUpInvalid);
    assert_eq!(refused(&st).2, "challenge_consumed");
}

/// A staged apply of `files` over the active bundle, as the daemon of before this card would
/// have left it: an envelope with no `authorised_by`.
async fn staged_without_proof(
    s: &super::Sw,
    files: &crate::services::test_world::Files,
    id: &str,
) -> ApplyId {
    let (hash, _, _) = store(&s.w, files, false).await;
    let bundle = BundleRepo::get(&*s.store, &hash).await.unwrap().unwrap();
    let apply_id = ApplyId::from_ulid(ulid::Ulid::generate());
    let by = super::enforce::principal_of(1);
    let envelope = Envelope::new(json!({}), &ApplyBundleResponse::default(), false, false);
    s.store
        .stage_apply(StageApply {
            apply_id,
            org_id: fort_core::OrgId::default(),
            bundle,
            expected_active: BundleRepo::active(&*s.store, &fort_core::OrgId::default())
                .await
                .unwrap()
                .map(|a| a.bundle_hash),
            applied_by: ActorRef::principal(by),
            request_id: Some(id.parse::<OpId>().unwrap()),
            diff_json: envelope.encode().unwrap(),
            diff_version: Envelope::VERSION,
            step_up_use: None,
            now: fort_core::Clock::now(&fort_core::SystemClock),
        })
        .await
        .unwrap();
    apply_id
}

// contract: API-013
#[tokio::test]
async fn api_013_recovery_of_a_widening_apply_without_authorised_by_aborts() {
    let s = based().await;
    let id = key();
    let apply_id = staged_without_proof(&s, &widened(), &id).await;
    let before = s.active().await;
    let handle = s.w.deps.services_handle().unwrap();
    assert_eq!(recover_staged(&handle).await.unwrap(), 1);
    let rec = s.store.get_apply(apply_id).await.unwrap().unwrap();
    assert_eq!(
        (rec.state, rec.abort_reason.as_str()),
        (ApplyState::Aborted, "step_up_missing")
    );
    assert_eq!(s.active().await, before, "nothing was committed");
    // A replay that would finish such a row aborts it the same way.
    let id = key();
    let apply_id = staged_without_proof(&s, &widened(), &id).await;
    let st = apply_naming(&s, Who::User(1), &widened(), "", &id)
        .await
        .unwrap_err();
    // Its own reason: the CLI does not begin a sign-in that can never help.
    assert_eq!(
        refused(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::StepUpRequired,
            "step_up_missing".to_owned()
        )
    );
    let rec = s.store.get_apply(apply_id).await.unwrap().unwrap();
    assert_eq!(
        (rec.state, rec.abort_reason.as_str()),
        (ApplyState::Aborted, "step_up_missing")
    );
    assert_eq!(s.active().await, before);
}

// contract: API-013
#[tokio::test]
async fn api_013_recovery_of_a_non_widening_apply_needs_no_proof() {
    let s = based().await;
    let moved = with_agent(projects(&["sre"]), "sre", "a", "description: moved\n");
    let id = key();
    let apply_id = staged_without_proof(&s, &moved, &id).await;
    let handle = s.w.deps.services_handle().unwrap();
    assert_eq!(recover_staged(&handle).await.unwrap(), 1);
    let rec = s.store.get_apply(apply_id).await.unwrap().unwrap();
    assert_eq!(rec.state, ApplyState::Committed);
}

type Hook = Box<dyn Fn() + Send + Sync>;

/// The reference engine, whose `export` (called while an apply's artefacts are built, between the
/// proof's admission and the stage) runs a hook once one is set: the clock moves, or a human is
/// revoked, exactly there.
struct SlowExport {
    hook: Mutex<Option<Hook>>,
}

impl SlowExport {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            hook: Mutex::new(None),
        })
    }

    fn during_export(&self, f: impl Fn() + Send + Sync + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(f));
    }
}

impl PolicyEngine for SlowExport {
    fn id(&self) -> EngineId {
        ReferenceEngine.id()
    }
    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError> {
        ReferenceEngine.load(ir)
    }
    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict {
        ReferenceEngine.decide_tool_call(p, c)
    }
    fn decide_model_call(&self, p: &LoadedPolicy, c: &ModelCallContext) -> Verdict {
        ReferenceEngine.decide_model_call(p, c)
    }
    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError> {
        ReferenceEngine.load_authz(ir)
    }
    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict {
        ReferenceEngine.authorize(p, r)
    }
    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts {
        if let Some(hook) = self.hook.lock().unwrap().as_ref() {
            hook();
        }
        ReferenceEngine.export(p)
    }
}

// contract: API-013, AUTH-019
#[tokio::test]
async fn api_013_a_proof_that_expires_while_the_apply_is_prepared_is_refused() {
    // The proof is fresh when step 6b admits it; the artefacts are then built and the clock
    // passes its `valid_until`. The stage checks expiry against a reading taken just before it,
    // so the apply is refused and the proof stays unspent.
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_800_000_000_000)));
    let engine = SlowExport::new();
    let tweak = engine.clone();
    let s = sw_with(Some(clock.clone()), move |d| d.engine = tweak).await;
    grant_all(&s.w, 1);
    apply(&s.w, &bundle(&["a"]), "").await.unwrap();
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let moved = clock.clone();
    engine.during_export(move || moved.advance(Duration::from_hours(1)));
    let before = s.active().await;
    let st = apply_naming(&s, Who::User(1), &widened(), &p, &key())
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::PermissionDenied,
            ErrorCode::StepUpInvalid,
            "challenge_expired".to_owned()
        )
    );
    assert_eq!(s.active().await, before, "nothing was applied");
    assert!(
        s.row(&p).await.consumed_at.is_none(),
        "the proof is unspent"
    );
}

/// A pre-approval by user 1, applied by user 5, with `revoke` run while the artefacts are built.
async fn revoked_during_preparation(
    revoke: impl Fn(&Arc<fort_testkit::repos::FakeStore>, &Arc<crate::authz::test_support::FakeAuthz>)
    + Send
    + Sync
    + 'static,
) {
    let engine = SlowExport::new();
    let tweak = engine.clone();
    let s = sw_with(None, move |d| d.engine = tweak).await;
    grant_all(&s.w, 1);
    grant_all(&s.w, 5);
    apply(&s.w, &bundle(&["a"]), "").await.unwrap();
    let pre = proved(&s, Who::User(1), &widened(), Preapprove).await;
    let (store, authz) = (s.store.clone(), s.w.authz.clone());
    engine.during_export(move || revoke(&store, &authz));
    let before = s.active().await;
    let st = apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::PermissionDenied,
            ErrorCode::StepUpInvalid,
            "approver_revoked".to_owned()
        )
    );
    assert_eq!(s.active().await, before, "nothing was applied");
    assert!(
        s.row(&pre).await.consumed_at.is_none(),
        "the proof is unspent"
    );
}

// contract: API-013, RBAC-005
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_013_an_approver_unbound_while_the_apply_is_prepared_is_refused() {
    revoked_during_preparation(|_, authz| authz.grants.lock().unwrap().retain(|(n, _, _)| *n != 1))
        .await;
}

// contract: API-013, RBAC-005
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_013_an_approver_disabled_while_the_apply_is_prepared_is_refused() {
    revoked_during_preparation(|store, _| {
        let me = super::enforce::principal_of(1);
        let now = fort_core::Clock::now(&fort_core::SystemClock);
        let draft = crate::services::test_world::system_draft(now);
        // The engine runs on a blocking thread: drive the (in-memory) store from it.
        tokio::runtime::Handle::current()
            .block_on(store.set_disabled(&me, true, now, draft))
            .unwrap();
    })
    .await;
}
