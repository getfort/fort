//! The test world's proofs go through the real check (API-013): with `auto_proof` on a widening
//! apply commits and `bundle_applied` records the proof that was spent; with it off the same
//! request is refused. And with no step-up repo wired, a widening apply is refused for good.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use fort_config::DaemonConfig;
use fort_core::ledger::payload::EntryBody;
use fort_proto::v1::ErrorCode;
use fort_store::repos::LedgerOutboxRepo;
use fort_testkit::repos::FakeStore;
use tonic::Code;

use crate::services::apply_tests::{admin, apply, bundle, grant_all, parts};
use crate::services::test_world::world_build_with;

// contract: API-013
#[tokio::test]
async fn api_013_test_world_proofs_are_real() {
    let w = admin();
    // On: a widening apply commits, and the ledger says a step-up authorised it.
    apply(&w, &bundle(&["a1"]), "").await.unwrap();
    let rows = LedgerOutboxRepo::pending(&*w.store, 1_000).await.unwrap();
    let by = rows
        .iter()
        .find_map(|i| match i.draft.body() {
            EntryBody::BundleApplied(b) => b.authorised_by().cloned(),
            _ => None,
        })
        .expect("bundle_applied carries the proof");
    assert_eq!(by.kind.as_str(), "step_up");
    // Off: the same request is refused for want of a proof.
    w.auto_proof.store(false, Ordering::SeqCst);
    let st = apply(&w, &bundle(&["a1", "a2"]), "").await.unwrap_err();
    assert_eq!(
        parts(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::StepUpRequired,
            String::new()
        )
    );
}

// contract: API-013
#[tokio::test]
async fn api_013_no_step_up_repo_refuses_a_widening_apply() {
    let w = world_build_with(
        Arc::new(FakeStore::new()),
        DaemonConfig::default(),
        None,
        |_| {},
        |deps| deps.apply_step_ups = None,
    );
    grant_all(&w, 1);
    w.auto_proof.store(false, Ordering::SeqCst);
    let st = apply(&w, &bundle(&["a1"]), "").await.unwrap_err();
    assert_eq!(
        parts(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::StepUpRequired,
            "step_up_unavailable".to_owned()
        )
    );
}
