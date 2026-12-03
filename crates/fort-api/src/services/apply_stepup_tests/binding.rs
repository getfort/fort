//! An approval's proof cannot apply, and an apply's proof cannot decide an approval.
#![allow(
    clippy::many_single_char_names,
    reason = "s, r, w, a, c name the world, row, approval world, approval and challenge as in the other API tests"
)]

use fort_core::approval::{Decision, GrantScope};
use fort_core::mcp::GrantHash;
use fort_core::stepup::{StepUpBinding, StepUpProof};
use fort_core::{ApprovalId, Clock, SystemClock};
use fort_proto::v1::ApplyStepUpPurpose::Apply;
use fort_store::StoreError;
use fort_store::repos::ApplyStepUpRepo;
use fort_warden_approvals::{BookError, DecisionInput};

use super::{Who, based, widened};
use crate::services::approval_tests::fakes::proof;
use crate::services::approval_tests::support::World as ApprovalWorld;

// contract: AUTH-019
#[tokio::test]
async fn auth_019_approval_proof_cannot_apply_and_back() {
    let now = SystemClock.now();
    // An approval's proof (a `StepUpBinding` digest over an approval) is refused by an apply row.
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let row = s.row(&r.challenge_id).await;
    let approval_digest = StepUpBinding {
        approval_id: ApprovalId::from_ulid(row.id.ulid()),
        grant_hash: GrantHash::from_bytes([1; 32]),
        decision: Decision::Approve,
        grant_scope: GrantScope::Once,
        principal: row.principal_id,
    }
    .digest();
    let foreign = proof(&s.idp.last(), approval_digest, now);
    let done = s
        .store
        .complete(row.id, &foreign, std::time::Duration::from_mins(5), now)
        .await;
    assert_eq!(done.err(), Some(StoreError::Constraint("binding_mismatch")));
    assert_eq!(
        s.row(&r.challenge_id).await.state,
        fort_core::approval::ChallengeState::Waiting
    );

    // An apply's proof is refused by the approval book: its binding is not the approval's.
    let w = ApprovalWorld::new().await;
    w.grant(1, fort_core::identity::Permission::ApprovalsDecide, 0);
    let a = w.open(0).await;
    let c = w.begin_once(1, a).await;
    let apply_proof: StepUpProof = proof(&w.idp.last(), row.binding_digest, now);
    let input = DecisionInput {
        approval_id: a,
        decision: c.decision,
        scope: c.scope,
        comment: None,
        proof: apply_proof,
        expected: c.binding_digest,
        now,
    };
    assert!(matches!(
        w.book.decide(input).await,
        Err(BookError::BindingMismatch | BookError::Ineligible(_))
    ));
}
