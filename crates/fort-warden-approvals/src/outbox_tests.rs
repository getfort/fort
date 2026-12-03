use fort_core::approval::{ApprovalDecisionRecord, Decision, GrantScope};
use fort_core::ledger::payload::EntryKind;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{ActorRef, EngineId};

use super::*;
use crate::test_world::World;

fn engine() -> EngineId {
    EngineId::new("cedar@4.14.0").unwrap()
}

#[tokio::test]
async fn decided_drafts_name_the_confirming_step_up() {
    let w = World::new().await;
    let a = w.open(1, true, StepUpRequirement::Any).await;
    let p = w.user(1, None).await;
    let input = w.slack(&a, p, Decision::Approve, GrantScope::Once);
    let rec = ApprovalDecisionRecord::human(
        &a,
        &input.proof,
        Decision::Approve,
        GrantScope::Once,
        None,
        w.now(),
    )
    .unwrap();
    let d = decided_draft(&a, engine(), &rec, Some(&input.proof), None).unwrap();
    assert_eq!(d.kind(), EntryKind::ApprovalDecided);
    assert!(matches!(
        d.actor(),
        Actor::Principal {
            via: Via::Slack,
            ..
        }
    ));
    let EntryBody::ApprovalDecided(body) = d.body() else {
        panic!("kind")
    };
    assert_eq!(body.step_up.method, StepUpRecordMethod::Slack);
    assert_eq!(body.step_up.slack_user_id.as_deref(), Some("U0123"));
    let oidc = w.oidc(&a, p, Decision::Approve, GrantScope::Once).await;
    let rec = ApprovalDecisionRecord::human(
        &a,
        &oidc.proof,
        Decision::Approve,
        GrantScope::Once,
        None,
        w.now(),
    )
    .unwrap();
    let d = decided_draft(&a, engine(), &rec, Some(&oidc.proof), None).unwrap();
    let EntryBody::ApprovalDecided(body) = d.body() else {
        panic!("kind")
    };
    assert_eq!(body.step_up.method, StepUpRecordMethod::OidcDevice);
    assert_eq!(body.step_up.challenge_id, oidc.proof.challenge);
    // The probe's decision is the system's; a human record without its proof is refused.
    let probe = ApprovalDecisionRecord::probe(a.id, "run", w.now()).unwrap();
    let d = decided_draft(&a, engine(), &probe, None, None).unwrap();
    assert_eq!(*d.actor(), Actor::System {});
    let EntryBody::ApprovalDecided(body) = d.body() else {
        panic!("kind")
    };
    assert_eq!(body.step_up.method, StepUpRecordMethod::Probe);
    assert!(matches!(
        decided_draft(&a, engine(), &rec, None, None),
        Err(BookError::Internal)
    ));
    assert_eq!(rec.decided_by, ActorRef::principal(p));
}

// contract: APR-018
#[test]
fn clock_anomalies_are_system_entries() {
    let c = clock_anomaly(-12_000, 2, 3).unwrap();
    assert_eq!(c.direction, ClockDirection::Backwards);
    assert_eq!((c.refused_approvals, c.revoked_grants), (2, 3));
    assert_eq!(
        clock_anomaly(i64::MAX, 0, 0).unwrap().drift_ms.get(),
        I53::MAX
    );
    let rec = clock_record(c, TimestampMs::from_millis(1)).unwrap();
    assert_eq!(rec.body().kind(), EntryKind::ClockAnomaly);
}
