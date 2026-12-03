use fort_core::approval::{Approval, ApprovalState, Decision, GrantKey, GrantScope, StepUpVia};
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{ActorRef, AgentRef, BundleHash};
use fort_store::repos::GrantRepo;

use super::*;
use crate::book::OpenOutcome;
use crate::test_world::World;

/// A probe run's approval for `call`, with the book told the probe project (R84).
async fn probe_approval(w: &World, agent: &AgentRef, bundle: BundleHash, call: u8) -> Approval {
    w.book.set_probe_project(Some(agent.project_id));
    let mut req = w.ask(call, true, StepUpRequirement::Any);
    req.project_id = agent.project_id;
    req.agent_id = agent.id;
    req.bundle_hash = bundle;
    req.opening_apply = None;
    req.origin.sandbox_id = fort_core::SandboxId::new("sbx-2").unwrap();
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    (*w.book.pending.get(id).unwrap()).clone()
}

// contract: TRU-003
// contract: APR-001
#[tokio::test]
async fn tru_003_probe_grant_scoped() {
    let w = World::new().await;
    // The decider exists once per book (its lack of a public constructor is the doc test on
    // `ProbeDecider`).
    let d = w.book.take_probe_decider().unwrap();
    assert!(w.book.take_probe_decider().is_none());
    let (probe, bundle) = w.probe_agent().await;
    // `decide_probe` on an approval outside the probe project: refused, nothing written.
    let ordinary = w.open(1, true, StepUpRequirement::Any).await;
    let refused = w.book.decide_probe(&d, ordinary.id, w.now()).await;
    assert!(matches!(
        refused,
        Err(BookError::Ineligible(Ineligibility::NotProbe))
    ));
    let (row, decisions) = w.stored(ordinary.id).await;
    assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
    // Told the wrong probe project, the book lets it through; the store's check by project
    // name refuses it (`DecideRow::NotProbe`), and nothing is written.
    w.book.set_probe_project(Some(ordinary.project_id));
    let refused = w.book.decide_probe(&d, ordinary.id, w.now()).await;
    assert!(matches!(
        refused,
        Err(BookError::Ineligible(Ineligibility::NotProbe))
    ));
    let (row, decisions) = w.stored(ordinary.id).await;
    assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
    assert!(w.store.for_approval(ordinary.id).await.unwrap().is_none());
    // A human decision on a probe approval: refused.
    let a = probe_approval(&w, &probe, bundle, 2).await;
    let human = w.user(1, Some(fort_core::identity::ProjectSet::All)).await;
    let input = w.slack(&a, human, Decision::Approve, GrantScope::Once);
    assert!(matches!(
        w.book.decide(input).await,
        Err(BookError::Ineligible(Ineligibility::ProbeOnly))
    ));
    // The probe decision: a run grant the gate's next lookup finds, recorded as `system`.
    let mut events = w.book.subscribe();
    let Ok(DecideOutcome::Approved { grant }) = w.book.decide_probe(&d, a.id, w.now()).await else {
        panic!("not approved");
    };
    let key = GrantKey {
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
    };
    let found = w.book.lookup_grant(&key, w.now()).unwrap();
    assert_eq!((found.id, found.scope), (grant, GrantScope::Run));
    let (row, decisions) = w.stored(a.id).await;
    assert_eq!(row.state, ApprovalState::Approved);
    let [rec] = decisions.as_slice() else {
        panic!("one decision")
    };
    assert_eq!(rec.decided_by, ActorRef::system());
    assert_eq!((rec.principal_id, rec.via), (None, StepUpVia::Probe));
    assert_eq!(rec.step_up_ref, format!("probe:{}:{}", a.project_id, a.id));
    let g = w.store.for_approval(a.id).await.unwrap().unwrap();
    assert_eq!(g.id, grant);
    // The notifier never sees the probe project (no Slack card), subscribers still do.
    let seen = ApprovalBook::next_event(&mut events).await;
    assert!(matches!(
        seen,
        Some(fort_core::notify::ApprovalEvent::Decided { approval, .. }) if approval.id == a.id
    ));
    let notes = w.notes.0.lock().unwrap();
    assert!(notes.iter().all(|ev| !matches!(
        ev,
        fort_core::notify::ApprovalEvent::Decided { approval, .. } if approval.id == a.id
    )));
}

// contract: TRU-003
#[tokio::test]
async fn decide_probe_runs_the_live_checks() {
    let w = World::new().await;
    let d = w.book.take_probe_decider().unwrap();
    let (probe, bundle) = w.probe_agent().await;
    // A probe rule without `allow_run_grant` cannot take the run grant.
    let mut req = w.ask(3, false, StepUpRequirement::Any);
    req.project_id = probe.project_id;
    req.agent_id = probe.id;
    req.bundle_hash = bundle;
    req.opening_apply = None;
    req.origin.sandbox_id = fort_core::SandboxId::new("sbx-2").unwrap();
    w.book.set_probe_project(Some(probe.project_id));
    let OpenOutcome::Opened(narrow) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    assert!(matches!(
        w.book.decide_probe(&d, narrow, w.now()).await,
        Err(BookError::Ineligible(Ineligibility::WidenNotAllowed))
    ));
    let a = probe_approval(&w, &probe, bundle, 4).await;
    w.stops.all.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        w.book.decide_probe(&d, a.id, w.now()).await,
        Err(BookError::Stopped)
    ));
    w.stops
        .all
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        {
            w.clock.advance(std::time::Duration::from_mins(16));
            w.book.decide_probe(&d, a.id, w.now()).await
        },
        Err(BookError::Expired)
    ));
    // Once the probe project is unloaded, the approval is an ordinary one: not the probe's.
    w.book.set_probe_project(None);
    assert!(matches!(
        w.book.decide_probe(&d, a.id, w.now()).await,
        Err(BookError::Ineligible(Ineligibility::NotProbe))
    ));
}

// contract: TRU-003
// contract: APR-001
#[tokio::test]
async fn tru_003_probe_single_approver() {
    let floor = fort_config::approvals::ApprovalsConfig {
        required_approvals: 2,
        ..fort_config::approvals::ApprovalsConfig::default()
    };
    let w = World::with(floor).await;
    let d = w.book.take_probe_decider().unwrap();
    let (probe, bundle) = w.probe_agent().await;
    // R113: under floor 2 a probe approval still needs one, so the probe can decide it.
    let a = probe_approval(&w, &probe, bundle, 1).await;
    assert_eq!(a.required_approvals, 1);
    let got = w.book.decide_probe(&d, a.id, w.now()).await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })), "{got:?}");
    // A probe-project approval that needs two is never the probe's: refused, nothing written.
    let mut two = a.clone();
    two.id = fort_core::ApprovalId::from_ulid(crate::test_world::fresh_ulid());
    two.grant_hash = fort_core::mcp::GrantHash::from_bytes([3; 32]);
    two.required_approvals = 2;
    let _ = fort_store::repos::ApprovalRepo::open(&*w.store, &two, &[])
        .await
        .unwrap();
    w.book
        .pending
        .insert_loaded(std::sync::Arc::new(two.clone()));
    let got = w.book.decide_probe(&d, two.id, w.now()).await;
    assert!(matches!(
        got,
        Err(BookError::Ineligible(Ineligibility::NotProbe))
    ));
    let (row, decisions) = w.stored(two.id).await;
    assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
}
