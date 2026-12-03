//! `decide_and_grant` and `open` beyond the M01e suite: quorum, the approval's own limits, a
//! refusal after a valid challenge, and an approval row that does not match its agent.

use fort_core::approval::{
    Approval, ApprovalState, ChallengeState, Decision, GrantScope, StepUpVia,
};
use fort_core::ledger::payload::{
    ApprovalDecided, ApprovalDecisionRecorded, EntryBody, GrantCreated, StepUpRecord,
    StepUpRecordMethod,
};
use fort_core::ledger::{
    Actor, DecisionLayer, DecisionRecord, DecisionVerdict, LedgerDraft, StreamRef, Via,
};
use fort_core::mcp::GrantHash;
use fort_core::policy_ir::{ProjectName, StepUpRequirement};
use fort_core::{EngineId, OrgId, PrincipalId};
use fort_store::StoreError;
use fort_store::repos::{ApprovalRepo, GrantRepo, StepUpRepo};
use fort_store::types::{DecideRow, DecisionUnit};

use super::support::fixtures::{
    EXPIRY, World, agent_in, approval, at, challenge, deny_unit, draft, human_unit, probe_unit,
    user, world,
};
use super::support::{Harness, dump, outbox_kinds};

/// `grant_created` for the grant `u` carries.
fn grant_created(u: &DecisionUnit) -> LedgerDraft {
    let g = u.grant.as_ref().unwrap();
    let body = EntryBody::GrantCreated(GrantCreated {
        grant_id: g.id,
        approval_id: g.approval_id,
        scope: g.scope,
        max_uses: g.max_uses,
        expires_at: g.expires_at,
    });
    let stream = StreamRef::Agent(g.agent_id).id();
    LedgerDraft::new(stream, u.now, Actor::System {}, None, body).unwrap()
}

/// `principal` approves `a` with a run grant of 50 uses.
fn run_unit(a: &fort_core::approval::Approval, w: &World, p: PrincipalId, n: u128) -> DecisionUnit {
    let mut u = human_unit(a, w, p, None, n);
    u.scope = GrantScope::Run;
    let g = u.grant.as_mut().unwrap();
    (g.scope, g.max_uses, g.remaining_uses) = (GrantScope::Run, 50, 50);
    u.outbox = vec![draft(), grant_created(&u)];
    u
}

// contract: APR-002 (quorum of distinct approvers), APR-004, LED-017
#[tokio::test]
async fn quorum_keeps_one_scope_and_grant_created_needs_its_grant() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let mut a = approval(&w, 1, 4);
    a.required_approvals = 2;
    let _ = h.open(&a, &[]).await.unwrap();
    let (bob, carol) = (user(&h, 901, "bob").await, user(&h, 902, "carol").await);
    let kinds = outbox_kinds(&h).await.len();

    let mut once = human_unit(&a, &w, w.principal, None, 10);
    once.outbox = vec![draft(), grant_created(&once)];
    let recorded = Ok(DecideRow::Recorded { have: 1, need: 2 });
    assert_eq!(h.decide_and_grant(&once).await, recorded);
    // Below quorum no grant exists and nothing ends the approval: neither draft is written.
    assert!(outbox_kinds(&h).await[kinds..].is_empty());
    // Bob cannot widen Alice's `once` into a `run` grant: the first approve fixes the scope.
    let bob_run = run_unit(&a, &w, bob, 11);
    assert_eq!(
        h.decide_and_grant(&bob_run).await,
        Ok(DecideRow::ScopeMismatch)
    );
    let mut carol_once = human_unit(&a, &w, carol, None, 12);
    carol_once.outbox = vec![draft(), grant_created(&carol_once)];
    let grant = carol_once.grant.as_ref().unwrap().id;
    assert_eq!(
        h.decide_and_grant(&carol_once).await,
        Ok(DecideRow::Approved { grant })
    );
    let added = &outbox_kinds(&h).await[kinds..];
    assert_eq!(added, ["global_policy_cleared", "grant_created"]);
}

// contract: APR-005, APR-006 (the store re-checks what the approval allows; a refusal writes nothing)
#[tokio::test]
async fn decide_rechecks_widen_and_oidc_only() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let mut a = approval(&w, 1, 4);
    (a.widen_allowed, a.step_up) = (false, StepUpRequirement::Oidc);
    let _ = h.open(&a, &[]).await.unwrap();
    let before = dump(&h).await;
    let scope = Err(StoreError::Constraint("decision_scope"));
    let run = run_unit(&a, &w, w.principal, 10);
    assert_eq!(run.via, StepUpVia::Slack);
    assert_eq!(h.decide_and_grant(&run).await, scope);
    let slack = Err(StoreError::Constraint("decision_via"));
    assert_eq!(
        h.decide_and_grant(&human_unit(&a, &w, w.principal, None, 11))
            .await,
        slack
    );
    assert_eq!(dump(&h).await, before);
    // A deny needs no OIDC sign-in here (design/03 O4 is enforced by the book).
    let deny = deny_unit(&a, &w, w.principal, 12);
    assert_eq!(h.decide_and_grant(&deny).await, Ok(DecideRow::Denied));
}

// contract: APR-011, APR-006 (a refusal after a valid challenge restores it)
#[tokio::test]
async fn refused_decision_leaves_a_valid_challenge_waiting() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let mut a = approval(&w, 1, 4);
    a.required_approvals = 2;
    let _ = h.open(&a, &[]).await.unwrap();
    let first = human_unit(&a, &w, w.principal, None, 10);
    assert_eq!(
        h.decide_and_grant(&first).await,
        Ok(DecideRow::Recorded { have: 1, need: 2 })
    );
    let bob = user(&h, 901, "bob").await;
    let (mine, his) = (challenge(&a, w.principal, 20, 1), challenge(&a, bob, 21, 2));
    h.create(&mine, 3).await.unwrap();
    h.create(&his, 3).await.unwrap();
    let before = dump(&h).await;

    let again = human_unit(&a, &w, w.principal, Some((mine.id, 1)), 11);
    assert_eq!(
        h.decide_and_grant(&again).await,
        Ok(DecideRow::AlreadyDecided)
    );
    let mut replay = human_unit(&a, &w, bob, Some((his.id, 2)), 12);
    replay.step_up_ref.clone_from(&first.step_up_ref);
    let step_up = Err(StoreError::Constraint("approval_decisions_step_up"));
    assert_eq!(h.decide_and_grant(&replay).await, step_up);
    assert_eq!(dump(&h).await, before);
    for id in [mine.id, his.id] {
        let c = StepUpRepo::get(&h, id).await.unwrap().unwrap();
        assert_eq!((c.state, c.consumed_at), (ChallengeState::Waiting, None));
    }
    // The same challenge still completes Bob's real decision.
    let bobs = human_unit(&a, &w, bob, Some((his.id, 2)), 13);
    let grant = bobs.grant.as_ref().unwrap().id;
    assert_eq!(
        h.decide_and_grant(&bobs).await,
        Ok(DecideRow::Approved { grant })
    );
}

// contract: APR-001 (R71: the probe rules read the agent's project), ENF-008
#[tokio::test]
async fn open_checks_the_row_against_its_agent() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let (probe, _) = agent_in(&h, true, "probe", 300).await;
    let before = dump(&h).await;
    let mut spoofed = approval(&w, 1, 4);
    spoofed.project_id = probe.project_id;
    let project = Err(StoreError::Constraint("approvals_project"));
    assert_eq!(h.open(&spoofed, &[draft()]).await, project);
    let mut other_org = approval(&w, 2, 4);
    other_org.org_id = OrgId::new("other").unwrap();
    assert_eq!(
        h.open(&other_org, &[]).await,
        Err(StoreError::Constraint("approvals_org"))
    );
    let mut decided = approval(&w, 3, 4);
    (decided.state, decided.decided_at) = (ApprovalState::Denied, Some(at(EXPIRY - 1)));
    assert_eq!(
        h.open(&decided, &[]).await,
        Err(StoreError::Constraint("approvals_state"))
    );
    assert_eq!(dump(&h).await, before);
    assert_eq!(ApprovalRepo::get(&h, spoofed.id).await, Ok(None));

    // A challenge is created waiting, for its approval's exact call.
    let ok = approval(&w, 5, 4);
    let _ = h.open(&ok, &[]).await.unwrap();
    let mut wrong_call = challenge(&ok, w.principal, 21, 1);
    wrong_call.grant_hash = GrantHash::from_bytes([9; 32]);
    let hash = Err(StoreError::Constraint("step_up_challenges_grant_hash"));
    assert_eq!(h.create(&wrong_call, 3).await, hash);
    let mut done = challenge(&ok, w.principal, 22, 1);
    (done.state, done.consumed_at) = (ChallengeState::Completed, Some(at(EXPIRY - 1)));
    let state = Err(StoreError::Constraint("step_up_challenges_state"));
    assert_eq!(h.create(&done, 3).await, state);
}

/// The deciding principal of a Slack unit.
fn slack_actor(u: &DecisionUnit) -> Actor {
    Actor::Principal {
        principal_id: u.principal_id.unwrap(),
        via: Via::Slack,
        display: None,
    }
}

fn slack_step_up() -> StepUpRecord {
    StepUpRecord {
        local_credential_epoch: None,
        verified_at: None,
        method: StepUpRecordMethod::Slack,
        challenge_id: None,
        idp_iss: None,
        auth_time: None,
        slack_user_id: Some("U1".to_owned()),
    }
}

/// `approval_decided` allow for the approve `u` of `a`, as the book builds it.
fn decided(a: &Approval, u: &DecisionUnit) -> LedgerDraft {
    let g = u.grant.as_ref().unwrap();
    let decision = DecisionRecord {
        layer: DecisionLayer::FortApprovals,
        verdict: DecisionVerdict::Allow,
        reason_code: None,
        rule_ids: vec![],
        bundle_hash: a.bundle_hash,
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        call_hash: None,
        grant_hash: Some(a.grant_hash),
        approval_ids: vec![a.id],
        grant_ids: vec![g.id],
        signals: vec![],
    };
    let body = EntryBody::ApprovalDecided(ApprovalDecided {
        approval_id: a.id,
        decision: Decision::Approve,
        scope: Some(u.scope),
        grant_id: Some(g.id),
        grant_expires_at: Some(g.expires_at),
        comment: None,
        step_up: slack_step_up(),
    });
    let stream = StreamRef::Agent(a.agent_id).id();
    LedgerDraft::new(stream, u.now, slack_actor(u), Some(decision), body).unwrap()
}

/// `approval_decision_recorded` for the approve `u` of `a`.
fn recorded(a: &Approval, u: &DecisionUnit) -> LedgerDraft {
    let body = EntryBody::ApprovalDecisionRecorded(ApprovalDecisionRecorded {
        approval_id: a.id,
        decision: Decision::Approve,
        scope: u.scope,
        required_approvals: a.required_approvals,
        comment: None,
        step_up: slack_step_up(),
    });
    let stream = StreamRef::Agent(a.agent_id).id();
    LedgerDraft::new(stream, u.now, slack_actor(u), None, body).unwrap()
}

/// Person `p`'s approve of `a`, its unit carrying every draft a decision may write.
fn approve_all(a: &Approval, w: &World, p: PrincipalId, n: u128) -> DecisionUnit {
    let mut u = human_unit(a, w, p, None, n);
    u.outbox = vec![recorded(a, &u), decided(a, &u), grant_created(&u)];
    u
}

// contract: APR-006, LED-017 (the outbox kinds follow the outcome, in the decision's transaction)
#[tokio::test]
async fn apr_006_quorum_outbox_kinds() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let mut a = approval(&w, 1, 4);
    a.required_approvals = 2;
    let _ = h.open(&a, &[]).await.unwrap();
    let bob = user(&h, 901, "bob").await;
    let kinds = outbox_kinds(&h).await.len();

    let first = approve_all(&a, &w, w.principal, 10);
    let below = Ok(DecideRow::Recorded { have: 1, need: 2 });
    assert_eq!(h.decide_and_grant(&first).await, below);
    assert_eq!(
        outbox_kinds(&h).await[kinds..],
        ["approval_decision_recorded"]
    );
    let second = approve_all(&a, &w, bob, 11);
    let grant = second.grant.as_ref().unwrap().id;
    assert_eq!(
        h.decide_and_grant(&second).await,
        Ok(DecideRow::Approved { grant })
    );
    let at_quorum = &outbox_kinds(&h).await[kinds + 1..];
    assert_eq!(at_quorum, ["approval_decided", "grant_created"]);
    // The decision rows, the approval's state and the grant committed with those rows.
    let (row, decisions) = ApprovalRepo::get(&h, a.id).await.unwrap().unwrap();
    assert_eq!((row.state, decisions.len()), (ApprovalState::Approved, 2));
    assert_eq!(
        h.for_approval(a.id).await.unwrap().map(|g| g.id),
        Some(grant)
    );
}

// contract: LED-006 (no allow decision record below the quorum)
#[tokio::test]
async fn apr_006_no_allow_record_below_quorum() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let mut a = approval(&w, 1, 4);
    a.required_approvals = 3;
    let _ = h.open(&a, &[]).await.unwrap();
    let bob = user(&h, 901, "bob").await;
    let kinds = outbox_kinds(&h).await.len();
    // Each unit wrongly carries an `approval_decided` allow; neither reaches the quorum.
    for (p, n, have) in [(w.principal, 10, 1), (bob, 11, 2)] {
        let mut u = human_unit(&a, &w, p, None, n);
        u.outbox = vec![decided(&a, &u), grant_created(&u)];
        let row = Ok(DecideRow::Recorded { have, need: 3 });
        assert_eq!(h.decide_and_grant(&u).await, row);
    }
    assert!(outbox_kinds(&h).await[kinds..].is_empty());
    assert_eq!(h.for_approval(a.id).await, Ok(None));
}

// contract: APR-001 (R113: the probe's one decision only meets a quorum of one)
#[tokio::test]
async fn apr_001_probe_requires_single_quorum() {
    let h = Harness::new().await;
    let w = world(&h, true).await;
    assert_eq!(
        w.agent.project_name,
        ProjectName::new(ProjectName::PROBE).unwrap()
    );
    let mut a = approval(&w, 1, 4);
    a.required_approvals = 2;
    let _ = h.open(&a, &[]).await.unwrap();
    let before = dump(&h).await;
    assert_eq!(
        h.decide_and_grant(&probe_unit(&a, 10)).await,
        Ok(DecideRow::NotProbe)
    );
    assert_eq!(dump(&h).await, before);
}
