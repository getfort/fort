use std::time::Duration;

use fort_core::approval::{ApprovalState, Decision, GrantKey, GrantState, RefusalReason};
use fort_core::mcp::CanonicalCall;
use fort_core::{AgentId, Generation, GrantId};
use fort_store::repos::GrantRepo;

use fort_core::notify::ApprovalEvent;

use super::*;
use crate::book::{DecideOutcome, OpenOutcome};
use crate::test_world::World;

/// The rule every approval and grant here was opened under.
fn base() -> AskOptions {
    AskOptions {
        expiry: Duration::from_mins(30),
        allow_run_grant: true,
        summary: None,
        step_up: StepUpRequirement::Any,
        required_approvals: 1,
    }
}

/// The new active bundle: the same answer for every call.
struct Now(CurrentAskResult);

impl CurrentAsk for Now {
    fn ask_options(&self, _: AgentId, _: Generation, _: &CanonicalCall) -> CurrentAskResult {
        self.0.clone()
    }
}

fn ask(f: impl FnOnce(&mut AskOptions)) -> Now {
    let mut o = base();
    f(&mut o);
    Now(CurrentAskResult::Ask(o))
}

fn key(a: &Approval) -> GrantKey {
    GrantKey {
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
    }
}

/// A pending approval (call 1) and an approved one with a run grant (call 2), both under
/// [`base`].
struct Fixture {
    w: World,
    pending: Approval,
    granted: Approval,
    grant: GrantId,
}

async fn fixture() -> Fixture {
    let w = World::new().await;
    let p = w.user(1, Some(w.in_project())).await;
    let open = |call| {
        let mut req = w.ask(call, true, StepUpRequirement::Any);
        req.ttl = Some(Duration::from_mins(30));
        req
    };
    let mut ids = Vec::new();
    for call in [1, 2] {
        let OpenOutcome::Opened(id) = w.book.open_or_reuse(open(call), w.now()).await.unwrap()
        else {
            panic!("not opened");
        };
        ids.push((*w.book.pending.get(id).unwrap()).clone());
    }
    let (pending, granted) = (ids.remove(0), ids.remove(0));
    let input = w.slack(&granted, p, Decision::Approve, GrantScope::Run);
    let Ok(DecideOutcome::Approved { grant }) = w.book.decide(input).await else {
        panic!("not approved");
    };
    Fixture {
        w,
        pending,
        granted,
        grant,
    }
}

/// Asserts the rebase refused the pending approval and, when `grant` is set, revoked the grant,
/// in memory and in the store, with `policy_changed`.
/// The causes of the refusal and revocation entries in the outbox.
async fn ledgered_causes(f: &Fixture) -> Vec<RefusalReason> {
    let items = fort_store::repos::LedgerOutboxRepo::pending(&*f.w.store, 1000)
        .await
        .unwrap();
    items
        .iter()
        .filter_map(|i| match i.draft.body() {
            fort_core::ledger::payload::EntryBody::ApprovalRefused(p) => Some(p.cause),
            fort_core::ledger::payload::EntryBody::GrantRevoked(p) => Some(p.cause),
            _ => None,
        })
        .collect()
}

async fn assert_tightened(f: &Fixture, r: &RebaseReport, grant: bool) {
    // Ledgered: the store wrote the refusal (and revocation) entries with the cause.
    let want = if grant { 2 } else { 1 };
    assert_eq!(
        ledgered_causes(f).await,
        vec![RefusalReason::PolicyChanged; want]
    );
    assert_eq!(r.refused, [f.pending.id]);
    assert!(f.w.book.pending.get(f.pending.id).is_none());
    let (row, _) = f.w.stored(f.pending.id).await;
    assert_eq!(row.state, ApprovalState::Refused);
    assert_eq!(row.refusal_reason, Some(RefusalReason::PolicyChanged));
    assert_grant(f, r, grant).await;
}

/// The grant half of [`assert_tightened`].
async fn assert_grant(f: &Fixture, r: &RebaseReport, grant: bool) {
    let g = f.w.store.for_approval(f.granted.id).await.unwrap().unwrap();
    if grant {
        assert_eq!(r.revoked, [f.grant]);
        assert!(f.w.book.lookup_grant(&key(&f.granted), f.w.now()).is_none());
        assert_eq!(g.state, GrantState::Revoked);
        assert_eq!(g.revoked_reason, Some(RefusalReason::PolicyChanged));
    } else {
        assert!(r.revoked.is_empty());
        assert_eq!(g.state, GrantState::Active);
    }
}

// contract: APR-020
// contract: ENF-023
#[tokio::test]
async fn apr_020_rebase_tightening() {
    // (i) OIDC now required, (ii) run grants no longer allowed, (iv) now a deny, (v) now an allow.
    let tightened = [
        ask(|o| o.step_up = StepUpRequirement::Oidc),
        ask(|o| o.allow_run_grant = false),
        Now(CurrentAskResult::NoAsk),
        Now(CurrentAskResult::NoAsk),
    ];
    for now in tightened {
        let f = fixture().await;
        let r = f.w.book.rebase(&now, f.w.now()).await.unwrap();
        assert_tightened(&f, &r, true).await;
        // A decision racing the rebase finds nothing pending.
        let p = crate::test_world::principal(1);
        let late =
            f.w.slack(&f.pending, p, Decision::Approve, GrantScope::Once);
        assert!(matches!(
            f.w.book.decide(late).await,
            Err(BookError::NotPending(ApprovalState::Refused))
        ));
        let refused = ApprovalEvent::Refused {
            id: f.pending.id,
            reason: RefusalReason::PolicyChanged,
        };
        assert!(f.w.notes.0.lock().unwrap().contains(&refused));
    }
    // (iii) a 5 min expiry after 10 min: the pending approval would have expired; grants keep
    // their own lifetime.
    let f = fixture().await;
    f.w.clock.advance(Duration::from_mins(10));
    let shorter = ask(|o| o.expiry = Duration::from_mins(5));
    let r = f.w.book.rebase(&shorter, f.w.now()).await.unwrap();
    assert_tightened(&f, &r, false).await;
    // (vi) relaxed options or an unrelated change: nothing changes.
    for relaxed in [
        ask(|o| o.expiry = Duration::from_hours(2)),
        ask(|o| o.summary = Some("unrelated".to_owned())),
        Now(CurrentAskResult::Ask(base())),
    ] {
        let f = fixture().await;
        let r = f.w.book.rebase(&relaxed, f.w.now()).await.unwrap();
        assert_eq!(r, RebaseReport::default());
        assert!(f.w.book.pending.get(f.pending.id).is_some());
        assert!(f.w.book.lookup_grant(&key(&f.granted), f.w.now()).is_some());
    }
}

// contract: APR-020
#[tokio::test]
async fn apr_020_vii_grants_carry_their_step_up_for_the_gate() {
    // R83: between the swap to `step_up: oidc` and the rebase, the gate sees each grant's
    // approval was opened under `any` and does not use it; the rebase then revokes both.
    let f = fixture().await;
    let p = crate::test_world::principal(1);
    let OpenOutcome::Opened(id) =
        f.w.book
            .open_or_reuse(f.w.ask(3, true, StepUpRequirement::Any), f.w.now())
            .await
            .unwrap()
    else {
        panic!("not opened");
    };
    let once = (*f.w.book.pending.get(id).unwrap()).clone();
    let input = f.w.slack(&once, p, Decision::Approve, GrantScope::Once);
    assert!(f.w.book.decide(input).await.is_ok());
    for a in [&once, &f.granted] {
        let g = f.w.book.lookup_grant(&key(a), f.w.now()).unwrap();
        assert_eq!(g.step_up, StepUpRequirement::Any);
    }
    let oidc = ask(|o| o.step_up = StepUpRequirement::Oidc);
    let r = f.w.book.rebase(&oidc, f.w.now()).await.unwrap();
    assert_eq!(r.revoked.len(), 2);
    for a in [&once, &f.granted] {
        assert!(f.w.book.lookup_grant(&key(a), f.w.now()).is_none());
    }
}

// contract: APR-020
// contract: TRU-003
#[tokio::test]
async fn apr_020_viii_probe_grant_survives_an_apply() {
    let w = World::new().await;
    let d = w.book.take_probe_decider().unwrap();
    let (probe, bundle) = w.probe_agent().await;
    w.book.set_probe_project(Some(probe.project_id));
    let mut req = w.ask(5, true, StepUpRequirement::Any);
    req.project_id = probe.project_id;
    req.agent_id = probe.id;
    req.bundle_hash = bundle;
    req.opening_apply = None;
    req.origin.sandbox_id = fort_core::SandboxId::new("sbx-2").unwrap();
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    let a = (*w.book.pending.get(id).unwrap()).clone();
    assert!(w.book.decide_probe(&d, a.id, w.now()).await.is_ok());
    let r = w
        .book
        .rebase(&Now(CurrentAskResult::NotGoverned), w.now())
        .await
        .unwrap();
    assert_eq!(r, RebaseReport::default());
    assert!(w.book.lookup_grant(&key(&a), w.now()).is_some());
    // Outside the probe project, `NotGoverned` is no ask.
    w.book.set_probe_project(None);
    let r = w
        .book
        .rebase(&Now(CurrentAskResult::NotGoverned), w.now())
        .await
        .unwrap();
    assert_eq!(r.revoked.len(), 1);
}

// contract: APR-020
// contract: ENF-011
#[tokio::test]
async fn apr_020_store_failure_still_removes_and_retries() {
    let f = fixture().await;
    f.w.store.fail_next_write(fort_store::StoreError::Io);
    let r =
        f.w.book
            .rebase(&Now(CurrentAskResult::NoAsk), f.w.now())
            .await
            .unwrap();
    assert_eq!((r.refused.len(), r.revoked.len()), (1, 1));
    assert!(f.w.book.pending.get(f.pending.id).is_none());
    assert!(f.w.book.lookup_grant(&key(&f.granted), f.w.now()).is_none());
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if f.w.stored(f.pending.id).await.0.state == ApprovalState::Refused {
            return;
        }
    }
    panic!("the background retry never persisted the refusal");
}

// contract: ENF-011 (a book that is not rebuilt refuses with its own error, so the gate can
// tell it from every other failure)
#[tokio::test]
async fn rebase_waits_for_the_rebuild() {
    let f = fixture().await;
    f.w.book.set_ready(false);
    let got =
        f.w.book
            .rebase(&Now(CurrentAskResult::NoAsk), f.w.now())
            .await;
    assert!(matches!(got, Err(BookError::NotReady)));
}

/// A pending approval needing two, with one approve recorded (call 1), and the run grant of a
/// one-person approval (call 2).
async fn quorum_fixture() -> Fixture {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let mut req = w.ask(1, true, StepUpRequirement::Any);
    (req.ttl, req.required_approvals) = (Some(Duration::from_mins(30)), 2);
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    let pending = (*w.book.pending.get(id).unwrap()).clone();
    let input = w.slack(&pending, alice, Decision::Approve, GrantScope::Once);
    let recorded = DecideOutcome::Recorded { have: 1, need: 2 };
    assert_eq!(w.book.decide(input).await.unwrap(), recorded);
    let mut req = w.ask(2, true, StepUpRequirement::Any);
    req.ttl = Some(Duration::from_mins(30));
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    let granted = (*w.book.pending.get(id).unwrap()).clone();
    let input = w.slack(&granted, alice, Decision::Approve, GrantScope::Run);
    let Ok(DecideOutcome::Approved { grant }) = w.book.decide(input).await else {
        panic!("not approved");
    };
    Fixture {
        w,
        pending,
        granted,
        grant,
    }
}

// contract: APR-020
#[tokio::test]
async fn apr_020_rebase_quorum_raised() {
    // Two approvers now: the one-person grant is revoked; the approval already needs two.
    let f = quorum_fixture().await;
    let two = ask(|o| o.required_approvals = 2);
    let r = f.w.book.rebase(&two, f.w.now()).await.unwrap();
    assert!(r.refused.is_empty());
    assert!(f.w.book.pending.get(f.pending.id).is_some());
    assert_grant(&f, &r, true).await;
    // Three: both go.
    let f = quorum_fixture().await;
    let three = ask(|o| o.required_approvals = 3);
    let r = f.w.book.rebase(&three, f.w.now()).await.unwrap();
    assert_tightened(&f, &r, true).await;
    // A lower quorum relaxes, which changes nothing.
    let f = quorum_fixture().await;
    let r = f.w.book.rebase(&ask(|_| {}), f.w.now()).await.unwrap();
    assert_eq!(r, RebaseReport::default());
    assert!(f.w.book.pending.get(f.pending.id).is_some());
    assert_grant(&f, &r, false).await;
}
