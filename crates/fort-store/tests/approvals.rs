//! M05c: the SQLite `ApprovalRepo`, `GrantRepo` and `StepUpRepo` (design/03 §2.3, design/15
//! §2.5.4): the M01e conformance suite, the crash-injection atomicity test, and the store side of
//! APR-001, APR-020 and ENF-008.
#![allow(
    clippy::disallowed_methods,
    reason = "tests seed other cards' tables and inject faults with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "h, w, a, u, g and c name the harness, world, approval, unit, grant and challenge as in the conformance suite"
)]

#[path = "approvals/decide.rs"]
mod decide;
#[path = "approvals/grants.rs"]
mod grants;
#[path = "approvals/reads.rs"]
mod reads;
#[path = "approvals/support/mod.rs"]
mod support;

use fort_core::approval::{
    ApprovalState, ChallengeState, Decision, GrantScope, GrantState, RefusalReason,
};
use fort_store::StoreError;
use fort_store::repos::{ApprovalRepo, GrantRepo, StepUpRepo};
use fort_store::types::{DecideRow, DecisionUnit, OpenRow};

use support::fixtures::{
    T0, approval, at, challenge, deny_unit, human_unit, probe_unit, user, world,
};
use support::{Harness, arm_crash, dump, install_crash, outbox_kinds};

// contract: conformance (engineering-standards §2), APR-011 (`decide_rechecks_challenge_binding`),
// ENF-008 (`enf_008_one_pending`), APR-001 (R71 probe cases)
#[tokio::test]
async fn conformance_approval_sqlite() {
    let outcome = fort_store::conformance::approvals::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

/// Fails the unit at each of its `writes` row writes in turn: every attempt is refused and leaves
/// the database exactly as it was; then the unit commits with exactly `writes` writes.
async fn crash_each_write(h: &Harness, u: &DecisionUnit, writes: i64, want: DecideRow) {
    let before = dump(h).await;
    for n in 1..=writes {
        arm_crash(h, n).await;
        let got = h.decide_and_grant(u).await;
        arm_crash(h, 0).await;
        assert!(got.is_err(), "crash at write {n}: got {got:?}");
        assert_eq!(
            dump(h).await,
            before,
            "crash at write {n} left a partial unit"
        );
    }
    arm_crash(h, writes + 1).await;
    assert_eq!(h.decide_and_grant(u).await, Ok(want));
    let left: i64 = sqlx::query_scalar("SELECT n FROM crash_at")
        .fetch_one(&h.raw)
        .await
        .unwrap();
    assert_eq!(left, 1, "the unit wrote a different number of rows");
    arm_crash(h, 0).await;
}

// contract: APR-006, LED-017
#[tokio::test]
async fn apr_006_crash_injection() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    install_crash(&h).await;

    // OIDC approve: challenge, decision, grant, approval state and two outbox rows.
    let a = approval(&w, 1, 4);
    let _ = h.open(&a, &[]).await.unwrap();
    let c = challenge(&a, w.principal, 20, 1);
    h.create(&c, 3).await.unwrap();
    let u = human_unit(&a, &w, w.principal, Some((c.id, 1)), 10);
    let grant = u.grant.as_ref().unwrap().id;
    crash_each_write(&h, &u, 6, DecideRow::Approved { grant }).await;
    let (row, decisions) = ApprovalRepo::get(&h, a.id).await.unwrap().unwrap();
    assert_eq!(
        (row.state, row.decided_at),
        (ApprovalState::Approved, Some(at(T0 + 10)))
    );
    assert_eq!(decisions.len(), 1);
    let g = h.for_approval(a.id).await.unwrap().unwrap();
    assert_eq!((g.id, g.state), (grant, GrantState::Active));
    let c = StepUpRepo::get(&h, c.id).await.unwrap().unwrap();
    assert_eq!(
        (c.state, c.consumed_at),
        (ChallengeState::Completed, Some(at(T0 + 10)))
    );
    // The seeded user's row, the challenge's step_up_started and the unit's two.
    assert_eq!(outbox_kinds(&h).await.len(), 4);

    // Deny: decision, approval state and two outbox rows; no grant.
    let b = approval(&w, 2, 5);
    let _ = h.open(&b, &[]).await.unwrap();
    crash_each_write(
        &h,
        &deny_unit(&b, &w, w.principal, 11),
        4,
        DecideRow::Denied,
    )
    .await;
    assert_eq!(h.for_approval(b.id).await.unwrap(), None);
}

// contract: APR-001 (store side of R71)
#[tokio::test]
async fn apr_001_probe_decision_store_checks() {
    // `via = probe` outside `fort-probe`.
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let a = approval(&w, 1, 4);
    let _ = h.open(&a, &[]).await.unwrap();
    let before = dump(&h).await;
    assert_eq!(
        h.decide_and_grant(&probe_unit(&a, 10)).await,
        Ok(DecideRow::NotProbe)
    );
    let mut with_principal = probe_unit(&a, 11);
    with_principal.principal_id = Some(w.principal);
    let actor = Err(StoreError::Constraint("decision_actor"));
    assert_eq!(h.decide_and_grant(&with_principal).await, actor);
    assert_eq!(dump(&h).await, before);

    // Any other `via` inside `fort-probe`, and a probe decision that is not approve and run.
    let p = Harness::new().await;
    let w = world(&p, true).await;
    let a = approval(&w, 1, 4);
    let _ = p.open(&a, &[]).await.unwrap();
    let before = dump(&p).await;
    let human = human_unit(&a, &w, w.principal, None, 10);
    assert_eq!(p.decide_and_grant(&human).await, Ok(DecideRow::ProbeOnly));
    let mut once = probe_unit(&a, 12);
    once.scope = GrantScope::Once;
    once.grant.as_mut().unwrap().scope = GrantScope::Once;
    assert_eq!(p.decide_and_grant(&once).await, Ok(DecideRow::NotProbe));
    assert_eq!(dump(&p).await, before);

    // The schema refuses a probe row with a principal, or a human row without one.
    let row = |via: &str, by: String, principal: Option<String>, step_up: &str| {
        sqlx::query(
            "INSERT INTO approval_decisions (id, approval_id, decided_by, principal_id, via, \
             step_up_ref, decision, grant_scope, decided_at) VALUES (?, ?, ?, ?, ?, ?, 'approve', 'run', 0)",
        )
        .bind(ulid::Ulid::generate().to_string())
        .bind(a.id.to_string())
        .bind(by)
        .bind(principal)
        .bind(via.to_owned())
        .bind(step_up.to_owned())
    };
    let alice = w.principal.to_string();
    let probe_with_principal = row("probe", "system".into(), Some(alice.clone()), "p1");
    assert!(probe_with_principal.execute(&p.raw).await.is_err());
    let probe_as_principal = row("probe", format!("principal:{alice}"), None, "p2");
    assert!(probe_as_principal.execute(&p.raw).await.is_err());
    let human_without = row("slack", "system".into(), None, "p3");
    assert!(human_without.execute(&p.raw).await.is_err());
}

// contract: ENF-008
#[tokio::test]
async fn enf_008_one_pending() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let first = approval(&w, 1, 4);
    assert_eq!(
        h.open(&first, &[support::fixtures::draft()]).await,
        Ok(OpenRow::Created)
    );
    let before = dump(&h).await;
    let again = approval(&w, 2, 4);
    let draft = support::fixtures::draft();
    assert_eq!(
        h.open(&again, &[draft]).await,
        Ok(OpenRow::Existing(first.id))
    );
    assert_eq!(dump(&h).await, before, "a second open wrote rows");
    // Once the first is decided, the same call may ask again.
    let deny = deny_unit(&first, &w, w.principal, 10);
    assert_eq!(h.decide_and_grant(&deny).await, Ok(DecideRow::Denied));
    assert_eq!(h.open(&again, &[]).await, Ok(OpenRow::Created));
}

/// Decides `u`, which must approve; the new grant.
async fn approve(h: &Harness, u: &DecisionUnit) -> fort_core::GrantId {
    match h.decide_and_grant(u).await {
        Ok(DecideRow::Approved { grant }) => grant,
        other => panic!("want an approval, got {other:?}"),
    }
}

// contract: APR-020 (store side), APR-006
#[tokio::test]
async fn apr_020_refuse_and_revoke_conditional() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let (pending, approved, denied, other) = (
        approval(&w, 1, 4),
        approval(&w, 2, 5),
        approval(&w, 3, 6),
        approval(&w, 4, 7),
    );
    for a in [&pending, &approved, &denied, &other] {
        let _ = h.open(a, &[]).await.unwrap();
    }
    let g_approved = approve(&h, &human_unit(&approved, &w, w.principal, None, 10)).await;
    let g_other = approve(&h, &human_unit(&other, &w, w.principal, None, 11)).await;
    let deny = deny_unit(&denied, &w, w.principal, 12);
    assert_eq!(h.decide_and_grant(&deny).await, Ok(DecideRow::Denied));
    let kinds = outbox_kinds(&h).await.len();

    // The listed grant, and the grant of an approval approved meanwhile; only live rows change.
    let listed = [pending.id, approved.id, denied.id];
    let r = RefusalReason::PolicyChanged;
    let out = h
        .refuse_and_revoke(&listed, &[g_other], r, at(T0 + 20))
        .await;
    assert_eq!(out, Ok((vec![pending.id], vec![g_other, g_approved])));
    let added = &outbox_kinds(&h).await[kinds..];
    assert_eq!(
        added,
        ["approval_refused", "grant_revoked", "grant_revoked"]
    );
    let row = ApprovalRepo::get(&h, pending.id).await.unwrap().unwrap().0;
    assert_eq!(
        (row.state, row.refusal_reason),
        (ApprovalState::Refused, Some(r))
    );
    let row = ApprovalRepo::get(&h, denied.id).await.unwrap().unwrap().0;
    assert_eq!(
        (row.state, row.refusal_reason),
        (ApprovalState::Denied, None)
    );
    let g = h.for_approval(approved.id).await.unwrap().unwrap();
    assert_eq!((g.state, g.revoked_reason), (GrantState::Revoked, Some(r)));

    // Again: everything is final, so nothing changes and nothing is reported.
    let before = dump(&h).await;
    let again = h
        .refuse_and_revoke(&listed, &[g_other], r, at(T0 + 30))
        .await;
    assert_eq!(again, Ok((vec![], vec![])));
    assert_eq!(dump(&h).await, before);

    // One transaction: a failure at the outbox write keeps the approval pending.
    let late = approval(&w, 5, 8);
    let _ = h.open(&late, &[]).await.unwrap();
    install_crash(&h).await;
    let before = dump(&h).await;
    arm_crash(&h, 2).await; // the approval's row, then its outbox row
    assert!(
        h.refuse_and_revoke(&[late.id], &[], r, at(T0 + 40))
            .await
            .is_err()
    );
    arm_crash(&h, 0).await;
    assert_eq!(dump(&h).await, before);
}

/// One way to spoil a decision's grant.
type Spoil = (&'static str, fn(&mut DecisionUnit));

const SPOILED: [Spoil; 6] = [
    ("once grant usable twice", |u| {
        let g = u.grant.as_mut().unwrap();
        (g.max_uses, g.remaining_uses) = (2, 2);
    }),
    ("no use left", |u| {
        u.grant.as_mut().unwrap().remaining_uses = 0;
    }),
    ("expires when created", |u| {
        let g = u.grant.as_mut().unwrap();
        g.expires_at = g.created_at;
    }),
    ("not active", |u| {
        u.grant.as_mut().unwrap().state = GrantState::Exhausted;
    }),
    ("already used", |u| {
        u.grant.as_mut().unwrap().last_used_at = Some(at(T0));
    }),
    ("revoked", |u| {
        u.grant.as_mut().unwrap().revoked_reason = Some(RefusalReason::Superseded);
    }),
];

// contract: APR-004, APR-015 (store side: a decision's grant is fresh), APR-006
#[tokio::test]
async fn apr_004_decision_grant_is_fresh() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let a = approval(&w, 1, 4);
    let _ = h.open(&a, &[]).await.unwrap();
    let before = dump(&h).await;
    let check = Err(StoreError::Constraint("grants_check"));
    for (n, (what, spoil)) in (20..).zip(SPOILED) {
        let mut u = human_unit(&a, &w, w.principal, None, n);
        spoil(&mut u);
        assert_eq!(h.decide_and_grant(&u).await, check, "{what}");
        assert_eq!(dump(&h).await, before, "{what}");
    }
}

// contract: APR-006 (a refused unit writes nothing)
#[tokio::test]
async fn decide_refuses_malformed_units() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let a = approval(&w, 1, 4);
    let _ = h.open(&a, &[]).await.unwrap();
    let before = dump(&h).await;
    let mut run_deny = deny_unit(&a, &w, w.principal, 30);
    run_deny.scope = GrantScope::Run;
    let grant = Err(StoreError::Constraint("decision_grant"));
    assert_eq!(h.decide_and_grant(&run_deny).await, grant);
    let mut no_ref = human_unit(&a, &w, w.principal, None, 31);
    no_ref.step_up_ref.clear();
    let step_up = Err(StoreError::Constraint("approval_decisions_step_up"));
    assert_eq!(h.decide_and_grant(&no_ref).await, step_up);
    let mut long = human_unit(&a, &w, w.principal, None, 32);
    long.comment = Some("x".repeat(513));
    let comment = Err(StoreError::Constraint("approval_decisions_comment"));
    assert_eq!(h.decide_and_grant(&long).await, comment);
    let nobody = fort_core::PrincipalId::from_ulid(support::fixtures::ulid(77));
    let principal = Err(StoreError::Constraint("approval_decisions_principal"));
    assert_eq!(
        h.decide_and_grant(&deny_unit(&a, &w, nobody, 33)).await,
        principal
    );
    assert_eq!(dump(&h).await, before);
    // A comment of exactly 512 characters, of any width, is kept.
    let bob = user(&h, 901, "bob").await;
    let mut wide = deny_unit(&a, &w, bob, 34);
    wide.comment = Some("é".repeat(512));
    assert_eq!(h.decide_and_grant(&wide).await, Ok(DecideRow::Denied));
    let decisions = ApprovalRepo::get(&h, a.id).await.unwrap().unwrap().1;
    assert_eq!(decisions[0].comment, wide.comment);
    assert_eq!(decisions[0].decision, Decision::Deny);
}

// contract: LED-017
#[tokio::test]
async fn step_up_expire_due_is_one_transaction() {
    // Three due challenges; the fourth row write (challenge 2's outbox row, after challenge 1's
    // update and outbox row and challenge 2's update) fails: the whole batch is unchanged.
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let a = approval(&w, 1, 4);
    let _ = h.open(&a, &[]).await.unwrap();
    let due: Vec<_> = (40..43)
        .map(|n| {
            let mut c = challenge(&a, w.principal, n, 9);
            c.expires_at = at(T0 + 1_000);
            c
        })
        .collect();
    for c in &due {
        StepUpRepo::create(&h, c, 10).await.unwrap();
    }
    install_crash(&h).await;
    let before = dump(&h).await;
    let kinds = outbox_kinds(&h).await;
    arm_crash(&h, 4).await;
    assert!(
        StepUpRepo::expire_due(&h, at(T0 + 2_000), 10)
            .await
            .is_err()
    );
    arm_crash(&h, 0).await;
    assert_eq!(dump(&h).await, before, "a partial batch was written");
    let ended = StepUpRepo::expire_due(&h, at(T0 + 2_000), 10)
        .await
        .unwrap();
    assert_eq!(ended, due.iter().map(|c| c.id).collect::<Vec<_>>());
    let mut added = outbox_kinds(&h).await;
    added.drain(..kinds.len());
    assert_eq!(added, ["step_up_failed"; 3]);
    for c in &due {
        let got = StepUpRepo::get(&h, c.id).await.unwrap().unwrap();
        assert_eq!(got.state, ChallengeState::Failed);
    }
}
