//! M05c: `ledger_outbox` (LED-017): a unit's facts are written in its own transaction or not at
//! all, ids only grow, and the drain side (`LedgerOutboxRepo`) passes the M01e suite.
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

#[path = "approvals/support/mod.rs"]
mod support;

use fort_core::approval::RefusalReason;
use fort_store::StoreError;
use fort_store::repos::{ApprovalRepo, LedgerOutboxRepo};
use fort_store::types::{DecideRow, OpenRow};

use support::fixtures::{T0, approval, at, draft, draft_at, human_unit, world};
use support::{Harness, arm_crash, dump, install_crash, outbox_kinds};

// contract: conformance (engineering-standards §2), LED-017
#[tokio::test]
async fn conformance_outbox_sqlite() {
    let outcome = fort_store::conformance::outbox::run(async || Harness::new().await).await;
    assert_eq!(outcome, Ok(()));
}

// contract: LED-017, APR-006
#[tokio::test]
async fn led_017_outbox_row_in_same_tx() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let before = h.pending(500).await.unwrap();

    // Committed with its unit, exactly as written.
    let a = approval(&w, 1, 4);
    let drafts = [draft_at(T0 + 1), draft_at(T0 + 2)];
    assert_eq!(h.open(&a, &drafts).await, Ok(OpenRow::Created));
    let items = h.pending(500).await.unwrap();
    let added: Vec<_> = items[before.len()..]
        .iter()
        .map(|i| (i.draft.clone(), i.created_at))
        .collect();
    assert_eq!(
        added,
        [
            (drafts[0].clone(), at(T0 + 1)),
            (drafts[1].clone(), at(T0 + 2))
        ]
    );

    // A unit that fails writes none of its rows.
    let mut orphan = approval(&w, 2, 5);
    orphan.agent_id = fort_core::AgentId::from_ulid(support::fixtures::ulid(77));
    let refused = Err(StoreError::Constraint("approvals_agent"));
    assert_eq!(h.open(&orphan, &[draft()]).await, refused);
    // A refused decision writes none of its rows either.
    let mut moved = human_unit(&a, &w, w.principal, None, 10);
    moved.expected_policy_apply = None;
    assert_eq!(
        h.decide_and_grant(&moved).await,
        Ok(DecideRow::PolicyApplyMoved)
    );
    assert_eq!(h.pending(500).await.unwrap(), items);

    // A failure at the outbox write undoes the approval it belonged to.
    install_crash(&h).await;
    let snapshot = dump(&h).await;
    let late = approval(&w, 3, 6);
    arm_crash(&h, 2).await; // the approval row, then its first outbox row
    assert!(h.open(&late, &[draft()]).await.is_err());
    arm_crash(&h, 0).await;
    assert_eq!(dump(&h).await, snapshot);
    assert_eq!(ApprovalRepo::get(&h, late.id).await, Ok(None));

    // The store's own facts are in the refusing transaction too.
    let kinds = outbox_kinds(&h).await.len();
    let refused = h
        .refuse_for_agent(w.agent.id, None, RefusalReason::AgentRemoved, at(T0 + 5))
        .await;
    assert_eq!(refused, Ok(vec![a.id]));
    assert_eq!(&outbox_kinds(&h).await[kinds..], ["approval_refused"]);
}

// contract: LED-017 (`outbox_ids_monotonic`)
#[tokio::test]
async fn outbox_ids_monotonic() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    // The clock moves back 10 s between units, and the earlier rows are drained in between.
    let mut seen = vec![];
    for (n, ts) in [(1u8, T0), (2, T0 - 10_000), (3, T0 - 20_000)] {
        let drained: Vec<_> = h.pending(500).await.unwrap().iter().map(|i| i.id).collect();
        h.delete(&drained).await.unwrap();
        let a = approval(&w, u128::from(n), n + 3);
        let _ = h.open(&a, &[draft_at(ts), draft_at(ts)]).await.unwrap();
        seen.extend(h.pending(500).await.unwrap().iter().map(|i| i.id));
    }
    assert_eq!(seen.len(), 6);
    assert!(
        seen.windows(2).all(|p| p[0] < p[1]),
        "ids not strictly increasing: {seen:?}"
    );
}

// contract: LED-017 (`outbox_ids_monotonic`, after a restart: design/15 §3.1 step 7)
#[tokio::test]
async fn outbox_ids_stay_above_rows_left_by_an_earlier_process() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    // A row an earlier run wrote an hour ahead of this process's clock, still undrained.
    let mut conn = h.raw.acquire().await.unwrap();
    support::outbox_row(&mut conn, &draft_at(T0 + 3_600_000))
        .await
        .unwrap();
    drop(conn);
    let left = h.pending(500).await.unwrap().last().unwrap().id;
    let a = approval(&w, 1, 4);
    let _ = h.open(&a, &[draft_at(T0), draft_at(T0)]).await.unwrap();
    let ids: Vec<_> = h.pending(500).await.unwrap().iter().map(|i| i.id).collect();
    let new = &ids[ids.len() - 2..];
    assert!(
        new.iter().all(|id| *id > left),
        "{new:?} not above {left:?}"
    );
    assert!(new[0] < new[1]);
}
