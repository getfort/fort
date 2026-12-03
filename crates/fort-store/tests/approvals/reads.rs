//! `ApprovalRepo` reads: rows round-trip, the start-up loads, keyset paging and the Slack card.

use fort_core::OrgId;
use fort_core::approval::{ApprovalState, GrantKey, SlackRef};
use fort_core::policy_ir::{RuleId, StepUpRequirement};
use fort_store::StoreError;
use fort_store::repos::ApprovalRepo;
use fort_store::types::{ApprovalFilter, DecideRow, Page, PageToken};

use super::support::Harness;
use super::support::fixtures::{T0, approval, at, deny_unit, ulid, world};

#[tokio::test]
async fn approval_rows_round_trip() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let mut a = approval(&w, 1, 4);
    a.rule_ids = vec![RuleId::new("proj/agents/worker#restart").unwrap()];
    (a.required_approvals, a.widen_allowed, a.step_up) = (2, false, StepUpRequirement::Oidc);
    let _ = h.open(&a, &[]).await.unwrap();
    assert_eq!(
        ApprovalRepo::get(&h, a.id).await,
        Ok(Some((a.clone(), vec![])))
    );
    assert_eq!(h.load_pending().await, Ok(vec![a.clone()]));

    let slack = SlackRef {
        channel_id: "C1".to_owned(),
        message_ts: "1700000000.000100".to_owned(),
        card_nonce: [3; 16],
    };
    h.set_slack_ref(a.id, &slack).await.unwrap();
    let row = ApprovalRepo::get(&h, a.id).await.unwrap().unwrap().0;
    assert_eq!(row.slack, Some(slack.clone()));
    let unknown = fort_core::ApprovalId::from_ulid(ulid(99));
    assert_eq!(
        h.set_slack_ref(unknown, &slack).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(ApprovalRepo::get(&h, unknown).await, Ok(None));
}

#[tokio::test]
async fn declined_and_listed() {
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let mut all = vec![];
    for n in 1..=3u8 {
        let mut a = approval(&w, u128::from(n), n + 3);
        a.requested_at = at(T0 + i64::from(n));
        let _ = h.open(&a, &[]).await.unwrap();
        all.push(a);
    }
    let denied = &all[1];
    let deny = deny_unit(denied, &w, w.principal, 10);
    assert_eq!(h.decide_and_grant(&deny).await, Ok(DecideRow::Denied));
    let key = GrantKey {
        agent_id: denied.agent_id,
        generation: denied.generation,
        grant_hash: denied.grant_hash,
    };
    let want = vec![(key, denied.id, deny.now)];
    assert_eq!(h.load_declined_since(deny.now).await, Ok(want));
    assert_eq!(
        h.load_declined_since(at(deny.now.as_millis() + 1)).await,
        Ok(vec![])
    );

    // Newest first, two per page.
    let f = ApprovalFilter {
        org: OrgId::default(),
        project: Some(w.agent.project_id),
        agent: Some(w.agent.id),
        state: None,
    };
    let first = h.list(&f, Page::first(2)).await.unwrap();
    let ids: Vec<_> = first.items.iter().map(|a| a.id).collect();
    assert_eq!(ids, [all[2].id, all[1].id]);
    let page = Page {
        limit: 2,
        after: first.next,
    };
    let second = h.list(&f, page).await.unwrap();
    let ids: Vec<_> = second.items.iter().map(|a| a.id).collect();
    assert_eq!((ids, second.next), (vec![all[0].id], None));
    let pending = ApprovalFilter {
        state: Some(ApprovalState::Pending),
        ..f.clone()
    };
    assert_eq!(
        h.list(&pending, Page::first(10)).await.unwrap().items.len(),
        2
    );
    let bad = Page {
        limit: 2,
        after: Some(PageToken::from_wire("nope")),
    };
    assert_eq!(
        h.list(&f, bad).await.map(|p| p.items.len()),
        Err(StoreError::Constraint("page_token"))
    );
}

#[tokio::test]
async fn get_refuses_a_decision_without_its_order() {
    // contract: ENF-011 (a NULL `seq` is corrupt, never order 0; migration 0006 leaves none)
    let h = Harness::new().await;
    let w = world(&h, false).await;
    let a = approval(&w, 1, 4);
    let _ = h.open(&a, &[]).await.unwrap();
    let deny = deny_unit(&a, &w, w.principal, 10);
    assert_eq!(h.decide_and_grant(&deny).await, Ok(DecideRow::Denied));
    assert!(ApprovalRepo::get(&h, a.id).await.unwrap().is_some());
    sqlx::query("UPDATE approval_decisions SET seq = NULL")
        .execute(&h.raw)
        .await
        .unwrap();
    assert_eq!(ApprovalRepo::get(&h, a.id).await, Err(StoreError::Corrupt));
}
