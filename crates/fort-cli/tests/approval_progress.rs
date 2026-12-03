//! Two-person approvals in `fort approval …` (design/03 §3.15; APR-025): `get`, `list` and
//! `watch` say how many approvals are recorded of how many are needed and by whom; a voided
//! approve is shown as no longer counting, never as an approver; `approve` says what is left.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use fort_proto::v1::{
    Approval, ApprovalState, BeginDecisionResponse, ChallengeState, Decision, DecisionView,
    GetChallengeResponse, GrantScope, PrincipalRef,
};
use support::{Fake, config_dir, run};

const AGENT: &str = "01JB8Z5Q3W4X6Y7Z8A9BAGENTA";

fn by(name: &str, voided: Option<&str>) -> DecisionView {
    DecisionView {
        principal: Some(PrincipalRef {
            id: format!("01JB8Z5Q3W4X6Y7Z8A9B{name}"),
            display: name.into(),
            ..PrincipalRef::default()
        }),
        via: "slack".into(),
        decision: Decision::Approve.into(),
        scope: GrantScope::Once.into(),
        voided: voided.is_some(),
        void_reason: voided.unwrap_or_default().into(),
        ..DecisionView::default()
    }
}

/// An approval needing `need` approvers, with these decisions recorded.
fn approval(need: u32, decisions: Vec<DecisionView>) -> Approval {
    let counted = decisions.iter().filter(|d| !d.voided).count();
    Approval {
        id: "A1".into(),
        agent_id: AGENT.into(),
        agent_name: "sre-agent".into(),
        state: ApprovalState::Pending.into(),
        tool_server: "ops".into(),
        tool: "restart_deployment".into(),
        required_approvals: need,
        approvals_counted: u32::try_from(counted).unwrap(),
        decisions,
        ..Approval::default()
    }
}

async fn shown(cfg: &std::path::Path, fake: &Fake, a: Approval) -> String {
    fake.adm(|x| x.approvals = vec![a]);
    let r = run(cfg, "approval get A1 -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    r.out
}

#[tokio::test]
async fn apr_025_progress_shown() {
    // contract: APR-025
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let out = shown(&cfg, &fake, approval(2, vec![])).await;
    assert!(out.contains("approvals  0/2\n"), "{out}");

    let out = shown(&cfg, &fake, approval(2, vec![by("Alice", None)])).await;
    assert!(out.contains("approvals  1/2 (Alice)\n"), "{out}");

    let mut done = approval(2, vec![by("Alice", None), by("Bob", None)]);
    done.state = ApprovalState::Approved.into();
    let out = shown(&cfg, &fake, done).await;
    assert!(out.contains("approvals  2/2 (Alice, Bob)\n"), "{out}");

    // Every row of `list` carries the count.
    fake.adm(|x| x.approvals = vec![approval(2, vec![by("Alice", None)])]);
    let r = run(&cfg, "approval list -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let (head, row) = {
        let mut l = r.out.lines();
        (l.next().unwrap().to_owned(), l.next().unwrap().to_owned())
    };
    assert!(head.contains("APPROVALS"), "{head}");
    assert!(row.contains("1/2"), "{row}");

    // An approve below the quorum says what is left, and not that it is decided.
    let mut waiting = approval(2, vec![by("Alice", None)]);
    waiting.state = ApprovalState::Pending.into();
    fake.adm(|x| {
        x.begin = BeginDecisionResponse {
            local_confirmation_uri: String::new(),

            challenge_id: "C1".into(),
            approval: Some(approval(2, vec![])),
            ..BeginDecisionResponse::default()
        };
        x.challenges = vec![GetChallengeResponse {
            state: ChallengeState::Completed.into(),
            approval: Some(waiting),
            challenge_id: "C1".into(),
            ..GetChallengeResponse::default()
        }];
    });
    let r = run(&cfg, "approval approve A1 -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out
            .contains("Approval recorded: 1 of 2. It needs 1 more approver.\n"),
        "{}",
        r.out
    );
}

#[tokio::test]
async fn apr_025_voided_approve_not_counted() {
    // contract: APR-025
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = approval(2, vec![by("Alice", Some("no_permission")), by("Bob", None)]);
    let out = shown(&cfg, &fake, a).await;
    assert!(out.contains("approvals  1/2 (Bob)\n"), "{out}");
    assert!(
        out.contains("voided    Alice no longer counts: no_permission\n"),
        "{out}"
    );
    assert!(!out.contains("(Alice"), "Alice is not an approver: {out}");
}
