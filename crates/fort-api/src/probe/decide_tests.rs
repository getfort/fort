use ulid::Ulid;

use super::*;
use crate::probe::test_support::{Fake, approval};

fn ids() -> (ProjectId, AgentId, AgentId) {
    (
        ProjectId::from_ulid(Ulid::generate()),
        AgentId::from_ulid(Ulid::generate()),
        AgentId::from_ulid(Ulid::generate()),
    )
}

fn soon() -> Instant {
    Instant::now() + Duration::from_millis(300)
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_b_opening_first_is_not_granted() {
    let (project, a, b) = ids();
    let fake = Fake::new(16, false);
    let decider = Decider::new(fake.as_ref(), project, a);
    let (pb, pa) = (
        approval(project, b, GUARDED, 1),
        approval(project, a, GUARDED, 2),
    );
    fake.open(&pb);
    let task = tokio::spawn(decider.run(fake.clone(), soon()));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        fake.decided.lock().unwrap().is_empty(),
        "probe-b's approval is never decided"
    );
    fake.open(&pa);
    assert!(task.await.unwrap().is_some_and(|g| g.from_ms <= g.at_ms));
    assert_eq!(*fake.decided.lock().unwrap(), vec![pa.id]);
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_approval_opened_before_deploy_returns() {
    // The approval opens before the decider is first polled (deploy_probe is still running).
    let (project, a, _) = ids();
    let fake = Fake::new(16, false);
    let decider = Decider::new(fake.as_ref(), project, a);
    let pa = approval(project, a, GUARDED, 1);
    fake.open(&pa);
    assert!(
        decider
            .run(fake.clone(), soon())
            .await
            .is_some_and(|g| g.from_ms <= g.at_ms)
    );
    assert_eq!(*fake.decided.lock().unwrap(), vec![pa.id]);
}

#[tokio::test]
async fn a_lagged_receiver_still_finds_the_approval_in_the_pending_set() {
    let (project, a, b) = ids();
    let fake = Fake::new(2, false); // a tiny channel: the receiver lags
    let decider = Decider::new(fake.as_ref(), project, a);
    for n in 1..=6 {
        fake.open(&approval(project, b, "other", n));
    }
    let pa = approval(project, a, GUARDED, 9);
    fake.pending.lock().unwrap().push(pa.clone()); // its event is lost, as in a lag
    assert!(
        decider
            .run(fake.clone(), soon())
            .await
            .is_some_and(|g| g.from_ms <= g.at_ms)
    );
    assert_eq!(*fake.decided.lock().unwrap(), vec![pa.id]);
}

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_no_approval_is_error() {
    let (project, a, b) = ids();
    let fake = Fake::new(16, false);
    let decider = Decider::new(fake.as_ref(), project, a);
    fake.open(&approval(project, b, GUARDED, 1));
    fake.open(&approval(project, a, "echo", 2)); // another tool of probe-a: not the guarded one
    assert_eq!(
        decider
            .run(fake.clone(), Instant::now() + Duration::from_millis(60))
            .await,
        None
    );
    assert!(fake.decided.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_refusal_by_the_book_is_none_not_a_retry_loop() {
    let (project, a, _) = ids();
    let fake = Fake::new(16, true);
    let decider = Decider::new(fake.as_ref(), project, a);
    fake.open(&approval(project, a, GUARDED, 1));
    assert_eq!(decider.run(fake.clone(), soon()).await, None);
}

#[tokio::test]
async fn another_project_is_ignored() {
    let (project, a, _) = ids();
    let other = ProjectId::from_ulid(Ulid::generate());
    let fake = Fake::new(16, false);
    let decider = Decider::new(fake.as_ref(), project, a);
    fake.open(&approval(other, a, GUARDED, 1));
    assert_eq!(
        decider
            .run(fake.clone(), Instant::now() + Duration::from_millis(60))
            .await,
        None
    );
}

// contract: TRU-003
#[tokio::test]
async fn a_settled_decision_keeps_its_grant_and_a_cut_one_is_never_none() {
    let (project, a, _) = ids();
    // Finished: the grant as made.
    let fake = Fake::new(16, false);
    let decision = Decider::new(fake.as_ref(), project, a).spawn(fake.clone(), soon());
    fake.open(&approval(project, a, GUARDED, 1));
    let g = decision.settle(Duration::from_secs(2)).await.unwrap();
    assert!(g.from_ms <= g.at_ms && g.at_ms < i64::MAX);
    // Cut while the book is deciding: the grant may exist, so it began but never certainly did.
    let fake = Fake::new(16, false);
    *fake.decide_delay.lock().unwrap() = Duration::from_mins(10);
    let decision = Decider::new(fake.as_ref(), project, a).spawn(fake.clone(), soon());
    fake.open(&approval(project, a, GUARDED, 2));
    while fake.decided.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let g = decision.settle(Duration::from_millis(20)).await.unwrap();
    assert_eq!(g.at_ms, i64::MAX);
    // Cut before any approval: nothing was decided, so there is no grant.
    let fake = Fake::new(16, false);
    let decision = Decider::new(fake.as_ref(), project, a).spawn(fake.clone(), soon());
    assert_eq!(decision.settle(Duration::from_millis(20)).await, None);
}
