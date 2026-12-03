//! Issuing: T-09 and the limits around it.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::{NewToken, OrgId, Page};

use super::*;

#[tokio::test]
async fn auth_002_t09_issue_limits() {
    // contract: AUTH-002
    let h = h().await;
    let user = h.try_issue(&h.alice, None).await.unwrap_err();
    assert_eq!(user, IssueError::NotAServiceAccount);
    assert_eq!(user.reason(), "not_a_service_account");
    let second = Duration::from_secs(1);
    for bad in [TTL_MIN.checked_sub(second).unwrap(), TTL_MAX + second] {
        assert_eq!(
            h.try_issue(&h.ci, Some(bad)).await.unwrap_err(),
            IssueError::InvalidTtl
        );
    }
    let req = IssueRequest {
        principal: &h.ci,
        ttl: None,
        description: "x".repeat(257),
        created_by: fort_core::ActorRef::system(),
    };
    let long = h.tokens.issue(req, &issued_rec).await.unwrap_err();
    assert_eq!(long, IssueError::DescriptionTooLong);

    // 9 active; two concurrent issues: one is the 10th, the other is refused.
    for _ in 0..9 {
        h.issue(&h.ci).await;
    }
    let (a, b) = tokio::join!(h.try_issue(&h.ci, None), h.try_issue(&h.ci, None));
    let mut outcomes = [a.map(|_| "issued"), b.map(|_| "issued")];
    outcomes.sort_by_key(Result::is_err);
    assert_eq!(outcomes, [Ok("issued"), Err(IssueError::TokenLimit)]);
    let eleventh = h.try_issue(&h.ci, None).await.unwrap_err();
    assert_eq!(eleventh, IssueError::TokenLimit);
    assert_eq!(eleventh.reason(), "token_limit");

    // A revoked token frees a slot; a disabled account gets none.
    let ci2 = h.service_account("ci2").await;
    let (org, page) = (OrgId::default(), Page::default());
    let listed = h.store.list_tokens(&org, Some(&h.ci.id), page).await;
    h.revoke(&listed.unwrap().items[0]).await;
    assert!(h.try_issue(&h.ci, Some(TTL_MIN)).await.is_ok());
    h.disable(ci2.id).await;
    let ci2 = h.store.get_principal(&ci2.id).await.unwrap().unwrap();
    assert_eq!(
        h.try_issue(&ci2, None).await.unwrap_err(),
        IssueError::Disabled
    );
}

#[tokio::test]
async fn auth_002_t09_prefix_collision_retried() {
    // contract: AUTH-002
    let h = h().await;
    // A prefix collision is retried: the first insert fails, the record is built again.
    let attempts = AtomicU32::new(0);
    let counting = |t: &NewToken| {
        attempts.fetch_add(1, Ordering::SeqCst);
        issued_rec(t)
    };
    h.store
        .fail_next_write(StoreError::Constraint("tokens_prefix"));
    let req = IssueRequest {
        principal: &h.ci,
        ttl: Some(TTL_MAX),
        description: "retried".into(),
        created_by: fort_core::ActorRef::system(),
    };
    let first = h.tokens.issue(req, &counting).await.unwrap();
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(
        first.info.expires_at,
        h.now().saturating_add(TTL_MAX),
        "the TTL bounds are inclusive"
    );

    // Six collisions in a row give up.
    let ci2 = h.service_account("ci2").await;
    for _ in 0..6 {
        h.store
            .fail_next_write(StoreError::Constraint("tokens_prefix"));
    }
    let gave_up = h.try_issue(&ci2, None).await.unwrap_err();
    assert_eq!(
        gave_up,
        IssueError::Store(StoreError::Constraint("tokens_prefix"))
    );
}
