//! `ApplyBundle` and the `step_up_challenge_id` field: since M08h4 a widening apply that names a
//! challenge that does not fit is refused, and the field is still no part of the request's
//! identity for replay (API-007).

use fort_proto::v1 as pb;
use tonic::Code;

use super::{Who, based, widened};
use crate::error::tests::detail_of;
use crate::services::apply_tests::{APPLY, key, req};

// contract: AUTH-019, API-013
#[tokio::test]
async fn auth_019_apply_bundle_refuses_a_challenge_id_that_does_not_exist() {
    let s = based().await;
    let before = s.active().await;
    // A widening apply naming a challenge that does not exist is refused, and applies nothing.
    let mut r = req(&widened(), &before, &key());
    r.step_up_challenge_id = "01JB8Z5Q3W4X6Y7Z8A9BCDEFZZ".to_owned();
    let st = s
        .call::<pb::ApplyBundleResponse>(Who::User(1), APPLY, &r)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    assert_eq!(detail_of(&st).reason, "unknown_challenge");
    assert_eq!(s.active().await, before);
}

// contract: AUTH-019, API-007
#[tokio::test]
async fn api_007_the_challenge_id_is_not_part_of_the_request_identity() {
    let s = based().await;
    let id = key();
    // The apply names no challenge: the test world gives a widening apply its own proof.
    let r = req(&widened(), &s.active().await, &id);
    let first: pb::ApplyBundleResponse = s.w.unary(APPLY, &r).await.unwrap();
    assert!(!first.apply_id.is_empty() && !first.noop);
    assert_eq!(s.active().await, first.bundle_hash);
    // The same `request_id` without a challenge, or with any other value, replays the finished
    // apply instead of being an `IDEMPOTENCY_MISMATCH`.
    for other in ["", "another-challenge"] {
        let mut again = r.clone();
        again.step_up_challenge_id = other.to_owned();
        let replay: pb::ApplyBundleResponse = s.w.unary(APPLY, &again).await.unwrap();
        assert_eq!(replay.apply_id, first.apply_id, "{other:?}");
    }
}
