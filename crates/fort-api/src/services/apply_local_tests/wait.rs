//! `GetApplyStepUp` waiting for a local row (API-013): the console's confirmation has no watcher
//! to wake the call, so the call looks again every second until the row changes, expires, or the
//! wait (capped at 25 s) is spent.

use std::sync::Arc;
use std::time::Duration;

use fort_core::TimestampMs;
use fort_proto::v1::ApplyStepUpPurpose::Preapprove;
use fort_proto::v1::ChallengeState as Shown;
use fort_testkit::clock::TestClock;
use tokio::time::Instant;

use super::super::apply_stepup_tests::{Who, widened};
use super::super::apply_tests::grant_all;
use super::local_world_with;

fn clock() -> Arc<TestClock> {
    Arc::new(TestClock::new(TimestampMs::from_millis(1_800_000_000_000)))
}

// contract: API-013
#[tokio::test]
async fn api_013_local_get_wakes_within_a_second_of_the_confirmation() {
    let s = local_world_with(None).await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::User(5), &a).await.to_string();
    let start = Instant::now();
    // A 25 s wait, and the person confirms about a second in: the call answers `COMPLETED` a
    // look later, not at the cap.
    let (got, ()) = tokio::join!(
        s.get(Who::User(5), &id, Some(Duration::from_secs(25))),
        async {
            tokio::time::sleep(Duration::from_millis(1_200)).await;
            a.service.confirm_ok(&a.handle(), id.parse().unwrap()).await;
        }
    );
    assert_eq!(got.unwrap().state(), Shown::Completed);
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "woke at {:?}, not at the 25 s cap",
        start.elapsed()
    );
}

// contract: API-013
#[tokio::test(start_paused = true)]
async fn api_013_local_get_answers_waiting_at_the_wait_cap() {
    let s = local_world_with(None).await;
    let login = s.local_account_only(7).await;
    grant_all(&s.w, 5);
    let r = s
        .begin_naming(Who::User(5), &widened(), &login, Preapprove)
        .await
        .unwrap();
    let start = Instant::now();
    // A wait past the cap is held to it (25 s), then answered from the last read.
    let got = s
        .get(Who::User(5), &r.challenge_id, Some(Duration::from_mins(2)))
        .await
        .unwrap();
    assert_eq!(got.state(), Shown::Waiting);
    let took = start.elapsed();
    assert!(
        took >= Duration::from_secs(25) && took < Duration::from_secs(27),
        "{took:?}"
    );
}

// contract: API-013
#[tokio::test(start_paused = true)]
async fn api_013_local_get_without_wait_returns_at_once() {
    let s = local_world_with(None).await;
    let login = s.local_account_only(7).await;
    grant_all(&s.w, 5);
    let r = s
        .begin_naming(Who::User(5), &widened(), &login, Preapprove)
        .await
        .unwrap();
    let start = Instant::now();
    let got = s.get(Who::User(5), &r.challenge_id, None).await.unwrap();
    assert_eq!(got.state(), Shown::Waiting);
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "{:?}",
        start.elapsed()
    );
}

// contract: API-013
#[tokio::test(start_paused = true)]
async fn api_013_local_get_ends_when_the_row_expires() {
    let clock = clock();
    let s = local_world_with(Some(clock.clone())).await;
    let login = s.local_account_only(7).await;
    grant_all(&s.w, 5);
    let r = s
        .begin_naming(Who::User(5), &widened(), &login, Preapprove)
        .await
        .unwrap();
    let start = Instant::now();
    // The challenge expires five seconds into a 25 s wait: the call ends at the next look and
    // says it failed as expired.
    let (got, ()) = tokio::join!(
        s.get(Who::User(5), &r.challenge_id, Some(Duration::from_secs(25))),
        async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            clock.advance(Duration::from_hours(1));
        }
    );
    let got = got.unwrap();
    assert_eq!(
        (got.state(), got.failure.as_str()),
        (Shown::Failed, "expired")
    );
    assert!(
        start.elapsed() < Duration::from_secs(8),
        "{:?}",
        start.elapsed()
    );
}
