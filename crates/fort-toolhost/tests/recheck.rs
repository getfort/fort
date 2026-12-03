//! The host re-checks that a spec is still wanted (SPA-462, design/10 §3): an ensure, adoption
//! or retry whose row was changed or removed by a later apply creates, starts and relinks
//! nothing, and is neither recorded as a failure nor retried. No registered contract ID covers
//! these (ARC-018); each test names its guarantee in a plain comment.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use fort_core::ledger::payload::EntryKind;
use fort_testkit::docker::DockerOp::{
    CreateContainer, InspectContainer, PullImage, RemoveContainer, StartContainer,
};
use fort_toolhost::container::DockerError;
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostError, ToolServerState as S};
use support::host::{Harness, healthy, wait_for, wait_until};

/// A later apply removed `h`'s server: its row is `Absent`.
fn remove_row(h: &Harness) {
    h.rows.removed.lock().unwrap().push(h.spec.id);
}

/// A later apply changed `h`'s server: its row holds another spec.
async fn change_row(h: &Harness) {
    h.want(h.spec_v(9)).await;
}

fn not_wanted<T>(r: &Result<T, ToolHostError>) -> bool {
    matches!(r, Err(ToolHostError::NotWanted))
}

fn not_serving(h: &Harness) -> bool {
    !matches!(h.ep(), EndpointLookup::Healthy(_))
}

// An ensure queued before the apply that removed its server: refused before anything starts.
#[tokio::test(start_paused = true)]
async fn tool_server_removed_before_actor_runs_not_started() {
    let h = Harness::new().await;
    remove_row(&h);
    assert!(not_wanted(&h.host.ensure(&h.spec).await));
    assert_eq!((h.count(PullImage), h.count(CreateContainer)), (0, 0));
}

// An ensure of a spec a later apply replaced: refused before anything starts.
#[tokio::test(start_paused = true)]
async fn tool_server_spec_changed_before_actor_runs_not_started() {
    let h = Harness::new().await;
    change_row(&h).await;
    assert!(not_wanted(&h.host.ensure(&h.spec).await));
    assert_eq!((h.count(PullImage), h.count(CreateContainer)), (0, 0));
}

// The spec changes while its image pulls: no container is created for the old spec.
#[tokio::test(start_paused = true)]
async fn spec_changed_during_pull_not_created() {
    let h = Harness::new().await;
    let hold = h.docker.hold(PullImage);
    let change = async {
        hold.entered().await;
        change_row(&h).await;
        hold.release();
    };
    let (r, ()) = tokio::join!(h.host.ensure(&h.spec), change);
    assert!(not_wanted(&r));
    assert_eq!((h.count(PullImage), h.count(CreateContainer)), (1, 0));
}

// The spec changes while its credentials are read (after the pull): still no create, so the
// last check comes after the reads.
#[tokio::test(start_paused = true)]
async fn spec_changed_during_credential_read_not_created() {
    let h = Harness::new().await;
    let hold = h.secrets.hold_reveal();
    let change = async {
        hold.entered().await;
        change_row(&h).await;
        hold.release();
    };
    let (r, ()) = tokio::join!(h.host.ensure(&h.spec), change);
    assert!(not_wanted(&r));
    assert_eq!((h.count(PullImage), h.count(CreateContainer)), (1, 0));
}

/// Runs `h`'s first ensure with its create held while `during` runs; returns the answer.
async fn ensure_across_create<F: Future<Output = ()>>(
    h: &Harness,
    during: impl FnOnce() -> F,
) -> Result<fort_toolhost::ToolServerStatus, ToolHostError> {
    let hold = h.docker.hold(CreateContainer);
    let change = async {
        hold.entered().await;
        during().await;
        hold.release();
    };
    tokio::join!(h.host.ensure(&h.spec), change).0
}

/// The container created across the change was removed, never started or served.
fn created_then_removed(h: &Harness) {
    assert_eq!(h.count(CreateContainer), 1);
    assert_eq!((h.count(StartContainer), h.count(RemoveContainer)), (0, 1));
    assert!(h.containers().is_empty() && not_serving(h));
}

// The server is removed while its container is created: that container is removed.
#[tokio::test(start_paused = true)]
async fn container_created_after_removal_is_removed() {
    let h = Harness::new().await;
    let r = ensure_across_create(&h, || async { remove_row(&h) }).await;
    assert!(not_wanted(&r));
    created_then_removed(&h);
}

// The spec changes while its container is created: that container is removed.
#[tokio::test(start_paused = true)]
async fn container_created_while_spec_changed_is_removed() {
    let h = Harness::new().await;
    let r = ensure_across_create(&h, || change_row(&h)).await;
    assert!(not_wanted(&r));
    created_then_removed(&h);
}

// The rows can't be read after the create: the container is removed (fail closed), and the
// call answers `Store`.
#[tokio::test(start_paused = true)]
async fn post_create_read_failure_removes_container() {
    let h = Harness::new().await;
    let r = ensure_across_create(&h, || async { h.rows.rows_broken.store(true, SeqCst) }).await;
    h.rows.rows_broken.store(false, SeqCst);
    assert!(matches!(r, Err(ToolHostError::Store)));
    created_then_removed(&h);
}

// An adoption whose row moved on while fortd was down is not a store failure: no error shown,
// none recorded.
#[tokio::test(start_paused = true)]
async fn stale_adoption_publishes_no_store_failure() {
    let mut h = Harness::new().await;
    healthy(&h).await;
    h.restart();
    change_row(&h).await;
    let mut rx = h.host.subscribe();
    let all = h.host.adopt(std::slice::from_ref(&h.spec)).await.unwrap();
    assert_eq!(all[0].last_error, None);
    assert!(rx.try_recv().is_err(), "nothing new published");
    assert!(!h.kinds().contains(&EntryKind::ToolServerFailed));
    assert!(not_serving(&h));
}

/// Adopts `h`'s running container with its inspection held while `during` runs.
async fn adopt_across_inspect<F: Future<Output = ()>>(h: &Harness, during: impl FnOnce() -> F) {
    let hold = h.docker.hold(InspectContainer);
    let change = async {
        hold.entered().await;
        during().await;
        hold.release();
    };
    let (all, ()) = tokio::join!(h.host.adopt(std::slice::from_ref(&h.spec)), change);
    assert_eq!(all.unwrap()[0].last_error, None);
}

// The spec changes while adoption inspects the old container: it is never relinked or served.
#[tokio::test(start_paused = true)]
async fn adoption_spec_changed_during_inspection_not_relinked() {
    let mut h = Harness::new().await;
    healthy(&h).await;
    h.restart();
    adopt_across_inspect(&h, || change_row(&h)).await;
    Harness::settle().await;
    assert!(not_serving(&h), "{:?}", h.ep());
    let s = h.host.status(&h.spec.id).await;
    assert!(s.as_ref().is_none_or(|s| s.endpoint.is_none()), "{s:?}");
}

// The server is removed while adoption inspects its container: it is never relinked or served.
#[tokio::test(start_paused = true)]
async fn relink_after_removal_refused() {
    let mut h = Harness::new().await;
    healthy(&h).await;
    h.restart();
    adopt_across_inspect(&h, || async { remove_row(&h) }).await;
    Harness::settle().await;
    assert!(not_serving(&h), "{:?}", h.ep());
    let s = h.host.status(&h.spec.id).await;
    assert!(s.as_ref().is_none_or(|s| s.endpoint.is_none()), "{s:?}");
}

// A failed replace's retry, after a later apply changed the spec again, is refused: no new
// pull or create for the superseded spec.
#[tokio::test(start_paused = true)]
async fn retry_after_spec_change_rechecks() {
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    healthy(&h).await;
    h.docker.fail(PullImage, DockerError::Failed);
    let first = h.want(h.spec_img(1)).await;
    h.host.ensure(&first).await.unwrap();
    wait_for(&mut rx, S::UpdateFailed).await;
    h.docker.heal(PullImage);
    h.want(h.spec_img(2)).await;
    tokio::time::sleep(Duration::from_hours(1)).await;
    let before = (h.count(PullImage), h.count(CreateContainer));
    assert!(not_wanted(&h.host.ensure(&first).await));
    Harness::settle().await;
    assert_eq!((h.count(PullImage), h.count(CreateContainer)), before);
}

// A stale deploy or replace is neither a failure nor retried: no `tool_server_failed`, no error
// shown, and nothing more is pulled or created afterwards.
#[tokio::test(start_paused = true)]
async fn not_wanted_is_not_recorded_or_retried() {
    // A first deploy.
    let h = Harness::new().await;
    let hold = h.docker.hold(PullImage);
    let change = async {
        hold.entered().await;
        change_row(&h).await;
        hold.release();
    };
    let (r, ()) = tokio::join!(h.host.ensure(&h.spec), change);
    assert!(not_wanted(&r));
    let s = h.status().await;
    assert_eq!((s.state, s.last_error), (S::Pulling, None));
    // A replace: the old rev keeps serving, with no update failure.
    let h2 = Harness::new().await;
    healthy(&h2).await;
    let hold = h2.docker.hold(PullImage);
    h2.host
        .ensure(&h2.want(h2.spec_img(1)).await)
        .await
        .unwrap();
    hold.entered().await;
    h2.want(h2.spec_img(2)).await;
    hold.release();
    Harness::settle().await;
    let s = h2.status().await;
    assert_eq!((s.state, s.last_error), (S::Healthy, None));
    tokio::time::sleep(Duration::from_hours(1)).await;
    for h in [&h, &h2] {
        assert!(!h.kinds().contains(&EntryKind::ToolServerFailed));
    }
    assert_eq!((h.count(PullImage), h.count(CreateContainer)), (1, 0));
    // h2: rev 1's pull and create, then only the stale replace's pull.
    assert_eq!((h2.count(PullImage), h2.count(CreateContainer)), (2, 1));
}

// A failed replace to B is retried, and an apply rolls back to the serving spec A while that
// retry pulls: the stale retry ends, and with it B's failure. The status is Healthy again with
// no error, published and stored, though nothing else would publish it.
#[tokio::test(start_paused = true)]
async fn rollback_during_retry_clears_update_failure() {
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    healthy(&h).await;
    h.docker.fail(PullImage, DockerError::Failed);
    let b = h.want(h.spec_img(1)).await;
    h.host.ensure(&b).await.unwrap();
    wait_for(&mut rx, S::UpdateFailed).await;
    h.docker.heal(PullImage);
    tokio::time::sleep(Duration::from_hours(1)).await;
    let hold = h.docker.hold(PullImage);
    h.host.ensure(&b).await.unwrap(); // the retry, past its backoff
    hold.entered().await;
    h.want(h.spec.clone()).await;
    hold.release();
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(s.last_error, None);
    let row = h.row().await;
    assert_eq!((row.state, row.last_error), (S::Healthy, None));
    assert!(
        matches!(h.ep(), EndpointLookup::Healthy(_)),
        "A still serves"
    );
    assert_eq!(h.count(CreateContainer), 1, "nothing created for B");
}

// The serving container vanishes while N+1 pulls (the status shows N+1's `Pulling`), then a
// later apply changes the spec: the stale N+1 ends, and the status nothing serves (`Failed`)
// is published and stored, not left at `Pulling`.
#[tokio::test(start_paused = true)]
async fn stale_only_rev_publishes_what_remains() {
    let h = Harness::new().await;
    let cid = healthy(&h).await.container_id.unwrap();
    let hold = h.docker.hold(PullImage);
    h.host.ensure(&h.want(h.spec_img(1)).await).await.unwrap();
    hold.entered().await;
    let mut rx = h.host.subscribe();
    h.docker.vanish(&cid);
    wait_until(&mut rx, |s| s.state == S::Pulling).await;
    h.want(h.spec_img(2)).await;
    hold.release();
    let s = wait_for(&mut rx, S::Failed).await;
    assert_eq!(s.container_id, None);
    assert_eq!(h.row().await.state, S::Failed);
    assert_eq!(
        h.count(CreateContainer),
        1,
        "nothing created for the stale spec"
    );
}
