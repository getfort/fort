//! The refresh wait across OpenShell's in-progress statuses (SPA-718): the gateway saves
//! `refresh_in_progress` and `refresh_committing` with `Investigate` while a refresh runs, so the
//! wait must not read them as a failure. Enforcement runs on v0.1.5 and v0.1.9 deleted a Vertex
//! provider that had just refreshed, because one poll landed inside that window.

use std::time::Duration;

use fort_core::runtime::RuntimeError;

use super::providers::{P, reconfigure, registered, rotate, runtime, script};
use super::support::*;
use crate::client::workspace::rejected;
use crate::fake_server::RefreshRecovery as Fr;

#[tokio::test]
async fn refresh_in_progress_with_investigate_is_still_pending() {
    pending_then_refreshed("refresh_in_progress").await;
}

#[tokio::test]
async fn refresh_committing_with_investigate_is_still_pending() {
    pending_then_refreshed("refresh_committing").await;
}

async fn pending_then_refreshed(status: &str) {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let in_progress = script(status, Fr::Investigate, "");
    t.fake.set_refresh_status(WS, P, in_progress);
    let done = async {
        tokio::time::sleep(Duration::from_millis(80)).await;
        t.fake
            .set_refresh_status(WS, P, script("refreshed", Fr::None, ""));
    };
    let r = rotate(&t.rt, reconfigure(P, "pk-0123456789", op(2)), op(2));
    let (r, ()) = tokio::join!(r, done);
    assert!(r.is_ok(), "{status}: {r:?}");
}

#[tokio::test]
async fn refresh_pending_never_finishing_times_out() {
    for status in ["refresh_in_progress", "refresh_committing"] {
        let t = harness(Opts::default()).await;
        registered(&t).await;
        let stuck = script(status, Fr::Investigate, "");
        t.fake.set_refresh_status(WS, P, stuck);
        let rt = runtime(&t, |c| c.refresh_ready_timeout = Duration::from_millis(100));
        let r = rotate(&rt, reconfigure(P, "pk-0123456789", op(2)), op(2));
        assert_eq!(r.await.unwrap_err(), RuntimeError::Timeout, "{status}");
    }
}

#[tokio::test]
async fn refresh_failed_with_investigate_still_rejected() {
    let t = harness(Opts::default()).await;
    registered(&t).await;
    let failed = script("failed", Fr::Investigate, "token_endpoint_error");
    t.fake.set_refresh_status(WS, P, failed);
    let r = rotate(&t.rt, reconfigure(P, "pk-0123456789", op(2)), op(2));
    let want = rejected(
        "FAILED_PRECONDITION",
        "credential refresh failed: token_endpoint_error",
    );
    assert_eq!(r.await.unwrap_err(), want);
}
