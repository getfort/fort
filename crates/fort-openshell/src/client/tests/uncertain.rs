//! SPA-620's run B against the fake gateway: a create whose first attempt outlives the client
//! deadline is admitted, so the in-place retry under the same `request_id` gets v0.1.5's
//! `REQUEST_OUTCOME_UNCERTAIN`. That is an unknown outcome (`Timeout`), never a rejection, and it
//! is not retried in place again.

use std::sync::Arc;
use std::time::Duration;

use fort_core::runtime::{Runtime, RuntimeError};
use tonic::Code;

use super::support::*;
use crate::client::OpenShellRuntime;
use crate::fake_server::HoldMode;

// contract: RTM-006 (an uncertain create is resolved by name, never by a second sandbox)
#[tokio::test]
async fn spa_620_run_b_uncertain_retry_stops_and_is_timeout() {
    let t = harness(Opts::default()).await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    let mut cfg = t.cfg.clone();
    cfg.create_timeout = Duration::from_millis(300);
    let rt = OpenShellRuntime::new(cfg, Arc::new(Inputs), Arc::clone(&t.intents)).unwrap();
    let hold = t
        .fake
        .hold_next("CreateSandbox", HoldMode::BeforeApply)
        .unwrap();
    let got = rt.create_agent(&deployment(AGENT, 1), &ws(), op(2)).await;
    assert_eq!(got.unwrap_err(), RuntimeError::Timeout);
    let creates = t
        .fake
        .requests()
        .into_iter()
        .filter(|r| r.rpc == "CreateSandbox")
        .count();
    assert_eq!(
        creates, 2,
        "the held attempt, then one uncertain retry: no third"
    );
    // The held attempt's handler went with its cancelled call, so nothing more lands here; a
    // create the gateway finished despite the answer is linked by the reconciler (its run B test).
    drop(hold);
}

// A write the gateway answered with its own reason (UNAVAILABLE `MUTATION_LOCK_TIMEOUT`: the
// request was admitted) is sent once, never again under its id in the same call; the caller
// gets `Unavailable` and settles it.
#[tokio::test]
async fn answered_write_is_sent_once() {
    let t = harness(Opts::default()).await;
    t.rt.ensure_project(&project(), op(1)).await.unwrap();
    t.fake.fail_next_reason(
        "CreateSandbox",
        Code::Unavailable,
        "MUTATION_LOCK_TIMEOUT",
        3,
    );
    let got = t.rt.create_agent(&deployment(AGENT, 1), &ws(), op(2)).await;
    assert!(
        matches!(got, Err(RuntimeError::Unavailable { .. })),
        "{got:?}"
    );
    let creates = t
        .fake
        .requests()
        .into_iter()
        .filter(|r| r.rpc == "CreateSandbox")
        .count();
    assert_eq!(creates, 1, "sent once");
}
