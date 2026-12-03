//! `hold_next` (SPA-464): one call held until released, and a dropped hold failing the call
//! instead of hanging it.

use std::time::Duration;

use tokio::task::JoinHandle;
use tonic::{Code, Status};
use tonic_types::StatusExt as _;

use super::hold::HOLDABLE;
use super::tests_support::*;
use super::{FakeServerError, HoldMode};
use crate::pb::openshell::v1;

const ID_A: &str = "11111111-0000-4000-8000-0000000000a1";
const ID_B: &str = "11111111-0000-4000-8000-0000000000b2";
const BOUND: Duration = Duration::from_secs(5);

/// A server with workspace [`WS`] and a client.
async fn ready() -> (
    super::FakeOpenShellServer,
    OpenShellClient<tonic::transport::Channel>,
) {
    let s = server().await;
    let mut c = client(&s).await;
    workspace(&mut c, WS).await;
    (s, c)
}

/// `CreateSandbox` of `name` on its own task.
fn create_task(
    c: &OpenShellClient<tonic::transport::Channel>,
    name: &'static str,
    id: &'static str,
) -> JoinHandle<Result<(), Status>> {
    let mut c = c.clone();
    tokio::spawn(async move { c.create_sandbox(create(name, id, &[])).await.map(drop) })
}

fn lint_request() -> v1::LintProviderProfilesRequest {
    let profile = v1::ProviderProfile {
        id: "arc-a".to_owned(),
        ..Default::default()
    };
    v1::LintProviderProfilesRequest {
        workspace_scope: None,
        profiles: vec![v1::ProviderProfileImportItem {
            profile: Some(profile),
            source: String::new(),
        }],
    }
}

async fn arrived(h: &super::Hold) {
    tokio::time::timeout(BOUND, h.arrived())
        .await
        .expect("the call reaches its hold");
}

async fn pending(t: &JoinHandle<Result<(), Status>>) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!t.is_finished(), "a held call waits");
}

fn creates(s: &super::FakeOpenShellServer) -> usize {
    s.requests()
        .iter()
        .filter(|r| r.rpc == "CreateSandbox")
        .count()
}

#[tokio::test]
async fn hold_next_reply_is_released_exactly_once() {
    let (s, c) = ready().await;
    let hold = s.hold_next("CreateSandbox", HoldMode::BeforeApply).unwrap();
    let first = create_task(&c, "a", ID_A);
    arrived(&hold).await;
    pending(&first).await;
    assert!(s.sandboxes().is_empty(), "nothing applied while held");
    assert!(hold.release(), "the first release lets it go");
    tokio::time::timeout(BOUND, first)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(s.sandboxes().len(), 1, "one effect");
    assert!(!hold.release(), "a second release does nothing");
    // The next call is not held, and the held call was recorded once.
    let second = create_task(&c, "b", ID_B);
    tokio::time::timeout(BOUND, second)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(s.sandboxes().len(), 2);
    assert_eq!(creates(&s), 2, "one recorded request per call");
}

#[tokio::test]
async fn hold_next_dropped_hold_fails_the_call_without_hanging() {
    for mode in [HoldMode::BeforeApply, HoldMode::AfterApply] {
        let (s, c) = ready().await;
        let hold = s.hold_next("CreateSandbox", mode).unwrap();
        let call = create_task(&c, "a", ID_A);
        arrived(&hold).await;
        drop(hold);
        let done = tokio::time::timeout(BOUND, call).await;
        let err = done
            .expect("a dropped hold does not hang the call")
            .unwrap();
        assert_eq!(err.unwrap_err().code(), Code::Unavailable, "{mode:?}");
        let want = usize::from(mode == HoldMode::AfterApply);
        assert_eq!(s.sandboxes().len(), want, "{mode:?}: the effect, if any");
    }
}

#[tokio::test]
async fn hold_next_after_apply_keeps_the_effect_when_the_reply_is_dropped() {
    let (s, c) = ready().await;
    let hold = s.hold_next("CreateSandbox", HoldMode::AfterApply).unwrap();
    let call = create_task(&c, "a", ID_A);
    arrived(&hold).await;
    // The effect is already there while the reply is held.
    assert_eq!(s.sandboxes().len(), 1);
    drop(hold);
    let err = tokio::time::timeout(BOUND, call).await.unwrap().unwrap();
    assert_eq!(err.unwrap_err().code(), Code::Unavailable);
    assert_eq!(
        s.sandboxes().len(),
        1,
        "the sandbox exists though the reply never arrived"
    );
    // A retry with the same request id is answered from the replay table: no second effect.
    let mut c2 = c.clone();
    c2.create_sandbox(create("a", ID_A, &[])).await.unwrap();
    assert_eq!(s.sandboxes().len(), 1);
    assert!(
        s.requests()
            .iter()
            .any(|r| r.rpc == "CreateSandbox" && r.replayed)
    );
}

#[tokio::test]
async fn hold_next_holds_the_lint_read() {
    let s = server().await;
    let c = client(&s).await;
    let hold = s
        .hold_next("LintProviderProfiles", HoldMode::BeforeApply)
        .unwrap();
    let mut c2 = c.clone();
    let call: JoinHandle<Result<(), Status>> =
        tokio::spawn(async move { c2.lint_provider_profiles(lint_request()).await.map(drop) });
    arrived(&hold).await;
    pending(&call).await;
    assert!(hold.release());
    tokio::time::timeout(BOUND, call)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn hold_next_refuses_an_rpc_it_cannot_hold() {
    let s = server().await;
    for rpc in ["GetSandbox", "ListSandboxes", "WatchSandbox", "NoSuchRpc"] {
        let err = s.hold_next(rpc, HoldMode::BeforeApply).err();
        assert!(
            matches!(err, Some(FakeServerError::Unsupported(r)) if r == rpc),
            "{rpc}"
        );
    }
    for rpc in HOLDABLE {
        assert!(s.hold_next(rpc, HoldMode::BeforeApply).is_ok(), "{rpc}");
    }
}

/// v0.1.5's answer to a `request_id` claimed and never confirmed.
fn uncertain(err: &Status) -> bool {
    let details = err.get_error_details();
    err.code() == Code::FailedPrecondition
        && details.error_info().is_some_and(|i| {
            i.reason == "REQUEST_OUTCOME_UNCERTAIN" && i.domain == "openshell.nvidia.com"
        })
}

// SPA-620: as v0.1.5 does, a request_id whose claim has no confirmed success answers the same
// call REQUEST_OUTCOME_UNCERTAIN: while its apply is held, and after a dropped hold failed it.
// Once it succeeded, the same call is the stored success, and there is one effect.
#[tokio::test]
async fn unconfirmed_claim_answers_uncertain() {
    let (s, c) = ready().await;
    let hold = s.hold_next("CreateSandbox", HoldMode::BeforeApply).unwrap();
    let first = create_task(&c, "a", ID_A);
    arrived(&hold).await;
    let again = tokio::time::timeout(BOUND, create_task(&c, "a", ID_A)).await;
    let err = again.unwrap().unwrap().unwrap_err();
    assert!(uncertain(&err), "{err:?}");
    assert!(hold.release());
    tokio::time::timeout(BOUND, first)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let replayed = tokio::time::timeout(BOUND, create_task(&c, "a", ID_A)).await;
    replayed.unwrap().unwrap().unwrap();
    assert_eq!(s.sandboxes().len(), 1, "one effect");

    let hold = s.hold_next("CreateSandbox", HoldMode::BeforeApply).unwrap();
    let dropped = create_task(&c, "b", ID_B);
    arrived(&hold).await;
    drop(hold);
    let failed = tokio::time::timeout(BOUND, dropped).await.unwrap().unwrap();
    assert_eq!(failed.unwrap_err().code(), Code::Unavailable);
    let after = tokio::time::timeout(BOUND, create_task(&c, "b", ID_B)).await;
    let err = after.unwrap().unwrap().unwrap_err();
    assert!(uncertain(&err), "a failed claim stays unconfirmed: {err:?}");
    assert_eq!(s.sandboxes().len(), 1, "b was never applied");
}
