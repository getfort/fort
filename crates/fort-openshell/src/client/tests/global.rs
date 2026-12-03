//! `global_policy_active` (design/06 §3.9, M08e2b accepted interface). On OpenShell v0.1.5 (M18c
//! runs 22 and 25, SPA-647) a global revision is `LOADED` at once and `active_version` stays 0; a
//! deleted global policy is kept as the same revision, `SUPERSEDED`, with `active_version` 0, and
//! `NOT_FOUND` comes back only if none was ever set. So: `NOT_FOUND` is none; an OK answer with a
//! revision is a policy in force, whatever its status, except `SUPERSEDED` with `active_version`
//! 0 (a deleted one); every other answer is an error, so the reconciler allows no create.
//!
//! The fake answers a global status the way the real gateway does, and models a global delete as
//! "keep the revision, mark it `SUPERSEDED`".

use fort_core::runtime::{Runtime, RuntimeError};
use tonic::Code;

use super::support::*;
use crate::pb::openshell::sandbox::v1::SandboxPolicy;
use crate::pb::openshell::v1::{PolicyStatus, UpdateConfigRequest};

// contract: RTM-010
#[tokio::test]
async fn global_policy_not_found_is_none() {
    let t = harness(Opts::default()).await;
    assert!(!t.rt.global_policy_active().await.unwrap());
}

// contract: RTM-010
// contract: ENF-004
#[tokio::test]
async fn a_global_revision_in_force_is_active_whatever_its_status() {
    let t = harness(Opts::default()).await;
    // LOADED with `active_version` 0 is exactly what the real gateway answers while one is set.
    // An unknown status (99) is read as in force too: only a deleted revision is "none".
    for status in [
        i32::from(PolicyStatus::Loaded),
        i32::from(PolicyStatus::Pending),
        i32::from(PolicyStatus::Failed),
        i32::from(PolicyStatus::Unspecified),
        99,
    ] {
        t.fake.set_global_policy_status(2, status);
        assert!(
            t.rt.global_policy_active().await.unwrap(),
            "status {status} must read as an active global policy"
        );
    }
    // Version 0 is no different: the revision exists.
    t.fake.set_global_policy(Some(0));
    assert!(t.rt.global_policy_active().await.unwrap());
    t.fake.set_global_policy(None);
    assert!(!t.rt.global_policy_active().await.unwrap());
}

// contract: RTM-010
// contract: ENF-004
#[tokio::test]
async fn a_superseded_revision_is_none_only_with_no_active_version() {
    let t = harness(Opts::default()).await;
    // The run 25 shape: revision 1, `SUPERSEDED`, `active_version` 0: a deleted global policy.
    t.fake
        .set_global_policy_status(1, i32::from(PolicyStatus::Superseded));
    assert!(!t.rt.global_policy_active().await.unwrap());
    // Superseded but still carrying an active version: something is in force.
    t.fake.set_global_active_version(1);
    assert!(t.rt.global_policy_active().await.unwrap());
}

// contract: RTM-010
// contract: ENF-011
#[tokio::test]
async fn global_policy_other_error_blocks() {
    let t = harness(Opts::default()).await;
    // `Unavailable` is retried by the client, so it fails more often than the attempts it gets.
    for (code, times) in [
        (Code::PermissionDenied, 1),
        (Code::InvalidArgument, 1),
        (Code::Unavailable, 50),
    ] {
        t.fake
            .fail_next("GetSandboxPolicyStatus", code, "refused", times);
        let e = t.rt.global_policy_active().await;
        assert!(
            e.is_err(),
            "{code:?} must not read as no global policy: {e:?}"
        );
    }
}

// contract: RTM-010
// contract: ENF-011
#[tokio::test]
async fn an_ok_answer_with_no_revision_is_an_error_not_absence() {
    let t = harness(Opts::default()).await;
    t.fake.set_global_policy_without_revision();
    assert!(matches!(
        t.rt.global_policy_active().await,
        Err(RuntimeError::Protocol { .. })
    ));
    // Clearing the global policy clears that answer too: `NOT_FOUND` is absence again.
    t.fake.set_global_policy(None);
    assert!(!t.rt.global_policy_active().await.unwrap());
}

// contract: RTM-010
#[tokio::test]
async fn a_deleted_global_policy_is_kept_as_superseded_and_reads_as_none() {
    let t = harness(Opts::default()).await;
    let mut raw = raw(&t.fake).await;
    let set = |policy: bool, delete: bool| UpdateConfigRequest {
        global: true,
        policy: policy.then(|| SandboxPolicy {
            version: 1,
            ..Default::default()
        }),
        setting_key: if delete {
            "policy".into()
        } else {
            String::new()
        },
        delete_setting: delete,
        ..Default::default()
    };
    // Deleting when none was ever set removes nothing, and the status stays `NOT_FOUND`.
    let none = raw
        .update_config(set(false, true))
        .await
        .unwrap()
        .into_inner();
    assert!(!none.deleted);
    assert!(!t.rt.global_policy_active().await.unwrap());
    // Set: in force.
    let made = raw
        .update_config(set(true, false))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(made.version, 1);
    assert!(t.rt.global_policy_active().await.unwrap());
    // A scripted `active_version` does not outlive the revision it was set for: the fake
    // forgets it when the revision changes, as the real gateway never carries one over.
    t.fake.set_global_active_version(3);
    // Deleted: the answer says so and the revision stays, `SUPERSEDED`, no longer in force.
    let gone = raw
        .update_config(set(false, true))
        .await
        .unwrap()
        .into_inner();
    assert!(gone.deleted);
    assert!(!t.rt.global_policy_active().await.unwrap());
    // Set again: a new revision, in force.
    let again = raw
        .update_config(set(true, false))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.version, 2);
    assert!(t.rt.global_policy_active().await.unwrap());
}

// Real v0.1.5 absence/active/error answers: `e2e_global_policy_absence_vs_active` (M18c).
