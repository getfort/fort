//! API-012: an apply that removes a project commits only with `allow_removals`, through every
//! path that commits (a new apply, a staged row finished by a replay, start-up recovery); a
//! replay with another `allow_removals` is a payload mismatch (API-007).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::ApplyId;
use fort_core::{OrgId, TimestampMs};
use fort_proto::v1::{ApplyBundleRequest, ApplyBundleResponse, ChangeKind, ErrorCode};
use fort_store::StoreError;
use fort_store::repos::{BundleRepo, LedgerOutboxRepo};
use fort_store::types::{ApplyRecord, ApplyState, StageApply};
use tonic::Code;

use super::apply::recover_staged;
use super::apply_tests::{
    APPLY, active_hash, admin, apply, grant_all, key, outbox, parts, req, row,
};
use super::test_world::{Files, Method, World, projects, with_agent, world_with};
use crate::error::tests::detail_of;

/// Projects `a` (agent `x`) and `b` (agents `y`, `z`).
fn both() -> Files {
    let f = with_agent(projects(&["a", "b"]), "a", "x", "");
    let f = with_agent(f, "b", "y", "");
    with_agent(f, "b", "z", "")
}

/// Project `a` alone: `b` and its two agents are removed.
fn only_a() -> Files {
    with_agent(projects(&["a"]), "a", "x", "")
}

/// `both()` applied by caller 1.
async fn applied() -> World {
    let w = admin();
    apply(&w, &both(), "").await.unwrap();
    w
}

fn confirmed(files: &Files, expected: &str, id: &str) -> ApplyBundleRequest {
    ApplyBundleRequest {
        allow_removals: true,
        ..req(files, expected, id)
    }
}

async fn call(w: &World, r: &ApplyBundleRequest) -> Result<ApplyBundleResponse, tonic::Status> {
    w.unary(APPLY, r).await
}

async fn staged_rows(w: &World) -> usize {
    BundleRepo::staged_applies(&*w.store).await.unwrap().len()
}

/// The `bundle_applied` diffs in the outbox: the removed projects of each.
async fn removed_projects(w: &World) -> Vec<Vec<String>> {
    LedgerOutboxRepo::pending(&*w.store, 100_000)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|i| match i.draft.body() {
            EntryBody::BundleApplied(b) => Some(b.diff().projects_removed.clone()),
            _ => None,
        })
        .collect()
}

// contract: API-012
#[tokio::test]
async fn api_012_removal_refused_without_confirm() {
    let w = applied().await;
    let (before, queued) = (active_hash(&w).await, outbox(&w).await);
    let id = key();
    let st = apply(&w, &only_a(), &id).await.unwrap_err();
    assert_eq!(st.code(), Code::FailedPrecondition);
    assert_eq!(parts(&st).2, "project_removal_not_confirmed");
    let d = detail_of(&st);
    assert!(d.message.contains('b'), "{}", d.message);
    let named: Vec<(String, String)> = d
        .field_violations
        .into_iter()
        .map(|v| (v.field, v.description))
        .collect();
    assert_eq!(
        named,
        [("projects/b".to_owned(), "removes 2 agents".to_owned())]
    );
    // Nothing staged, queued or activated.
    assert_eq!(active_hash(&w).await, before);
    assert_eq!(outbox(&w).await, queued);
    assert!(row(&w, &id).await.is_none() && staged_rows(&w).await == 0);
}

// contract: API-012
#[tokio::test]
async fn api_012_removal_with_allow_removals() {
    let w = applied().await;
    let expected = active_hash(&w).await;
    let r = call(&w, &confirmed(&only_a(), &expected, &key()))
        .await
        .unwrap();
    assert!(!r.apply_id.is_empty());
    assert_ne!(active_hash(&w).await, expected);
    // The first apply removed nothing; the confirmed one names project `b`.
    assert_eq!(
        removed_projects(&w).await,
        [Vec::<String>::new(), vec!["b".to_owned()]]
    );
}

// contract: API-012
#[tokio::test]
async fn api_012_dry_run_shows_removal() {
    let w = applied().await;
    let expected = active_hash(&w).await;
    let r = ApplyBundleRequest {
        dry_run: true,
        ..req(&only_a(), &expected, "")
    };
    let shown = call(&w, &r).await.unwrap();
    let projects = shown.diff.unwrap().projects;
    assert!(projects.iter().any(|p| p.name.is_empty()
        && p.project == "b"
        && p.kind == i32::from(ChangeKind::Removed)));
    assert_eq!(active_hash(&w).await, expected);
}

// contract: API-012
#[tokio::test]
async fn api_012_agent_removal_needs_no_confirm() {
    let w = applied().await;
    // Project `b` stays, with one agent fewer.
    let kept = with_agent(
        with_agent(projects(&["a", "b"]), "a", "x", ""),
        "b",
        "y",
        "",
    );
    let r = apply(&w, &kept, "").await.unwrap();
    assert!(!r.apply_id.is_empty());
    assert_eq!(
        removed_projects(&w).await.last().unwrap(),
        &Vec::<String>::new()
    );
}

// contract: API-012
#[tokio::test]
async fn api_012_unauthorised_sees_no_removal() {
    let w = applied().await;
    let expected = active_hash(&w).await;
    let st = w
        .call_as::<ApplyBundleResponse>(2, APPLY, &req(&only_a(), &expected, ""))
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    assert!(detail_of(&st).field_violations.is_empty());
}

/// Leaves a keyed apply of `files` staged over the active bundle, as `left_staged` does but
/// with `allow_removals` set; returns its row.
async fn stage(w: &World, files: &Files, id: &str) -> ApplyRecord {
    w.faults
        .fail_next(Method::CommitApply, 4, &StoreError::Busy);
    let expected = active_hash(w).await;
    let st = call(w, &confirmed(files, &expected, id)).await.unwrap_err();
    assert_eq!(parts(&st).1, ErrorCode::StoreBusy);
    let staged = row(w, id).await.unwrap();
    assert_eq!(staged.state, ApplyState::Staged);
    staged
}

/// The row as an earlier version wrote it: the same stage with no `allow_removals` key in its
/// envelope, under `id`.
async fn legacy(w: &World, staged: &ApplyRecord, id: &str) -> ApplyRecord {
    BundleRepo::abort_apply(&*w.store, staged.id, "test", TimestampMs::from_millis(1))
        .await
        .unwrap();
    let mut v: serde_json::Value = serde_json::from_str(&staged.diff_json).unwrap();
    assert_eq!(
        v.as_object_mut().unwrap().remove("allow_removals"),
        Some(true.into())
    );
    let bundle = BundleRepo::get(&*w.store, &staged.bundle_hash)
        .await
        .unwrap()
        .unwrap();
    BundleRepo::stage_apply(
        &*w.store,
        StageApply {
            apply_id: ApplyId::from_ulid(ulid::Ulid::generate()),
            org_id: OrgId::default(),
            bundle,
            expected_active: staged.previous_hash,
            applied_by: staged.applied_by.clone(),
            request_id: Some(id.parse().unwrap()),
            diff_json: v.to_string(),
            diff_version: staged.diff_version,
            now: TimestampMs::from_millis(2),
            step_up_use: None,
        },
    )
    .await
    .unwrap()
}

/// A world over the same store, as after a restart.
fn restarted(w: &World) -> World {
    let w = world_with(w.store.clone());
    grant_all(&w, 1);
    w
}

// contract: API-012
#[tokio::test]
async fn api_012_staged_removal_unconfirmed_not_finished() {
    let w = applied().await;
    let before = active_hash(&w).await;
    let staged = stage(&w, &only_a(), &key()).await;
    let id = key();
    let old = legacy(&w, &staged, &id).await;
    assert_eq!(old.state, ApplyState::Staged);
    // A retry with the same payload an old client sent: refused, and the row is aborted.
    let st = call(&w, &req(&only_a(), &before, &id)).await.unwrap_err();
    assert_eq!(parts(&st).2, "project_removal_not_confirmed");
    assert_eq!(row(&w, &id).await.unwrap().state, ApplyState::Aborted);
    assert_eq!(active_hash(&w).await, before);
    // Start-up recovery aborts such a row too, never commits it.
    let w = applied().await;
    let before = active_hash(&w).await;
    let staged = stage(&w, &only_a(), &key()).await;
    let id = key();
    legacy(&w, &staged, &id).await;
    let after = restarted(&w);
    let handle = after.deps.services_handle().unwrap();
    assert_eq!(recover_staged(&handle).await.unwrap(), 1);
    assert_eq!(row(&after, &id).await.unwrap().state, ApplyState::Aborted);
    assert_eq!(active_hash(&after).await, before);
}

// contract: API-012
#[tokio::test]
async fn api_012_staged_removal_confirmed_recovers() {
    // A row staged with the flag is finished by start-up recovery ...
    let w = applied().await;
    let id = key();
    stage(&w, &only_a(), &id).await;
    let after = restarted(&w);
    let handle = after.deps.services_handle().unwrap();
    assert_eq!(recover_staged(&handle).await.unwrap(), 1);
    assert_eq!(row(&after, &id).await.unwrap().state, ApplyState::Committed);
    assert_eq!(
        removed_projects(&after).await.last().unwrap(),
        &vec!["b".to_owned()]
    );
    // ... and by a replay of the same request.
    let w = applied().await;
    let id = key();
    stage(&w, &only_a(), &id).await;
    let expected = active_hash(&w).await;
    call(&w, &confirmed(&only_a(), &expected, &id))
        .await
        .unwrap();
    assert_eq!(row(&w, &id).await.unwrap().state, ApplyState::Committed);
}

// contract: API-007
#[tokio::test]
async fn api_007_apply_replay_allow_removals_mismatch() {
    let w = applied().await;
    let id = key();
    let expected = active_hash(&w).await;
    let first = call(&w, &confirmed(&only_a(), &expected, &id))
        .await
        .unwrap();
    // The same bundle and key without the confirmation is another request ...
    let st = call(&w, &req(&only_a(), &expected, &id)).await.unwrap_err();
    assert_eq!(parts(&st).1, ErrorCode::IdempotencyMismatch);
    // ... and with it, the stored answer.
    assert_eq!(
        call(&w, &confirmed(&only_a(), &expected, &id))
            .await
            .unwrap(),
        first
    );
    // The other direction: an apply with no removals stored with `false` refuses `true`.
    let w = admin();
    let id = key();
    apply(&w, &both(), &id).await.unwrap();
    let expected = String::new();
    let st = call(&w, &confirmed(&both(), &expected, &id))
        .await
        .unwrap_err();
    assert_eq!(parts(&st).1, ErrorCode::IdempotencyMismatch);
    // A no-change apply with a key keeps its flag too.
    let a = active_hash(&w).await;
    let nid = key();
    call(&w, &req(&both(), &a, &nid)).await.unwrap();
    let st = call(&w, &confirmed(&both(), &a, &nid)).await.unwrap_err();
    assert_eq!(parts(&st).1, ErrorCode::IdempotencyMismatch);
}
