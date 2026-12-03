//! Adoption at start-up (design/10 §3.6) over fakes, with paused time: a restarted host takes
//! back what the old one left running. No registered contract ID covers these (ARC-018); each
//! test names the card's guarantee in a plain comment.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::collections::HashMap;
use std::sync::atomic::Ordering::SeqCst;

use bollard::models::ContainerCreateBody;
use fort_core::ledger::payload::{EntryBody, ToolServerStopped, ToolStopCause};
use fort_store::repos::ToolServerRepo;
use fort_store::types::SealedBlob;
use fort_testkit::docker::DockerOp::{
    CreateContainer, ListContainers, RemoveContainer, StartContainer, StopContainer,
};
use fort_toolhost::container::{Docker, DockerError};
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostError, ToolHostErrorKind as Kind};
use fort_toolhost::{ToolServerState as S, ToolServerStatus};
use support::host::{Harness, healthy, wait_for, wait_until};

/// Deploys, waits for Healthy, and restarts fortd: the old host is gone, its container runs.
async fn restarted() -> (Harness, String) {
    let mut h = Harness::new().await;
    healthy(&h).await;
    let cid = h.containers()[0].0.clone();
    h.restart();
    (h, cid)
}

fn orphaned(h: &Harness, cid: &str) -> bool {
    h.bodies().iter().any(|b| {
        matches!(b, EntryBody::ToolServerStopped(ToolServerStopped { container_id, cause })
            if container_id == cid && *cause == ToolStopCause::Orphan)
    })
}

/// A container made directly through Docker with `labels`.
async fn foreign(h: &Harness, name: &str, labels: &[(&str, &str)]) -> String {
    let labels: HashMap<String, String> = labels
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    let body = ContainerCreateBody {
        labels: Some(labels),
        ..ContainerCreateBody::default()
    };
    let id = h.docker.create_container(name, &body).await.unwrap();
    h.docker.start_container(&id).await.unwrap();
    id
}

fn touched(h: &Harness, cid: &str) -> bool {
    [StopContainer, RemoveContainer]
        .into_iter()
        .any(|op| h.docker.calls_of(op).iter().any(|c| c.target == cid))
}

async fn adopt_one(h: &Harness) -> ToolServerStatus {
    let mut all = h.host.adopt(std::slice::from_ref(&h.spec)).await.unwrap();
    assert_eq!(all.len(), 1);
    all.remove(0)
}

// The card's adopt_without_restart guarantee; no registered contract ID (ARC-018).
#[tokio::test(start_paused = true)]
async fn adopt_without_restart() {
    let (h, cid) = restarted().await;
    let before = [CreateContainer, StartContainer, StopContainer].map(|op| h.count(op));
    let mut rx = h.host.subscribe();
    assert_eq!(adopt_one(&h).await.state, S::Starting);
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(s.container_id.as_deref(), Some(cid.as_str()));
    assert_eq!(s.last_error, None);
    let after = [CreateContainer, StartContainer, StopContainer].map(|op| h.count(op));
    assert_eq!(before, after, "no create, start or stop");
    assert_eq!(h.containers().len(), 1);
    assert!(matches!(h.ep(), EndpointLookup::Healthy(_)));
}

// The card's adopt_removes_orphan guarantee; no registered contract ID (ARC-018).
#[tokio::test(start_paused = true)]
async fn adopt_removes_orphan() {
    let (h, cid) = restarted().await;
    assert!(h.host.adopt(&[]).await.unwrap().is_empty());
    assert!(h.containers().is_empty(), "stopped and removed");
    assert!(orphaned(&h, &cid));
    assert_eq!(h.ep(), EndpointLookup::Unknown);
}

// The card's adopt_skips_probe guarantee; no registered contract ID (ARC-018).
#[tokio::test(start_paused = true)]
async fn adopt_skips_probe() {
    let h = Harness::new().await;
    let id = h.spec.id.to_string();
    let probe = foreign(
        &h,
        "arc-tool-fort-probe-x-1",
        &[
            ("fort.io/managed-by", "fortd"),
            ("fort.io/tool-server", &id),
            ("fort.io/probe", "p1"),
        ],
    )
    .await;
    h.host.adopt(&[]).await.unwrap();
    h.host.adopt(std::slice::from_ref(&h.spec)).await.unwrap();
    assert!(!touched(&h, &probe), "never stopped or removed");
}

// Unlabelled containers are never touched (design/10 §3.6, mirrors RTM-003).
#[tokio::test(start_paused = true)]
async fn adopt_never_touches_unlabelled() {
    let h = Harness::new().await;
    let id = h.spec.id.to_string();
    let plain = foreign(&h, "someone-else", &[]).await;
    let malformed = foreign(
        &h,
        "half-fort",
        &[
            ("fort.io/managed-by", "fortd"),
            ("fort.io/tool-server", &id),
            ("fort.io/rev", "x"),
        ],
    )
    .await;
    h.host.adopt(&[]).await.unwrap();
    assert!(!touched(&h, &plain) && !touched(&h, &malformed));
}

// A container is re-linked only for the rev in the row's sealed token.
#[tokio::test(start_paused = true)]
async fn adopt_token_rev_mismatch_replaces() {
    let (h, cid) = restarted().await;
    let row = h.row().await;
    // XorKek: (rev ‖ token) ^ 0x5a ‖ aad; the same token, sealed for rev 99.
    let mut blob: SealedBlob = row.relay_token.unwrap();
    for (i, b) in 99u32.to_be_bytes().iter().enumerate() {
        blob.ciphertext[i] = b ^ 0x5a;
    }
    let now = fort_core::TimestampMs::from_millis(0);
    h.rows
        .set_relay_token(&h.spec.id, &blob, now)
        .await
        .unwrap();
    let mut rx = h.host.subscribe();
    adopt_one(&h).await;
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_ne!(s.container_id.as_deref(), Some(cid.as_str()));
    assert!(orphaned(&h, &cid));
    let revs: Vec<u32> = h.containers().iter().map(|c| c.1).collect();
    assert_eq!(revs, [2], "one new rev, above the one found");
}

// A hash mismatch at adoption is a replace (owner decision 2 (a) on PR #111): the old port
// and health check cannot be recovered.
#[tokio::test(start_paused = true)]
async fn adopt_hash_mismatch_replaces() {
    let (h, cid) = restarted().await;
    let mut moved = h.spec.clone();
    moved.port = 9090;
    let moved = h.want(moved).await;
    let mut rx = h.host.subscribe();
    h.host.adopt(&[moved]).await.unwrap();
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(s.endpoint.unwrap().port(), 9090);
    assert_ne!(s.container_id.as_deref(), Some(cid.as_str()));
    assert!(orphaned(&h, &cid));
    assert_eq!(h.containers().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn adopt_stopped_container_replaced() {
    let (h, cid) = restarted().await;
    h.docker.kill_silently(&cid, 1); // exited while fortd was down
    let mut rx = h.host.subscribe();
    adopt_one(&h).await;
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_ne!(s.container_id.as_deref(), Some(cid.as_str()));
    assert_eq!(h.containers().len(), 1);
}

/// The store is down at adoption: nothing is touched or served, the error is in the status.
async fn store_down_at_adoption() -> (Harness, String) {
    let (h, cid) = restarted().await;
    h.rows.rows_broken.store(true, SeqCst);
    let s = adopt_one(&h).await;
    assert_eq!(s.last_error, Some(Kind::Store));
    assert!(!matches!(h.ep(), EndpointLookup::Healthy(_)));
    (h, cid)
}

/// After a failed adoption, the lookup is back: the next `ensure` re-links the same container.
async fn recovers_same(h: &Harness, cid: &str) {
    let creates = h.count(CreateContainer);
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(s.container_id.as_deref(), Some(cid));
    assert_eq!(s.last_error, None, "the adoption error is cleared");
    assert_eq!(h.count(CreateContainer), creates);
    assert!(!touched(h, cid));
}

#[tokio::test(start_paused = true)]
async fn adopt_lookup_failure_keeps_container() {
    let (h, cid) = store_down_at_adoption().await;
    assert!(h.host.ensure(&h.spec).await.is_err(), "still down");
    assert!(!touched(&h, &cid));
    assert_eq!(h.containers().len(), 1, "nothing new is created");
    h.rows.rows_broken.store(false, SeqCst);
    recovers_same(&h, &cid).await;
}

#[tokio::test(start_paused = true)]
async fn adopt_secret_lookup_failure_keeps_container() {
    let (h, cid) = restarted().await;
    h.secrets.list_broken.store(true, SeqCst);
    let s = adopt_one(&h).await;
    assert_eq!(s.last_error, Some(Kind::SecretStore));
    assert!(!touched(&h, &cid));
    h.secrets.list_broken.store(false, SeqCst);
    recovers_same(&h, &cid).await;
}

#[tokio::test(start_paused = true)]
async fn adopt_bad_network_keeps_endpoint_unavailable() {
    let (h, cid) = restarted().await;
    let good = h.docker.network("fort-tools").unwrap();
    let mut bad = good.clone();
    bad.subnets = vec!["10.9.9.0/24".into()];
    h.docker.with_network("fort-tools", bad);
    let s = adopt_one(&h).await;
    assert_eq!(s.last_error, Some(Kind::Network));
    assert!(!matches!(h.ep(), EndpointLookup::Healthy(_)));
    assert!(!touched(&h, &cid));
    h.docker.with_network("fort-tools", good);
    recovers_same(&h, &cid).await;
}

#[tokio::test(start_paused = true)]
async fn adopt_twice_after_lookup_failure_recovers() {
    let (h, cid) = store_down_at_adoption().await;
    adopt_one(&h).await; // a second adopt retires nothing
    assert!(!touched(&h, &cid));
    h.rows.rows_broken.store(false, SeqCst);
    recovers_same(&h, &cid).await;
}

#[tokio::test(start_paused = true)]
async fn adopt_container_vanishes_during_outage_recovers() {
    let (h, cid) = store_down_at_adoption().await;
    h.docker.vanish(&cid);
    h.rows.rows_broken.store(false, SeqCst);
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_ne!(s.container_id.as_deref(), Some(cid.as_str()));
    assert_eq!(
        h.containers().len(),
        1,
        "a new rev; the gone one is dropped"
    );
}

#[tokio::test(start_paused = true)]
async fn remove_after_failed_adoption_removes() {
    let (h, cid) = store_down_at_adoption().await;
    h.host.remove(&h.spec.id).await.unwrap();
    assert_eq!(h.host.status(&h.spec.id).await.unwrap().state, S::Stopped);
    assert!(
        h.containers().is_empty(),
        "the waiting container went with it"
    );
    assert!(touched(&h, &cid));
    h.rows.rows_broken.store(false, SeqCst);
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_ne!(
        s.container_id.as_deref(),
        Some(cid.as_str()),
        "never re-linked"
    );
}

#[tokio::test(start_paused = true)]
async fn adopt_lookup_failure_without_container_reports() {
    // Nothing left running: the failure is still in the returned and published status.
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    h.rows.rows_broken.store(true, SeqCst);
    let s = adopt_one(&h).await;
    assert_eq!(s.last_error, Some(Kind::Store));
    let seen = wait_until(&mut rx, |s| s.last_error == Some(Kind::Store)).await;
    assert_eq!(seen.id, h.spec.id);
    h.rows.rows_broken.store(false, SeqCst);
    h.probe.healthy.store(true, SeqCst);
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(s.last_error, None, "cleared once the lookup works");
}

#[tokio::test(start_paused = true)]
async fn adopt_keeps_restart_history_while_waiting() {
    let mut h = Harness::new().await;
    let mut rx = h.host.subscribe();
    healthy(&h).await;
    let cid = h.containers()[0].0.clone();
    h.docker.kill(&cid, 1);
    let s = wait_until(&mut rx, |s| s.state == S::Healthy && s.restarts == 1).await;
    assert_eq!(h.row().await.restarts, s.restarts);
    h.restart();
    h.secrets.list_broken.store(true, SeqCst); // fails after the row is readable
    let s = adopt_one(&h).await;
    assert_eq!((s.last_error, s.restarts), (Some(Kind::SecretStore), 1));
    assert_eq!(h.row().await.restarts, 1, "no zero stored over the history");
    h.secrets.list_broken.store(false, SeqCst);
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(
        (s.container_id.as_deref(), s.restarts),
        (Some(cid.as_str()), 1)
    );
}

#[tokio::test(start_paused = true)]
async fn adopt_unreadable_row_keeps_restart_history() {
    let mut h = Harness::new().await;
    let mut rx = h.host.subscribe();
    healthy(&h).await;
    let cid = h.containers()[0].0.clone();
    h.docker.kill(&cid, 1);
    wait_until(&mut rx, |s| s.state == S::Healthy && s.restarts == 1).await;
    h.restart();
    h.rows.rows_broken.store(true, SeqCst); // the row cannot be read; status writes still work
    let s = adopt_one(&h).await;
    assert_eq!(
        s.last_error,
        Some(Kind::Store),
        "the error is still reported"
    );
    h.rows.rows_broken.store(false, SeqCst);
    assert_eq!(
        h.row().await.restarts,
        1,
        "an unknown count is never stored"
    );
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(
        (s.container_id.as_deref(), s.restarts),
        (Some(cid.as_str()), 1)
    );
}

// A name removed and re-added under a new id while fortd was down (design/15 S9): the old
// container is an orphan and goes first, so the new server's first create does not collide.
#[tokio::test(start_paused = true)]
async fn adopt_removes_orphan_before_reused_name_deploys() {
    let (h, cid) = restarted().await;
    let mut row = h.row().await;
    row.id = fort_toolhost::ToolServerId::from_ulid(ulid::Ulid::from_parts(9, 9));
    (row.rev, row.relay_token) = (0, None);
    let mut b = h.spec.clone();
    b.id = row.id;
    row.spec_json = serde_json::to_string(&b).unwrap();
    *h.rows.twin.lock().unwrap() = Some(row);
    let mut rx = h.host.subscribe();
    let all = h.host.adopt(std::slice::from_ref(&b)).await.unwrap();
    assert_eq!(all[0].last_error, None, "no name collision");
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(s.id, b.id);
    assert!(orphaned(&h, &cid));
}

#[tokio::test(start_paused = true)]
async fn adopt_listing_failure_errors() {
    let (h, cid) = restarted().await;
    h.docker.fail(ListContainers, DockerError::Unavailable);
    let r = h.host.adopt(std::slice::from_ref(&h.spec)).await;
    assert!(matches!(r, Err(ToolHostError::DockerUnavailable)));
    assert!(!touched(&h, &cid));
}

#[tokio::test(start_paused = true)]
async fn adopt_then_rolling_replace() {
    let (h, cid) = restarted().await;
    let mut rx = h.host.subscribe();
    adopt_one(&h).await;
    wait_for(&mut rx, S::Healthy).await;
    let next = h.want(h.spec_v(2)).await;
    let s = h.host.ensure(&next).await.unwrap();
    assert_eq!(
        s.container_id.as_deref(),
        Some(cid.as_str()),
        "the adopted rev serves meanwhile"
    );
    let adopted = s.spec_hash;
    let s = wait_until(&mut rx, |s| {
        s.state == S::Healthy && s.container_id.as_deref() != Some(cid.as_str())
    })
    .await;
    assert_ne!(s.spec_hash, adopted, "the new spec serves");
    let drained = wait_until(&mut rx, |_| h.containers().len() == 1);
    tokio::time::timeout(std::time::Duration::from_mins(2), drained)
        .await
        .ok();
    assert_eq!(h.containers().len(), 1, "the adopted rev drained and went");
}
