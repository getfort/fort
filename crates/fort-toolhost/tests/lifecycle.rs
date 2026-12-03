//! The single-revision lifecycle (design/10 §3.4) over fakes, with paused time. No registered
//! contract ID covers these behaviours, so the tests carry plain comments (ARC-018).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fort_core::ledger::payload::EntryKind;
use fort_store::StoreError;
use fort_store::repos::ProbeRepo;
use fort_store::types::ProbeRows;
use fort_testkit::docker::DockerOp;
use fort_toolhost::container::{Docker, DockerError};
use fort_toolhost::{
    EndpointLookup, ToolHost, ToolHostError, ToolHostErrorKind, ToolServerId, ToolServerState,
};
use support::container_name;
use support::host::{Harness, wait_for};

async fn healthy(h: &Harness) -> fort_toolhost::ToolServerStatus {
    let mut rx = h.host.subscribe();
    h.probe.healthy.store(true, SeqCst);
    h.host.ensure(&h.spec).await.unwrap();
    wait_for(&mut rx, ToolServerState::Healthy).await
}

// The endpoint is published only when the new revision passes its first health check, and the
// sealed relay token is stored by then.
#[tokio::test(start_paused = true)]
async fn deploy_switches_only_when_healthy() {
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    let s = h.host.ensure(&h.spec).await.unwrap();
    assert_eq!(s.state, ToolServerState::Starting);
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    assert!(h.row().await.relay_token.is_none());
    h.probe.healthy.store(true, SeqCst);
    let s = wait_for(&mut rx, ToolServerState::Healthy).await;
    let addr = s.endpoint.unwrap();
    assert_eq!(h.ep(), EndpointLookup::Healthy(addr));
    let row = h.row().await;
    assert_eq!((row.rev, row.state), (1, ToolServerState::Healthy));
    let created = h.docker.created();
    assert_eq!(created.len(), 1);
    assert_eq!(created[0].1.labels.as_ref().unwrap()["fort.io/rev"], "1");
    assert_eq!(created[0].0, container_name(&h.spec, "acme", 1));
    // Sealed as `u32_be(rev) ‖ token` under AAD `fort/relaytoken/v1 0x00 <id>` (XorKek appends it).
    let env = created[0].1.env.clone().unwrap();
    let token = env.iter().find_map(|e| e.strip_prefix("FORT_RELAY_TOKEN="));
    let (ct, aad) = (
        row.relay_token.unwrap().ciphertext,
        format!("fort/relaytoken/v1\0{}", h.spec.id),
    );
    let plain: Vec<u8> = ct
        .strip_suffix(aad.as_bytes())
        .unwrap()
        .iter()
        .map(|b| b ^ 0x5a)
        .collect();
    assert_eq!(plain[..4], 1u32.to_be_bytes());
    assert_eq!(Some(URL_SAFE_NO_PAD.encode(&plain[4..])).as_deref(), token);
    assert_eq!(h.kinds(), vec![EntryKind::ToolServerDeployed]);
    assert_eq!(h.host.status(&h.spec.id).await.unwrap(), s);
}

// A pull failure is Failed with its kind, recorded, and creates nothing.
#[tokio::test(start_paused = true)]
async fn pull_failure_is_failed() {
    let h = Harness::new().await;
    h.docker.fail(DockerOp::PullImage, DockerError::Failed);
    let e = h.host.ensure(&h.spec).await.unwrap_err();
    assert!(matches!(e, ToolHostError::PullFailed));
    let s = h.host.status(&h.spec.id).await.unwrap();
    assert_eq!(s.state, ToolServerState::Failed);
    assert_eq!(s.last_error, Some(ToolHostErrorKind::PullFailed));
    assert!(h.docker.calls_of(DockerOp::CreateContainer).is_empty());
    assert_eq!(h.kinds(), vec![EntryKind::ToolServerFailed]);
    assert_eq!(h.ep(), EndpointLookup::NotReady);
}

// No health success within `start_timeout_secs`: Failed `HealthTimeout`. A container whose
// removal fails is kept and removed first; until then nothing new is deployed.
#[tokio::test(start_paused = true)]
async fn start_timeout_removes_container() {
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    h.docker
        .fail(DockerOp::RemoveContainer, DockerError::Failed);
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_for(&mut rx, ToolServerState::Failed).await;
    assert_eq!(
        (s.last_error, s.container_id),
        (Some(ToolHostErrorKind::HealthTimeout), None)
    );
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    let e = h.host.ensure(&h.spec).await.unwrap_err();
    assert!(matches!(e, ToolHostError::DockerUnavailable));
    assert_eq!(h.docker.calls_of(DockerOp::CreateContainer).len(), 1);
    // Once the removal works, the next pass retries the unchanged spec: a new revision.
    h.docker
        .fail(DockerOp::RemoveContainer, DockerError::NotFound);
    h.probe.healthy.store(true, SeqCst);
    h.host.ensure(&h.spec).await.unwrap();
    wait_for(&mut rx, ToolServerState::Healthy).await;
    assert_eq!(h.docker.created()[1].0, container_name(&h.spec, "acme", 2));
}

// A create that times out may still have made the container on the daemon: it is looked up by
// name and, if its labels say it is this server's rev, removed; until that works nothing new is
// created.
#[tokio::test(start_paused = true)]
async fn create_timeout_cleans_up_by_name() {
    let h = Harness::new().await;
    h.docker
        .fail(DockerOp::CreateContainer, DockerError::Timeout);
    h.docker
        .fail(DockerOp::InspectContainer, DockerError::Failed);
    let e = h.host.ensure(&h.spec).await.unwrap_err();
    assert!(matches!(e, ToolHostError::DockerTimeout));
    let looked = h.docker.calls_of(DockerOp::InspectContainer);
    assert_eq!(
        looked[0].target,
        container_name(&h.spec, "acme", 1),
        "looked up by its name"
    );
    let e = h.host.ensure(&h.spec).await.unwrap_err();
    assert!(matches!(e, ToolHostError::DockerUnavailable));
    assert_eq!(h.docker.calls_of(DockerOp::CreateContainer).len(), 1);
    h.docker
        .fail(DockerOp::InspectContainer, DockerError::NotFound);
    h.host.ensure(&h.spec).await.unwrap_err();
    let creates = h.docker.calls_of(DockerOp::CreateContainer);
    assert_eq!(creates[1].target, container_name(&h.spec, "acme", 2));
    assert!(h.docker.calls_of(DockerOp::RemoveContainer).is_empty());
}

// A create refused because the name is taken by a container that is not this server's (another
// server whose name joins the same way, or not Fort's) leaves that container alone.
#[tokio::test(start_paused = true)]
async fn create_name_clash_keeps_other_container() {
    let h = Harness::new().await;
    let body = bollard::models::ContainerCreateBody::default();
    h.docker
        .create_container(&container_name(&h.spec, "acme", 1), &body)
        .await
        .unwrap();
    let e = h.host.ensure(&h.spec).await.unwrap_err();
    assert!(matches!(e, ToolHostError::DockerUnavailable));
    assert!(h.docker.calls_of(DockerOp::RemoveContainer).is_empty());
    assert_eq!(h.docker.created().len(), 1, "the other container stays");
}

// After `remove`, a repeated `remove` of the old id leaves alone the endpoint of a new tool
// server that reuses the project and name (design/15 S9: a re-add gets a new id).
#[tokio::test(start_paused = true)]
async fn repeated_remove_keeps_reused_name() {
    let h = Harness::new().await;
    healthy(&h).await;
    h.host.remove(&h.spec.id).await.unwrap();
    let mut row = h.row().await;
    row.id = ToolServerId::from_ulid(ulid::Ulid::from_parts(9, 9));
    let mut b = h.spec.clone();
    b.id = row.id;
    row.spec_json = serde_json::to_string(&b).unwrap();
    *h.rows.twin.lock().unwrap() = Some(row);
    let mut rx = h.host.subscribe();
    h.host.ensure(&b).await.unwrap();
    let addr = wait_for(&mut rx, ToolServerState::Healthy)
        .await
        .endpoint
        .unwrap();
    h.host.remove(&h.spec.id).await.unwrap();
    assert_eq!(h.ep(), EndpointLookup::Healthy(addr));
}

// An `ensure` that changes nothing publishes no status event (design/06 §3.8).
#[tokio::test(start_paused = true)]
async fn unchanged_ensure_is_quiet() {
    let h = Harness::new().await;
    healthy(&h).await;
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    assert!(matches!(
        rx.try_recv(),
        Err(tokio::sync::broadcast::error::TryRecvError::Empty)
    ));
}

// A first health success that lands after `start_timeout_secs` (120 s) is a timeout, not a
// switch: the probe answers healthy, but only 200 s in.
#[tokio::test(start_paused = true)]
async fn late_health_success_is_timeout() {
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    h.probe.delay_secs.store(200, SeqCst);
    h.probe.healthy.store(true, SeqCst);
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_for(&mut rx, ToolServerState::Failed).await;
    assert_eq!(s.last_error, Some(ToolHostErrorKind::HealthTimeout));
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    assert!(!h.kinds().contains(&EntryKind::ToolServerDeployed));
}

// A pre-existing `fort-tools` Fort did not configure is refused before any container; checked again.
#[tokio::test(start_paused = true)]
async fn network_mismatch_creates_nothing() {
    let h = Harness::new().await;
    let net = fort_toolhost::container::NetworkInfo::default(); // a bridge Fort did not configure
    h.docker.with_network("fort-tools", net);
    for _ in 0..2 {
        let e = h.host.ensure(&h.spec).await.unwrap_err();
        assert!(matches!(e, ToolHostError::Network));
    }
    assert_eq!(h.docker.calls_of(DockerOp::InspectNetwork).len(), 2);
    assert!(h.docker.calls_of(DockerOp::CreateContainer).is_empty());
}

// `health_failures` consecutive failures make it Unhealthy and withdraw the endpoint; one
// success brings it back.
#[tokio::test(start_paused = true)]
async fn unhealthy_and_back() {
    let h = Harness::new().await;
    let addr = healthy(&h).await.endpoint.unwrap();
    let mut rx = h.host.subscribe();
    h.probe.healthy.store(false, SeqCst);
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert_eq!(h.ep(), EndpointLookup::Healthy(addr), "2 failures");
    wait_for(&mut rx, ToolServerState::Unhealthy).await;
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    assert_eq!(h.kinds().last(), Some(&EntryKind::ToolServerUnhealthy));
    h.probe.healthy.store(true, SeqCst);
    wait_for(&mut rx, ToolServerState::Healthy).await;
    assert_eq!(h.ep(), EndpointLookup::Healthy(addr));
    assert_eq!(h.docker.created().len(), 1, "recovered without a restart");
}

// `remove` stops and removes the container and forgets the server; it is idempotent.
#[tokio::test(start_paused = true)]
async fn remove_stops_and_forgets() {
    let h = Harness::new().await;
    healthy(&h).await;
    // Stop fails, then remove fails: the endpoint is withdrawn first and stays so.
    for op in [DockerOp::StopContainer, DockerOp::RemoveContainer] {
        h.docker.fail(op, DockerError::Failed);
        assert!(h.host.remove(&h.spec.id).await.is_err());
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(h.ep(), EndpointLookup::NotReady);
        let s = h.host.status(&h.spec.id).await.unwrap();
        assert_eq!(s.state, ToolServerState::Stopping);
        let e = h.host.ensure(&h.spec).await.unwrap_err();
        assert!(matches!(e, ToolHostError::DockerUnavailable));
        h.docker.fail(op, DockerError::NotFound); // answers "already gone" from now on
    }
    h.host.remove(&h.spec.id).await.unwrap();
    assert_eq!(h.ep(), EndpointLookup::Unknown);
    let s = h.host.status(&h.spec.id).await.unwrap();
    assert_eq!((s.state, s.container_id), (ToolServerState::Stopped, None));
    assert_eq!(h.kinds().last(), Some(&EntryKind::ToolServerStopped));
    h.host.remove(&h.spec.id).await.unwrap();
    // A stop that answered "gone" is not repeated; only the remove is retried.
    assert_eq!(h.docker.calls_of(DockerOp::StopContainer).len(), 2);
    // The same spec ensured again is deployed again.
    let s = h.host.ensure(&h.spec).await.unwrap();
    assert_eq!(s.state, ToolServerState::Starting);
    assert_eq!(h.docker.created()[1].0, container_name(&h.spec, "acme", 2));
}

// The relay-token write at the switch must succeed: if it fails the endpoint is never
// published, the container is removed and the state is Failed `Store`.
#[tokio::test(start_paused = true)]
async fn relay_token_write_failure_fails_closed() {
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    h.store.fail_next_write(StoreError::Io);
    h.probe.healthy.store(true, SeqCst);
    let s = wait_for(&mut rx, ToolServerState::Failed).await;
    assert_eq!(s.last_error, Some(ToolHostErrorKind::Store));
    while let Ok(s) = rx.try_recv() {
        assert_ne!(s.state, ToolServerState::Healthy);
    }
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    assert_eq!(h.docker.calls_of(DockerOp::RemoveContainer).len(), 1);
    assert!(h.row().await.relay_token.is_none());
    assert!(!h.kinds().contains(&EntryKind::ToolServerDeployed));
}

// An unknown row, or a store that cannot be read, is `Store` before any Docker call.
#[tokio::test(start_paused = true)]
async fn lookup_failure_creates_nothing() {
    let h = Harness::new().await;
    let (mut unknown, mut renamed) = (h.spec.clone(), h.spec.clone());
    unknown.id = ToolServerId::from_ulid(ulid::Ulid::from_parts(9, 9));
    renamed.name = fort_toolhost::ToolServerName::new("other").unwrap();
    for (spec, fault) in [(&unknown, false), (&renamed, false), (&h.spec, true)] {
        if fault {
            h.store.fail_next(StoreError::Io);
        }
        let e = h.host.ensure(spec).await.unwrap_err();
        assert!(matches!(e, ToolHostError::Store));
    }
    assert!(
        h.docker.calls().is_empty(),
        "no Docker call, no events stream"
    );
}

// A tool server of project `fort-probe` whose spec names no probe run is refused (its labels
// need the run, FU on #194); nothing reaches Docker. `tests/probe.rs` covers a named run.
#[tokio::test(start_paused = true)]
async fn probe_spec_refused() {
    let h = Harness::new().await;
    let rows = ProbeRows {
        probe_id: fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::from_parts(5, 5)),
        bundle_hash: support::host::BUNDLE,
        tool_server: support::host::desired("fort-probe", &h.spec),
        agents: Vec::new(),
    };
    let now = fort_core::TimestampMs::from_millis(support::host::T0);
    let ids = h.store.create_rows(&rows, now).await.unwrap();
    let mut probe = h.spec.clone();
    probe.id = ids.tool_server;
    probe.project = ids.project;
    let e = h.host.ensure(&probe).await.unwrap_err();
    assert!(matches!(e, ToolHostError::Store));
    assert!(
        h.docker.calls().is_empty(),
        "no Docker call, no events stream"
    );
}
