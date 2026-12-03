//! A tool container's name (design/10 §3.2, TLH-002): it carries the tool server's full id, so
//! two servers whose project and server names join the same way never get one name, and Fort
//! finds its containers by their labels, never by their names (the old revision-only scheme is
//! still adopted).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use bollard::models::ContainerCreateBody;
use fort_core::policy_ir::ProjectName;
use fort_core::toolhost::SpecHash;
use fort_testkit::docker::DockerOp::{CreateContainer, StartContainer, StopContainer};
use fort_toolhost::container::Docker;
use fort_toolhost::container::builder;
use fort_toolhost::{ToolHost, ToolServerId, ToolServerName, ToolServerState as S, ToolhostConfig};
use support::host::{Harness, healthy, wait_for};
use support::{MapSecrets, container_name, ctx, image, spec};

/// The create request's name and labels for project `project`, server `server`, `id` and `rev`.
async fn request(
    project: &str,
    server: &str,
    id: ToolServerId,
    rev: u32,
) -> (String, std::collections::HashMap<String, String>) {
    let mut s = spec();
    (s.id, s.name) = (id, ToolServerName::new(server).unwrap());
    let mut c = ctx(None);
    (c.project_name, c.rev) = (ProjectName::new(project).unwrap(), rev);
    let hash = SpecHash::from_bytes([7; 32]);
    let req = builder::build(
        &MapSecrets::sample(),
        &s,
        &image(),
        &hash,
        &c,
        &ToolhostConfig::default(),
    )
    .await
    .unwrap();
    let labels = req.body().labels.clone().unwrap();
    (req.name().to_owned(), labels)
}

fn id(time: u64, random: u128) -> ToolServerId {
    ToolServerId::from_ulid(ulid::Ulid::from_parts(time, random))
}

/// A Docker container name: `[a-zA-Z0-9][a-zA-Z0-9_.-]*`.
fn docker_safe(n: &str) -> bool {
    let mut chars = n.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

// contract: TLH-002
#[tokio::test]
async fn tlh_002_container_names_do_not_collide() {
    let (one, two) = (id(1, 1), id(1, 2));
    // The pair from the issue: both joined as `arc-tool-a-b-c-1` before.
    let (n1, _) = request("a-b", "c", one, 1).await;
    let (n2, _) = request("a", "b-c", two, 1).await;
    assert_ne!(n1, n2);
    // Ids made at different times share their random part, so their last 8 characters: a name
    // cut to 8 characters would still collide.
    let (early, late) = (id(1, 7), id(2, 7));
    let tail = |i: ToolServerId| i.to_string()[18..].to_owned();
    assert_eq!(tail(early), tail(late), "the ids end alike");
    assert_ne!(early, late);
    let (n3, _) = request("a-b", "c", early, 1).await;
    let (n4, _) = request("a-b", "c", late, 1).await;
    assert_ne!(n3, n4, "same project, server name and rev");
    // The same server on a new revision is a new name.
    let (n5, _) = request("a-b", "c", early, 2).await;
    assert_ne!(n3, n5);
    // The scheme the design gives, valid for Docker.
    assert_eq!(n3, format!("arc-tool-a-b-c-1-{}", early.to_lowercase()));
    for n in [&n1, &n2, &n3, &n4, &n5] {
        assert!(docker_safe(n), "{n}");
    }
    // The labels, not the name, carry the full id and the rev.
    let (_, labels) = request("a-b", "c", early, 2).await;
    assert_eq!(labels["fort.io/tool-server"], early.to_string());
    assert_eq!(labels["fort.io/rev"], "2");
}

/// Moves the live container to the old scheme's name (`arc-tool-<project>-<server>-<rev>`):
/// the same labels and image, removed and created again under that name, and started.
async fn renamed_to_old_scheme(h: &Harness) -> String {
    let live = h.docker.containers().remove(0);
    h.docker.remove_container(&live.id).await.unwrap();
    let body = ContainerCreateBody {
        labels: Some(live.labels.clone()),
        image: Some(live.image.clone()),
        ..ContainerCreateBody::default()
    };
    let cid = h
        .docker
        .create_container("arc-tool-acme-ops-1", &body)
        .await
        .unwrap();
    h.docker.start_container(&cid).await.unwrap();
    cid
}

// The card's adoption-by-labels guarantee; no registered contract ID (ARC-018).
#[tokio::test(start_paused = true)]
async fn adopt_recognises_old_scheme_names_by_labels() {
    let mut h = Harness::new().await;
    healthy(&h).await;
    h.restart();
    let cid = renamed_to_old_scheme(&h).await;
    let before = [CreateContainer, StartContainer, StopContainer].map(|op| h.count(op));
    let mut rx = h.host.subscribe();
    let mut all = h.host.adopt(std::slice::from_ref(&h.spec)).await.unwrap();
    assert_eq!(all.remove(0).last_error, None);
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(s.container_id.as_deref(), Some(cid.as_str()), "re-linked");
    let after = [CreateContainer, StartContainer, StopContainer].map(|op| h.count(op));
    assert_eq!(before, after, "no create, start or stop");
}

// The card's adoption-by-labels guarantee; no registered contract ID (ARC-018).
#[tokio::test(start_paused = true)]
async fn old_scheme_container_next_rev_gets_new_name() {
    let mut h = Harness::new().await;
    healthy(&h).await;
    h.restart();
    let old = renamed_to_old_scheme(&h).await;
    let mut moved = h.spec.clone();
    moved.port = 9090; // a changed spec is a replace at adoption
    let moved = h.want(moved).await;
    let mut rx = h.host.subscribe();
    h.host.adopt(&[moved]).await.unwrap();
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_ne!(s.container_id.as_deref(), Some(old.as_str()));
    let creates = h.docker.calls_of(CreateContainer);
    let last = creates.last().unwrap();
    assert_eq!(last.target, container_name(&h.spec, "acme", 2));
    // The old container is gone.
    assert!(h.docker.inspect_container(&old).await.unwrap().is_none());
}
