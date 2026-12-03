//! `FakeDocker` driven only through the [`Docker`] trait, as the tool host will drive it.

use std::collections::HashMap;
use std::time::Duration;

use bollard::models::{ContainerCreateBody, NetworkCreateRequest};
use fort_testkit::docker::{DockerOp, FakeDocker};
use fort_toolhost::container::labels::{MANAGED_BY, MANAGED_BY_VALUE, managed_filter};
use fort_toolhost::container::{
    ContainerEvent, Docker, DockerError, EventKind, LogLine, LogsQuery, RegistryCredentials,
};

const DIGEST: &str =
    "ghcr.io/acme/tool@sha256:1111111111111111111111111111111111111111111111111111111111111111";

fn body(managed: bool) -> ContainerCreateBody {
    let mut labels = HashMap::new();
    if managed {
        labels.insert(MANAGED_BY.to_owned(), MANAGED_BY_VALUE.to_owned());
    }
    ContainerCreateBody {
        image: Some("sha256:abc".to_owned()),
        labels: Some(labels),
        ..Default::default()
    }
}

// M12b2a smoke test: FakeDocker through the Docker trait (no contract ID applies).
#[tokio::test]
async fn fake_docker_smoke_networks_images_failures() {
    let fake = FakeDocker::new();
    let d: &dyn Docker = &fake;
    d.ping().await.unwrap();

    // Networks: absent, created, inspected; a second create fails.
    assert_eq!(d.inspect_network("fort-tools").await.unwrap(), None);
    let req = NetworkCreateRequest {
        name: "fort-tools".to_owned(),
        driver: Some("bridge".to_owned()),
        ..Default::default()
    };
    d.create_network(&req).await.unwrap();
    let net = d.inspect_network("fort-tools").await.unwrap().unwrap();
    assert_eq!(net.driver, "bridge");
    assert_eq!(d.create_network(&req).await, Err(DockerError::Failed));

    // Images: a pull carries its digest unless told otherwise, and records the credentials.
    assert_eq!(d.inspect_image(DIGEST).await.unwrap(), None);
    let creds = RegistryCredentials::new("ghcr.io".into(), "u".into(), "pw".into());
    d.pull_image(DIGEST, Some(&creds)).await.unwrap();
    let img = d.inspect_image(DIGEST).await.unwrap().unwrap();
    assert_eq!(img.repo_digests, vec![DIGEST.to_owned()]);
    assert_eq!(d.inspect_image(&img.id).await.unwrap(), Some(img.clone()));
    let pulls = fake.calls_of(DockerOp::PullImage);
    assert_eq!(pulls[0].auth.as_deref(), Some("pw"));
    let other = DIGEST.replace('1', "2");
    fake.wrong_digest(&other);
    d.pull_image(&other, None).await.unwrap();
    let bad = d.inspect_image(&other).await.unwrap().unwrap();
    assert!(!bad.repo_digests.contains(&other));
    d.remove_image(&img.id).await.unwrap();
    assert_eq!(d.remove_image(&img.id).await, Err(DockerError::NotFound));

    // An injected failure fails every later call of that method, and only that method.
    fake.fail(DockerOp::Ping, DockerError::Unavailable);
    assert_eq!(d.ping().await, Err(DockerError::Unavailable));
    fake.fail(DockerOp::PullImage, DockerError::Timeout);
    assert_eq!(d.pull_image(DIGEST, None).await, Err(DockerError::Timeout));
    assert!(d.inspect_network("fort-tools").await.unwrap().is_some());
    assert_eq!(fake.calls().first().map(|c| c.op), Some(DockerOp::Ping));
}

// M12b2a smoke test: FakeDocker through the Docker trait (no contract ID applies).
#[tokio::test]
async fn fake_docker_smoke_containers_events_logs() {
    let fake = FakeDocker::new();
    let d: &dyn Docker = &fake;

    // Containers: create, start, inspect, list by label, stop, remove.
    let id = d.create_container("fort-ts-a", &body(true)).await.unwrap();
    d.create_container("other", &body(false)).await.unwrap();
    assert_eq!(
        d.create_container("fort-ts-a", &body(true)).await,
        Err(DockerError::Failed)
    );
    d.start_container(&id).await.unwrap();
    let c = d.inspect_container(&id).await.unwrap().unwrap();
    assert!(c.running && c.ip.is_some());
    assert_eq!(c.name, "fort-ts-a");
    let listed = d.list_containers(&managed_filter()).await.unwrap();
    assert_eq!(
        listed.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(),
        [id.as_str()]
    );
    assert_eq!(d.list_containers(MANAGED_BY).await.unwrap().len(), 1);

    // Events reach a subscriber whose label the container carries.
    let mut events = d.events(&managed_filter()).await.unwrap();
    let die = ContainerEvent {
        id: id.clone(),
        kind: EventKind::Die,
        exit_code: Some(0),
    };
    fake.emit(&die);
    assert_eq!(events.recv().await.unwrap(), Ok(die));

    // Logs come back as scripted.
    let line = LogLine {
        stderr: true,
        line: "ready".to_owned(),
    };
    fake.with_logs(&id, vec![line.clone()]);
    let mut logs = d.logs(&id, LogsQuery::default()).await.unwrap();
    assert_eq!(logs.recv().await.unwrap(), Ok(line));

    d.stop_container(&id, Duration::from_secs(1)).await.unwrap();
    let c = d.inspect_container(&id).await.unwrap().unwrap();
    assert!(!c.running);
    assert_eq!(c.exit_code, Some(0));
    d.remove_container(&id).await.unwrap();
    assert_eq!(d.inspect_container(&id).await.unwrap(), None);
    assert_eq!(d.start_container(&id).await, Err(DockerError::NotFound));
}

fn out(line: &str) -> LogLine {
    let line = line.to_owned();
    LogLine {
        stderr: false,
        line,
    }
}

// M12b2a smoke test: FakeDocker honours LogsQuery (no contract ID applies).
#[tokio::test]
async fn fake_docker_smoke_log_queries() {
    let fake = FakeDocker::new();
    let d: &dyn Docker = &fake;
    let id = d.create_container("fort-ts-a", &body(true)).await.unwrap();
    for (at, l) in [(10, "a"), (20, "b"), (30, "c")] {
        fake.push_log(&id, at, out(l));
    }
    let cid = id.as_str();
    let read = |q: LogsQuery| async move {
        let mut rx = d.logs(cid, q).await.unwrap();
        let mut got = Vec::new();
        while let Some(l) = rx.recv().await {
            got.push(l.unwrap().line);
        }
        got
    };
    let tail = LogsQuery {
        tail: Some(1),
        ..LogsQuery::default()
    };
    assert_eq!(read(tail).await, ["c"]);
    let since = LogsQuery {
        since: Some(20),
        ..LogsQuery::default()
    };
    assert_eq!(read(since).await, ["b", "c"]);
    let both = LogsQuery {
        since: Some(15),
        tail: Some(5),
        follow: false,
    };
    assert_eq!(read(both).await, ["b", "c"]);
}

// M12b2a smoke test: a follow stream gets later lines even when full (backpressure, like
// Docker) and ends when the container is removed.
#[tokio::test]
async fn fake_docker_smoke_follow() {
    let fake = FakeDocker::new();
    let d: &dyn Docker = &fake;
    let id = d.create_container("fort-ts-b", &body(true)).await.unwrap();
    for n in 0..256 {
        fake.push_log(&id, n, out(&n.to_string()));
    }
    let follow = LogsQuery {
        follow: true,
        ..LogsQuery::default()
    };
    let mut rx = d.logs(&id, follow).await.unwrap();
    fake.push_log(&id, 256, out("256"));
    for n in 0..=256 {
        assert_eq!(rx.recv().await, Some(Ok(out(&n.to_string()))));
    }
    d.remove_container(&id).await.unwrap();
    assert_eq!(rx.recv().await, None);
}
