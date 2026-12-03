//! A tool server's container logs (design/10 §3.12) over `FakeDocker`, with paused time.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::collections::HashMap;

use bollard::models::ContainerCreateBody;
use fort_testkit::docker::DockerOp::{ListContainers, Logs};
use fort_toolhost::container::{Docker, DockerError, LogLine, LogsQuery};
use fort_toolhost::logs::{LogsOutcome, tool_logs};
use fort_toolhost::{ToolHost, ToolHostError, ToolServerId};
use support::KUBE_TOKEN;
use support::host::{Harness, healthy};

fn line(s: &str) -> LogLine {
    LogLine {
        stderr: false,
        line: s.to_owned(),
    }
}

async fn read(h: &Harness, id: &ToolServerId, q: LogsQuery) -> Option<Vec<String>> {
    let mut rx = tool_logs(&h.docker, id, q).await.unwrap()?;
    let mut out = Vec::new();
    while let Ok(Some(l)) =
        tokio::time::timeout(std::time::Duration::from_millis(5), rx.recv()).await
    {
        out.push(l.unwrap().line);
    }
    Some(out)
}

#[tokio::test(start_paused = true)]
async fn tool_logs_current_container() {
    let h = Harness::new().await;
    healthy(&h).await;
    let cid = h.containers()[0].0.clone();
    for (at, l) in [(10, "one"), (20, "two"), (30, "three")] {
        h.docker.push_log(&cid, at, line(l));
    }
    let all = read(&h, &h.spec.id, LogsQuery::default()).await.unwrap();
    assert_eq!(all, ["one", "two", "three"]);
    let tail = LogsQuery {
        tail: Some(2),
        ..LogsQuery::default()
    };
    assert_eq!(read(&h, &h.spec.id, tail).await.unwrap(), ["two", "three"]);
    let since = LogsQuery {
        since: Some(20),
        ..LogsQuery::default()
    };
    assert_eq!(read(&h, &h.spec.id, since).await.unwrap(), ["two", "three"]);
    let logs = h.docker.calls_of(Logs);
    assert!(logs.iter().all(|c| c.target == cid));
}

#[tokio::test(start_paused = true)]
async fn tool_logs_none_without_container() {
    let h = Harness::new().await;
    assert!(read(&h, &h.spec.id, LogsQuery::default()).await.is_none());
    healthy(&h).await;
    h.host.remove(&h.spec.id).await.unwrap();
    assert!(read(&h, &h.spec.id, LogsQuery::default()).await.is_none());
}

#[tokio::test(start_paused = true)]
async fn tool_logs_skip_probe_and_foreign() {
    let h = Harness::new().await;
    let id = h.spec.id.to_string();
    for (name, extra) in [("probe", Some(("fort.io/probe", "p1"))), ("foreign", None)] {
        let mut labels = HashMap::from([("fort.io/tool-server".to_owned(), id.clone())]);
        if let Some((k, v)) = extra {
            labels.insert("fort.io/managed-by".into(), "fortd".into());
            labels.insert(k.into(), v.into());
        }
        let body = ContainerCreateBody {
            labels: Some(labels),
            ..ContainerCreateBody::default()
        };
        let cid = h.docker.create_container(name, &body).await.unwrap();
        h.docker.push_log(&cid, 1, line("secret-ish"));
    }
    assert!(read(&h, &h.spec.id, LogsQuery::default()).await.is_none());
    assert!(h.docker.calls_of(Logs).is_empty(), "neither is ever read");
}

#[tokio::test(start_paused = true)]
async fn tool_logs_listing_failure_errors() {
    let h = Harness::new().await;
    h.docker.fail(ListContainers, DockerError::Unavailable);
    let r = tool_logs(&h.docker, &h.spec.id, LogsQuery::default()).await;
    assert!(matches!(r, Err(ToolHostError::DockerUnavailable)));
}

/// The env rev `rev`'s create request carried.
fn env_of(h: &Harness, rev: u32) -> HashMap<String, String> {
    let mut created = h.docker.created().into_iter().map(|(_, body)| body);
    let body = created
        .rfind(|b| b.labels.as_ref().unwrap()["fort.io/rev"] == rev.to_string())
        .unwrap();
    let pairs = body.env.unwrap().into_iter();
    pairs
        .map(|e| {
            let (k, v) = e.split_once('=').unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

/// What `GetToolLogs` would stream, as text, or the outcome when nothing is read.
async fn redacted(h: &Harness) -> Result<Vec<String>, String> {
    match h.host.logs(&h.spec.id, LogsQuery::default()).await {
        Ok(LogsOutcome::Lines(mut lines)) => {
            let mut out = Vec::new();
            let next = std::time::Duration::from_millis(5);
            while let Ok(Some(l)) = tokio::time::timeout(next, lines.next()).await {
                out.push(l.unwrap().line);
            }
            Ok(out)
        }
        Ok(other) => Err(format!("{other:?}")),
        Err(e) => Err(format!("error {e:?}")),
    }
}

// contract: API-002 (a tool's own output never returns its relay token or a credential: each
// copy is cut out, and when Fort cannot prove it holds the values the container was given,
// no line is read)
#[tokio::test(start_paused = true)]
#[allow(
    clippy::too_many_lines,
    reason = "one container, every way its secrets could leak"
)]
async fn api_002_tool_logs_have_no_secrets() {
    let h = Harness::new().await;
    healthy(&h).await;
    let cid = h.containers()[0].0.clone();
    let env = env_of(&h, 1);
    let (token, cred) = (env["FORT_RELAY_TOKEN"].clone(), env["KUBE_TOKEN"].clone());
    assert_eq!(cred, KUBE_TOKEN);
    for (at, l) in [
        (1, format!("token={token}")),
        (2, format!("{cred} and again {cred}")),
        (3, "plain".to_owned()),
    ] {
        h.docker.push_log(&cid, at, line(&l));
    }
    let want = [
        "token=[redacted]",
        "[redacted] and again [redacted]",
        "plain",
    ];
    assert_eq!(redacted(&h).await.unwrap(), want);
    // A new version with the same value is still the value the container holds.
    h.secrets.bump("kube-token");
    assert_eq!(redacted(&h).await.unwrap(), want);
    let reads = h.docker.calls_of(Logs).len();
    // A rotation racing the read: the one reveal returns the new value, which is not the
    // container's, so nothing is read.
    *h.secrets.rotate_on_reveal.lock().unwrap() = Some(("kube-token".into(), b"rotated".to_vec()));
    assert_eq!(redacted(&h).await, Err("CredentialsChanged".into()));
    // Deleted and set again: version 1 again, another value.
    h.secrets.set("kube-token", b"recreated");
    assert_eq!(redacted(&h).await, Err("CredentialsChanged".into()));
    // A value the redactor cannot hold: an error, and nothing read.
    h.secrets.set("kube-token", &[0xff, 0xfe]);
    assert_eq!(redacted(&h).await, Err("error SecretStore".into()));
    assert_eq!(
        h.docker.calls_of(Logs).len(),
        reads,
        "no refused call read a line"
    );
}

// contract: API-002 (a starting container's own token is redacted before any switch stores it;
// an adopted container with credentials is refused, one without them streams)
#[tokio::test(start_paused = true)]
async fn api_002_tool_logs_starting_and_adopted() {
    let mut h = Harness::new().await;
    h.host.ensure(&h.spec).await.unwrap();
    Harness::settle().await;
    let cid = h.containers()[0].0.clone();
    let token = env_of(&h, 1)["FORT_RELAY_TOKEN"].clone();
    assert!(h.row().await.relay_token.is_none(), "not stored yet");
    h.docker.push_log(&cid, 1, line(&format!("t {token}")));
    assert_eq!(redacted(&h).await.unwrap(), ["t [redacted]"]);
    h.probe
        .healthy
        .store(true, std::sync::atomic::Ordering::SeqCst);
    healthy(&h).await;
    h.restart();
    h.host.adopt(std::slice::from_ref(&h.spec)).await.unwrap();
    assert_eq!(redacted(&h).await, Err("CredentialsUnknown".into()));
    let mut h = Harness::new().await;
    let mut bare = h.spec.clone();
    bare.credentials.clear();
    h.spec = h.want(bare).await;
    healthy(&h).await;
    let cid = h.containers()[0].0.clone();
    let token = env_of(&h, 1)["FORT_RELAY_TOKEN"].clone();
    h.docker.push_log(&cid, 1, line(&format!("t {token}")));
    h.restart();
    h.host.adopt(std::slice::from_ref(&h.spec)).await.unwrap();
    assert_eq!(redacted(&h).await.unwrap(), ["t [redacted]"]);
    h.host.remove(&h.spec.id).await.unwrap();
    assert_eq!(redacted(&h).await, Err("NoContainer".into()));
}
