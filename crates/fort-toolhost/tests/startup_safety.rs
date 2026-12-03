//! Failed-startup redaction, refusal and cleanup regressions over synthetic fakes.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod support;
use fort_testkit::docker::DockerOp;
use fort_toolhost::container::{LogLine, LogsQuery};
use fort_toolhost::logs::{FailedStartupLogs, StartupLogsRefusal};
use fort_toolhost::{ToolHost, ToolServerState as S};
use support::host::{Harness, wait_for};
#[tokio::test(start_paused = true)]
async fn api_002_startup_redaction_and_rotation_refusal() {
    // contract: API-002
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    let cid = h.containers()[0].0.clone();
    let body = &h.docker.created()[0].1;
    let token = body
        .env
        .as_ref()
        .unwrap()
        .iter()
        .find_map(|e| e.strip_prefix("FORT_RELAY_TOKEN="))
        .unwrap()
        .to_owned();
    h.docker.push_log(
        &cid,
        0,
        LogLine {
            stderr: true,
            line: format!("{token} {}\n", support::KUBE_TOKEN),
        },
    );
    h.docker.kill(&cid, 2);
    wait_for(&mut rx, S::Failed).await;
    let FailedStartupLogs::Snapshot(mut s) = h
        .host
        .failed_startup_logs(&h.spec.id, LogsQuery::default())
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut out = String::new();
    while let Some(l) = s.next().await {
        out.push_str(&l.unwrap().line);
    }
    assert!(!out.contains(&token));
    assert!(!out.contains(support::KUBE_TOKEN));
    h.secrets.set("kube-token", b"synthetic rotated value");
    assert!(matches!(
        h.host
            .failed_startup_logs(&h.spec.id, LogsQuery::default())
            .await
            .unwrap(),
        FailedStartupLogs::Refused(StartupLogsRefusal::CredentialsChanged)
    ));
}
#[tokio::test(start_paused = true)]
async fn startup_capture_failure_never_blocks_cleanup() {
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    h.docker.fail(
        DockerOp::StartupOutput,
        fort_toolhost::container::DockerError::Failed,
    );
    h.docker.kill(&h.containers()[0].0, 2);
    wait_for(&mut rx, S::Failed).await;
    assert!(h.containers().is_empty());
    assert!(matches!(
        h.host
            .failed_startup_logs(&h.spec.id, LogsQuery::default())
            .await
            .unwrap(),
        FailedStartupLogs::Refused(StartupLogsRefusal::Unavailable)
    ));
}

#[tokio::test(start_paused = true)]
async fn startup_start_call_error_is_not_process_exit_evidence() {
    let h = Harness::new().await;
    h.docker.fail(
        DockerOp::StartContainer,
        fort_toolhost::container::DockerError::Failed,
    );
    assert!(h.host.ensure(&h.spec).await.is_err());
    assert!(h.containers().is_empty());
    assert!(!h.host.view(&h.spec.id).await.unwrap().initial_startup_exit);
    assert!(h.docker.calls_of(DockerOp::StartupOutput).is_empty());
}

#[tokio::test(start_paused = true)]
async fn unavailable_new_attempt_never_returns_older_diagnostic() {
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    let cid = h.containers()[0].0.clone();
    h.docker.push_log(
        &cid,
        0,
        LogLine {
            stderr: true,
            line: "old failure\n".into(),
        },
    );
    h.docker.kill(&cid, 2);
    wait_for(&mut rx, S::Failed).await;
    let first = h
        .host
        .failed_startup_logs(&h.spec.id, LogsQuery::default())
        .await
        .unwrap();
    assert!(matches!(first, FailedStartupLogs::Snapshot(_)));
    drop(first);
    h.docker.fail(
        DockerOp::StartContainer,
        fort_toolhost::container::DockerError::Failed,
    );
    assert!(h.host.ensure(&h.spec).await.is_err());
    assert!(matches!(
        h.host
            .failed_startup_logs(&h.spec.id, LogsQuery::default())
            .await
            .unwrap(),
        FailedStartupLogs::Refused(StartupLogsRefusal::Unavailable)
    ));
    assert!(!h.host.view(&h.spec.id).await.unwrap().initial_startup_exit);
}
