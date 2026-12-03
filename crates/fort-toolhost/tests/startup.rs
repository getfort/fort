//! Real host regressions over `FakeDocker`, without any runtime or real credentials.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod support;
use fort_toolhost::container::{LogLine, LogsQuery};
use fort_toolhost::logs::{FailedStartupLogs, StartupLogsRefusal};
use fort_toolhost::{EndpointLookup, ToolHost, ToolServerState as S};
use std::time::Duration;
use support::host::{Harness, healthy, wait_for};
async fn failed(h: &Harness, bytes: &str) {
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    let id = h.containers()[0].0.clone();
    h.docker.push_log(
        &id,
        0,
        LogLine {
            stderr: true,
            line: bytes.into(),
        },
    );
    h.docker.kill(&id, 2);
    wait_for(&mut rx, S::Failed).await;
    assert!(h.containers().is_empty());
    assert_eq!(h.ep(), EndpointLookup::NotReady);
}
async fn text(h: &Harness) -> String {
    let FailedStartupLogs::Snapshot(mut lines) = h
        .host
        .failed_startup_logs(&h.spec.id, LogsQuery::default())
        .await
        .unwrap()
    else {
        panic!("no retained startup diagnostic")
    };
    let mut out = String::new();
    while let Some(l) = lines.next().await {
        out.push_str(&l.unwrap().line);
    }
    out
}
async fn ordinary_live_since_follow(h: &Harness, cid: &str) {
    for (at, text) in [(10, "before since"), (20, "live N")] {
        h.docker.push_log(
            cid,
            at,
            LogLine {
                stderr: false,
                line: text.into(),
            },
        );
    }
    let fort_toolhost::logs::LogsOutcome::Lines(mut live) = h
        .host
        .logs(
            &h.spec.id,
            LogsQuery {
                since: Some(20),
                follow: true,
                tail: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!("ordinary live logs unavailable")
    };
    assert_eq!(live.next().await.unwrap().unwrap().line, "live N");
    h.docker.push_log(
        cid,
        30,
        LogLine {
            stderr: false,
            line: "later N".into(),
        },
    );
    assert_eq!(live.next().await.unwrap().unwrap().line, "later N");
    assert_eq!(
        h.docker
            .calls_of(fort_testkit::docker::DockerOp::Logs)
            .last()
            .unwrap()
            .target,
        cid
    );
}
#[tokio::test(start_paused = true)]
async fn startup_exit_survives_failed_container_cleanup() {
    let h = Harness::new().await;
    failed(&h, "OPS_ALLOWED_NAMESPACES missing\n").await;
    assert!(text(&h).await.contains("OPS_ALLOWED_NAMESPACES missing"));
    assert!(h.host.view(&h.spec.id).await.unwrap().initial_startup_exit);
    h.host.remove(&h.spec.id).await.unwrap();
    assert!(matches!(
        h.host
            .failed_startup_logs(&h.spec.id, LogsQuery::default())
            .await
            .unwrap(),
        FailedStartupLogs::Refused(StartupLogsRefusal::Unavailable)
    ));
}
#[tokio::test(start_paused = true)]
async fn startup_health_deadline_is_not_exit() {
    let h = Harness::with_config(|c| c.start_timeout_secs = 5).await;
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    wait_for(&mut rx, S::Failed).await;
    assert!(!h.host.view(&h.spec.id).await.unwrap().initial_startup_exit);
}
#[tokio::test(start_paused = true)]
async fn failed_replacement_diagnostic_while_n_serves() {
    let h = Harness::new().await;
    healthy(&h).await;
    let old = h.containers()[0].0.clone();
    let before = h.ep();
    let mut next = h.spec.clone();
    next.env.insert("CHANGE".into(), "yes".into());
    let next = h.want(next).await;
    h.probe
        .healthy
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let mut rx = h.host.subscribe();
    h.host.ensure(&next).await.unwrap();
    for _ in 0..100 {
        if h.containers().len() == 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    let cid = h.containers().into_iter().find(|c| c.1 == 2).unwrap().0;
    h.docker.push_log(
        &cid,
        0,
        LogLine {
            stderr: true,
            line: "failed N+1\n".into(),
        },
    );
    h.docker.kill(&cid, 2);
    wait_for(&mut rx, S::UpdateFailed).await;
    assert_eq!(h.ep(), before);
    assert!(text(&h).await.contains("failed N+1"));
    assert!(!h.host.view(&h.spec.id).await.unwrap().initial_startup_exit);
    ordinary_live_since_follow(&h, &old).await;
    successful_replacement_clears(&h, next).await;
}
async fn successful_replacement_clears(h: &Harness, mut next: fort_toolhost::ToolServerSpec) {
    let mut rx = h.host.subscribe();
    h.probe
        .healthy
        .store(true, std::sync::atomic::Ordering::SeqCst);
    next.env.insert("CHANGE".into(), "success".into());
    let next = h.want(next).await;
    h.host.ensure(&next).await.unwrap();
    wait_for(&mut rx, S::Healthy).await;
    assert!(matches!(
        h.host
            .failed_startup_logs(&h.spec.id, LogsQuery::default())
            .await
            .unwrap(),
        FailedStartupLogs::Refused(StartupLogsRefusal::Unavailable)
    ));
}
#[tokio::test(start_paused = true)]
async fn startup_lease_invalidates_on_removal_and_expiry() {
    let h = Harness::new().await;
    failed(&h, "failure\n").await;
    let FailedStartupLogs::Snapshot(mut lease) = h
        .host
        .failed_startup_logs(&h.spec.id, LogsQuery::default())
        .await
        .unwrap()
    else {
        panic!()
    };
    tokio::time::advance(Duration::from_secs(1801)).await;
    assert!(matches!(
        lease.next().await,
        Some(Err(StartupLogsRefusal::Unavailable))
    ));
    assert!(!h.host.view(&h.spec.id).await.unwrap().initial_startup_exit);
}

#[tokio::test(start_paused = true)]
async fn startup_remove_clears_an_inflight_capture_before_returning() {
    use fort_testkit::docker::DockerOp;
    let h = Harness::new().await;
    h.host.ensure(&h.spec).await.unwrap();
    let hold = h.docker.hold(DockerOp::StartupOutput);
    h.docker.kill(&h.containers()[0].0, 2);
    hold.entered().await;
    let remove = h.host.remove(&h.spec.id);
    tokio::pin!(remove);
    tokio::select! {biased;r=&mut remove=>panic!("remove bypassed capture: {}",r.is_ok()),()=tokio::task::yield_now()=>{}}
    hold.release();
    remove.await.unwrap();
    assert!(matches!(
        h.host
            .failed_startup_logs(&h.spec.id, LogsQuery::default())
            .await
            .unwrap(),
        FailedStartupLogs::Refused(StartupLogsRefusal::Unavailable)
    ));
}

fn decorate(h: &mut Harness, no_ip: bool, bad_labels: bool) {
    h.host = fort_toolhost::DockerToolHost::new(fort_toolhost::ToolHostDeps {
        docker: std::sync::Arc::new(support::observation::Observation {
            docker: h.docker.clone(),
            no_ip,
            bad_labels,
        }),
        secrets: h.secrets.clone(),
        kek: std::sync::Arc::new(support::host::XorKek),
        tool_servers: h.rows.clone(),
        projects: h.store.clone(),
        bundles: h.store.clone(),
        ledger: h.ledger.clone(),
        health: h.probe.clone(),
        clock: std::sync::Arc::new(fort_testkit::TestClock::new(
            fort_core::TimestampMs::from_millis(support::host::T0),
        )),
        config: h.config.clone(),
    });
}
#[tokio::test(start_paused = true)]
async fn startup_exit_before_ip() {
    use fort_testkit::docker::DockerOp;
    let mut h = Harness::new().await;
    decorate(&mut h, true, false);
    let hold = h.docker.hold(DockerOp::InspectContainer);
    let mut rx = h.host.subscribe();
    let exit = async {
        hold.entered().await;
        let cid = h.docker.containers()[0].id.clone();
        h.docker.push_log(
            &cid,
            0,
            LogLine {
                stderr: true,
                line: "pre-IP exit\n".into(),
            },
        );
        h.docker.kill_silently(&cid, 2);
        hold.release();
    };
    let (ensured, ()) = tokio::join!(h.host.ensure(&h.spec), exit);
    assert!(ensured.is_err());
    wait_for(&mut rx, S::Failed).await;
    assert!(text(&h).await.contains("pre-IP exit"));
    assert!(h.host.view(&h.spec.id).await.unwrap().initial_startup_exit);
    assert!(h.containers().is_empty());
}
#[tokio::test(start_paused = true)]
async fn startup_exit_missed_event_and_foreign_labels() {
    use fort_testkit::docker::DockerOp;
    for bad in [false, true] {
        let mut h = Harness::new().await;
        decorate(&mut h, false, bad);
        let mut rx = h.host.subscribe();
        h.host.ensure(&h.spec).await.unwrap();
        h.docker.close_events();
        h.docker.kill_silently(&h.containers()[0].0, 2);
        wait_for(&mut rx, S::Failed).await;
        assert!(h.containers().is_empty());
        assert_eq!(h.docker.calls_of(DockerOp::StartupOutput).is_empty(), bad);
    }
}
