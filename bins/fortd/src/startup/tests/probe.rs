//! The probe runner's installation at step 14 (M16b, SPA-264, design/06 §3.2, design/16):
//! `RunProbe` over the admin socket answers "not ready" until the reconciler exists, and then
//! it is the runner that answers. The install comes before step 14's done signal, which READY
//! waits for, so on the normal path the runner answers the first `RunProbe` after READY.

use std::time::Duration;

use fort_proto::v1::RunProbeRequest;
use fort_proto::v1::system_service_client::SystemServiceClient;
use tonic::transport::Channel;
use tonic::{Code, Status};

use super::api;
use super::support::{Install, logged, logs, stop};

const NOT_READY: &str = "not ready";

async fn run_probe(ch: &Channel) -> Status {
    SystemServiceClient::new(ch.clone())
        .run_probe(RunProbeRequest::default())
        .await
        .expect_err(
            "the harness refuses every run: the gateway is ungoverned or no image is pinned",
        )
}

// contract: TRU-003
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_003_probe_installed_after_reconciler_spawn() {
    let install = Install::new().await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    // One call, no retry: READY waited for step 14, so the runner answers with its own refusal,
    // not "not ready". The harness's fake gateway lists no Fort extensions, so the runner's first
    // precondition (a governed runtime, RTM-007) refuses before anything is created.
    let status = run_probe(&ch).await;
    assert_eq!(status.code(), Code::FailedPrecondition, "{status:?}");
    assert!(
        status.message().contains("not governed"),
        "{}",
        status.message()
    );
    stop(running).await;
}

// contract: TRU-003
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_003_probe_without_a_relay_stays_unavailable() {
    let install = Install::new().await;
    // No tool-secret key: the tool host refuses, there is no relay to share, and fortd still
    // starts (design/10 §3.6 step 1).
    std::fs::remove_file(install.path("keys/toolsecrets.kek")).unwrap();
    let mark = logs().len();
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    assert!(logged(mark, "reconciler started").await);
    assert!(logged(mark, "the probe runner is not installed").await);
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let status = run_probe(&ch).await;
    assert_eq!(status.code(), Code::Unavailable, "{status:?}");
    assert!(status.message().contains(NOT_READY), "{}", status.message());
    stop(running).await;
}
