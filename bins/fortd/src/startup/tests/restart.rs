//! Across a restart (STP-002): a persisted stop holds before the first gate request, which is
//! denied `arc_stop_agent`, the stop code design/03 names for a stopped agent.

use std::time::Duration;

use fort_testkit::supervisor::{MockSupervisor, entry, tool_call};

use super::seed::{self, Seeded};
use super::support::{Install, now, stop};

// contract: STP-002
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stp_002_restart() {
    let install = Install::new().await;
    install.cycle().await;
    let s = Seeded::open(&install.path("data")).await;
    let stopped = seed::deployed_and_stopped(&s.store).await;
    s.close().await;
    // The reconciler cannot reach the sandbox, so nothing ends it before the gate call.
    for rpc in [
        "GetSandbox",
        "ListSandboxes",
        "WatchSandbox",
        "DeleteSandbox",
        "CreateSandbox",
    ] {
        install
            .gateway
            .fail_next(rpc, tonic::Code::Unavailable, "held by the test", 10_000);
    }
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let mut sup =
        MockSupervisor::connect(running.cfg.gate.listen, &install.gate_pki, install.minter())
            .await
            .unwrap();
    let generation = u32::try_from(stopped.generation.get()).unwrap();
    let call = tool_call(
        stopped.sandbox.as_ref(),
        entry(
            &stopped.agent.id.to_string(),
            generation,
            &stopped.bundle.to_string(),
        ),
    );
    let out = sup.evaluate(&call, now()).await.unwrap();
    assert_eq!(
        (out.allow, out.reason_code.as_str()),
        (false, "arc_stop_agent") // the stop's reason code, not the sandbox's
    );
    stop(running).await;
}
