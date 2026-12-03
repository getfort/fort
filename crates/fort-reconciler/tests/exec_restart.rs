//! A consumed restart request is cleared once (owner decision 9 on #166): the executor tells the
//! store which request its pass read, so the store clears that one and the agent isn't
//! restarted again.

mod support;

use fort_core::runtime::OpId;
use fort_reconciler::QueueKey;
use fort_store::types::{AgentStatus, RestartMode, RestartRequest};
use fort_testkit::RuntimeMethod as M;
use support::exec::ExecWorld;

// contract: API-007 (a restart requested once has effect once)
#[tokio::test]
async fn consumed_restart_is_cleared_once() {
    // contract: API-007
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let restart = RestartRequest {
        mode: RestartMode::InPlace,
        request_id: OpId::from_random([5; 16]),
    };
    x.force(a, AgentStatus::Running, "", Some(restart)).await;
    x.until(&h, QueueKey::Agent(a), "restarted", async || {
        x.log.write_methods().contains(&M::Start)
    })
    .await;
    x.status_is(&h, a, AgentStatus::Running).await;
    assert_eq!(x.row(a).await.restart_request, None, "consumed and cleared");
    let writes = x.log.write_methods();
    assert_eq!(writes, [M::CreateAgent, M::Stop, M::Start]);
    x.passes(&h, QueueKey::Agent(a), 10).await;
    assert_eq!(x.log.write_methods(), writes, "not restarted again");
}
