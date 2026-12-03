//! Order real open-create registration before discovery for four replay fixtures.
use super::{ExecWorld, FIVE_S, within};
use fort_reconciler::Handle;
use fort_store::repos::SandboxMapRepo;
use fort_store::types::{AgentStatus, OpKind, RuntimeOp};
use fort_testkit::RuntimeMethod as M;

impl ExecWorld {
    pub async fn restart_after_creating_registered(&mut self, h: Handle, op: &RuntimeOp) -> Handle {
        self.prepare_restart(h).await;
        assert_eq!(op.kind, OpKind::CreateSandbox);
        assert!(op.attempts > 0);
        let agent = op.agent_id.unwrap();
        assert!(self.w.store.live_for_agent(agent).await.unwrap().is_none());
        let row = self.row(agent).await;
        assert_eq!(row.status, AgentStatus::Creating);
        assert_eq!(row.generation, op.generation);
        let target = original_target(self, op);
        let offset = self.runtime.entered(M::GetAgent).len();
        self.runtime.block(M::Adopt, None);
        self.w.deps.control.bootstrap(&self.w.deps).unwrap();
        // No workers/mapping/discovery can read this target: the fresh call proves
        // Open/Unsettled registered its Creating identity before Adopt is released.
        within(
            FIVE_S,
            "current create registered before discovery",
            async || {
                self.runtime
                    .entered(M::GetAgent)
                    .iter()
                    .skip(offset)
                    .any(|key| key == &target)
            },
        )
        .await;
        self.runtime.release(M::Adopt, None);
        tokio::time::timeout(FIVE_S, self.w.deps.control.ready())
            .await
            .unwrap()
            .unwrap();
        let observed = self.w.deps.control.snapshot();
        assert!(observed.inventory_ready && observed.connected && observed.governed);
        assert_eq!(observed.global_policy_active, Some(false));
        self.spawn()
    }

    pub fn assert_inner_create_calls(&self, expected: &[fort_core::runtime::OpId]) {
        let actual: Vec<_> = self
            .runtime
            .inner
            .calls()
            .0
            .into_iter()
            .filter(|call| call.method == M::CreateAgent)
            .map(|call| call.op.unwrap())
            .collect();
        assert_eq!(actual, expected);
    }
}

fn original_target(x: &ExecWorld, op: &RuntimeOp) -> String {
    let original = op.id.to_string();
    let observed = x
        .runtime
        .inner
        .sandboxes()
        .into_iter()
        .find(|o| o.annotations.get("fort.io/op-id") == Some(&original))
        .unwrap();
    assert!(observed.sandbox.id.is_some());
    assert_eq!(observed.sandbox.name.as_str(), op.target);
    assert_eq!(
        observed.labels.get("fort.io/agent"),
        Some(&op.agent_id.unwrap().to_string())
    );
    assert_eq!(
        observed.labels.get("fort.io/generation"),
        Some(&op.generation.unwrap().to_string())
    );
    format!(
        "{}/{}",
        observed.sandbox.workspace.as_str(),
        observed.sandbox.name.as_str()
    )
}
